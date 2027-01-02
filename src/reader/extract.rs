#[cfg(any(unix, windows))]
use super::by_offset::{RUN_BYTES, RingCoders, as_in_order, folder_alone, ring_workers, scan_runs};
use super::*;
use std::path::Path;

use crate::util::decompress::{LastParent, extract_direct_in_root, open_extract_root, safe_join};

#[cfg(any(unix, windows))]
mod ring_files;
#[cfg(any(unix, windows))]
use ring_files::RingFiles;

/// Where an extraction writes its entries.
struct Extraction<'r> {
    root: &'r cap_std::fs::Dir,
    /// Entries are created on the calling thread only, so the last directory
    /// used needs no lock.
    last: LastParent,
}

impl EntrySink for Extraction<'_> {
    fn entry(&mut self, entry: &ArchiveEntry, read: &mut dyn EntryRead) -> Result<bool, Error> {
        let relative = safe_join(Path::new(""), entry.name())?;
        extract_direct_in_root(self.root, &mut self.last, entry, read, &relative)
    }
}

impl<R: Read + Seek> ArchiveReader<R> {
    /// Extracts into a confined directory using this reader's thread count and limits.
    ///
    /// Unfiltered LZMA2 folders of several independent runs, encrypted or not
    /// and of one file or many, decode their runs side by side and write each
    /// at its offset when a positional source is available. Each worker holds
    /// a dictionary ring rather than a complete run's decoded output. Under
    /// [`ArchiveLimits::memory_limit_bytes`] as many workers run as the limit
    /// holds rings for, and the ordinary walk is used instead where it could
    /// decode as many runs at once. It is used too for every other folder,
    /// for small folders it decodes beside each other, and by readers with
    /// adaptive controls, a live LZMA2 handle or completion hooks.
    /// [`ArchiveReader::folders_decoded_by_offset`] tells the two apart.
    /// Positional extraction has no ordered-reader progress or ledger to
    /// report.
    ///
    /// Existing links are rejected and existing files are replaced without
    /// truncating their inode. Of two entries with one name the later is kept
    /// on either route. In a folder of several files decoded by offset each
    /// file is created when its first bytes are decoded, which may be before
    /// those of earlier entries.
    /// Partial files can remain on failure, as with [`crate::decompress`].
    /// After a checksum failure a member's file can even have its full length
    /// and the wrong contents: the returned error is the only sign of it. Runs
    /// written at their offsets can also leave files of later entries of the
    /// same folder, and files with a gap where an earlier run was not written.
    ///
    /// On Unix, up to 16 directory handles, one for each component of the
    /// parent's path, are held open during a run of files in one directory. Of
    /// a folder decoded by offset at most 64 files are held open at once: the
    /// few each run being decoded has begun and not finished. Where two of its
    /// entries turn out to be one file, one cannot be created, or the file
    /// system does not tell its files apart, the folder is extracted once more,
    /// in order. Elsewhere than on Unix a folder of more than 64 entries, or
    /// with names that differ only in case, takes the ordinary walk.
    pub fn extract_to(&mut self, dest: impl AsRef<Path>) -> Result<(), Error> {
        let root = open_extract_root(dest.as_ref())?;
        let mut into = Extraction {
            root: &root,
            last: LastParent::default(),
        };
        let result = self.extract_in_order(&mut into);
        // The last folder's buffers are not kept past the extraction.
        self.reader_slot.clear();
        result
    }

    fn extract_in_order(&mut self, into: &mut Extraction<'_>) -> Result<(), Error> {
        #[cfg(any(unix, windows))]
        if self.rings_allowed() {
            let keyed = self.keys_kept();
            return self.walk_in_order(into, |reader, block, into| {
                reader.extract_ring(block, keyed, into)
            });
        }
        self.walk_in_order(into, |_, _, _| Ok(false))
    }

    /// Extracts block `block` through dictionary rings, or returns `false` to
    /// leave it to the ordinary walk.
    #[cfg(any(unix, windows))]
    fn extract_ring(
        &mut self,
        block: usize,
        keyed: bool,
        into: &mut Extraction<'_>,
    ) -> Result<bool, Error> {
        if !keyed && self.archive.blocks[block].is_encrypted() {
            return Ok(false);
        }
        if let Some(file) = only_file(&self.archive, block) {
            let Some(plan) = self.ring_extraction_plan(block)? else {
                return Ok(false);
            };
            // The plan has the whole memory limit: nothing stays parked
            // beside its rings.
            self.reader_slot.clear();
            self.lzma2.set_block_index(block);
            self.decoded_by_offset += 1;
            plan.extract(into.root, &self.archive.files[file])?;
            return Ok(true);
        }
        if !ring_files::admits(&self.archive, block) {
            return Ok(false);
        }
        let Some(ring) = self.ring_folder_beside(block, ring_files::ENTRY_BYTES) else {
            return Ok(false);
        };
        let mut files = RingFiles::new(&self.archive, into);
        let (started, outcome) = self.decode_ring_folder(ring, &mut |event| files.take(event));
        if files.close() {
            // The ordinary walk creates all of its files again.
            return Ok(false);
        }
        self.decoded_by_offset += u64::from(started);
        outcome.map(|done| done.is_some())
    }

    /// Plans block `block`, of one file, for rings that write straight into it.
    #[cfg(any(unix, windows))]
    fn ring_extraction_plan(&self, block: usize) -> Result<Option<RingExtraction>, Error> {
        if !self.rings_allowed() {
            return Ok(None);
        }
        let Some(source) = self.positional.as_ref() else {
            return Ok(None);
        };
        let Some(file) = only_file(&self.archive, block) else {
            return Ok(None);
        };
        let Some(coders) = RingCoders::of(&self.archive.blocks[block]) else {
            return Ok(None);
        };
        // Whether nothing else is extracted, so that an error met in planning
        // is this extraction's.
        let whole = self.archive.blocks.len() == 1 && self.archive.files.len() == 1;
        match self.plan_rings(source, &coders, block, file, whole) {
            // Met again by the ordinary walk: in its turn, and knowing whether
            // the password can be to blame.
            Err(_) if coders.encrypted() || !whole => Ok(None),
            plan => plan,
        }
    }

    /// Plans block `block`, whose coders are `coders` and whose one file is
    /// `file`, for rings.
    #[cfg(any(unix, windows))]
    fn plan_rings(
        &self,
        source: &Arc<dyn ReadAt>,
        coders: &RingCoders,
        block: usize,
        file: usize,
        whole: bool,
    ) -> Result<Option<RingExtraction>, Error> {
        let coded = &self.archive.blocks[block];
        let properties = coded.coders[coders.lzma2].properties();
        let dict = crate::codec::lzma_turbo::lzma2_dictionary_size(properties)?;
        // A run decoder asks for a fresh ring each run, where the ordinary
        // threaded decoder keeps its workers' lent windows from run to run;
        // a dictionary the caller would lend decodes on the ordinary path.
        if u64::from(dict) >= coded.get_unpack_size()
            || self
                .limits
                .lends(crate::codec::lzma_turbo::lzma2_window_bytes(properties[0])?)
        {
            return Ok(None);
        }
        let limit = self.limits.memory_limit_bytes;
        // What the ordinary walk refuses stays refused, by it and with its
        // error: a ring can be shorter than the dictionary it is admitted for.
        let chain = || {
            coded
                .ordered_coder_iter()
                .map(|(index, coder)| (coder, coded.get_unpack_size_at_index(index)))
        };
        let input_kb = crate::decoder::INPUT_BUF_SIZE / 1024;
        if limit != u64::MAX && admit_chain(chain, &self.limits, input_kb).is_err() {
            return Ok(None);
        }
        check_block_mapping(&self.archive, block)?;
        let entry = &self.archive.files[file];
        let mut sub_streams = SubStreamsInfo {
            unpack_sizes: vec![entry.size],
            ..SubStreamsInfo::default()
        };
        if entry.has_crc {
            // A checksum no file can have is the ordinary walk's to report.
            let Ok(crc) = u32::try_from(entry.crc) else {
                return Ok(None);
            };
            sub_streams.has_crc = BitSet::full(1);
            sub_streams.crcs = vec![crc];
        }
        let own = folder_alone(&self.archive, block, vec![entry.clone()], sub_streams);
        let Some(pack) = own.block_pack_streams(0).pop() else {
            return Ok(None);
        };
        let metadata = metadata_bytes(&own);
        let Some((folder, input)) = coders.open(own, source, pack, &self.password, &self.limits)?
        else {
            return Ok(None);
        };
        // A stream with pathological reset density falls back before any file
        // is created.
        let Some(runs) = scan_runs(&folder, &input, limit)? else {
            return Ok(None);
        };
        // A lone encrypted run is decrypted beside its decode there, and among
        // others a lone run is not worth a route of its own.
        if runs.len() < 2 && (coders.encrypted() || !whole) {
            return Ok(None);
        }
        let wanted = (self.thread_count as usize).min(runs.len()).max(1);
        let workers = if limit == u64::MAX {
            wanted
        } else {
            let mut each = 0;
            for run in &runs {
                each = run.memory_required()?.max(each);
            }
            each = each.saturating_add(coders.cipher_bytes());
            let left = limit.saturating_sub(planned_bytes(metadata, &runs));
            let outputs = runs.iter().map(crate::PositionalLzma2Run::output_len);
            match ring_workers(wanted, left / each.max(1), outputs, limit) {
                Some(workers) => workers,
                None => return Ok(None),
            }
        };
        Ok(Some(RingExtraction {
            folder,
            block,
            packed_offset: pack.offset,
            encrypted: coders.encrypted(),
            runs,
            workers,
        }))
    }
}

/// The index of the one entry of block `block`, if there is one only and it is
/// a file with a stream.
#[cfg(any(unix, windows))]
fn only_file(archive: &Archive, block: usize) -> Option<usize> {
    let files = block_file_range(archive, block);
    let entry = archive.files.get(files.start)?;
    (files.len() == 1 && entry.has_stream && !entry.is_directory()).then_some(files.start)
}

/// Writes some of `bytes` at `offset` in `file`.
#[cfg(any(unix, windows))]
fn write_at(file: &File, bytes: &[u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::write_at(file, bytes, offset)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::FileExt::seek_write(file, bytes, offset)
    }
}

/// What a ring extraction's copy of its folder's metadata, `archive`, takes.
#[cfg(any(unix, windows))]
fn metadata_bytes(archive: &Archive) -> u64 {
    let coders = archive.blocks[0].coders.len();
    let metadata = size_of::<Archive>()
        + size_of::<ArchiveEntry>()
        + size_of::<Block>()
        + coders * size_of::<Coder>()
        + archive.files[0].name.len()
        + 4 * size_of::<u64>() * archive.pack_sizes.len();
    metadata as u64
}

/// What a ring extraction holds beside its workers: `metadata`, the planned
/// runs, and for each run its completion and what checking the completions
/// takes.
#[cfg(any(unix, windows))]
fn planned_bytes(metadata: u64, runs: &Vec<crate::PositionalLzma2Run>) -> u64 {
    // A completion, its one checksum record (there is one file, so no run is
    // split), a reference to put them in order, and the folded checksum.
    const COMPLETION_BYTES: usize = size_of::<crate::Lzma2RunCompletion>()
        + 2 * size_of::<crate::Lzma2RunCrc>()
        + size_of::<&crate::Lzma2RunCompletion>()
        + 32;
    metadata + runs.capacity() as u64 * RUN_BYTES + (runs.len() * COMPLETION_BYTES) as u64
}

#[cfg(all(test, feature = "compress", any(unix, windows)))]
use super::by_offset::multirun;

#[cfg(all(test, feature = "compress", any(unix, windows)))]
mod tests;

#[cfg(any(unix, windows))]
struct RingExtraction {
    folder: crate::PositionalLzma2Folder,
    block: usize,
    /// Where the folder's pack stream starts, which its errors name.
    packed_offset: u64,
    encrypted: bool,
    runs: Vec<crate::PositionalLzma2Run>,
    /// How many runs are decoded at once, which the memory limit has room for.
    workers: usize,
}

#[cfg(any(unix, windows))]
impl RingExtraction {
    fn extract(self, root: &cap_std::fs::Dir, entry: &ArchiveEntry) -> Result<(), Error> {
        use crate::util::decompress::{create_extract_entry, set_extract_times};
        use std::sync::{
            Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };

        let relative = safe_join(Path::new(""), entry.name())?;
        let file = create_extract_entry(root, entry, &relative)?
            .ok_or_else(|| Error::invalid_argument("ring destination must be a file"))?;
        let workers = self.workers;
        // A run names itself; an error names the block's pack stream, on
        // every route.
        let located = |error| as_in_order(error, self.encrypted, self.block, self.packed_offset);
        let cancel = AtomicBool::new(false);
        let next = AtomicUsize::new(0);
        let mut completions = Vec::new();
        completions
            .try_reserve_exact(self.runs.len())
            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        let completions = Mutex::new(completions);
        let first_error = Mutex::new(None);
        std::thread::scope(|scope| -> Result<(), Error> {
            let mut handles = Vec::new();
            handles
                .try_reserve_exact(workers)
                .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
            for _ in 0..workers {
                let spawned = std::thread::Builder::new().spawn_scoped(scope, || {
                    while !cancel.load(Ordering::Acquire) {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(run) = self.runs.get(index) else {
                            break;
                        };
                        let result = run.clone().decode(&cancel, &mut |offset, bytes: &[u8]| {
                            write_at(&file, bytes, offset)
                        });
                        match result {
                            Ok(done) => completions.lock().unwrap().push(done),
                            Err(error) => {
                                let mut first = first_error.lock().unwrap();
                                if first.is_none() {
                                    *first = Some(located(error));
                                }
                                cancel.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                });
                match spawned {
                    Ok(handle) => handles.push(handle),
                    Err(error) => {
                        cancel.store(true, Ordering::Release);
                        let mut first = first_error.lock().unwrap();
                        if first.is_none() {
                            *first = Some(error.into());
                        }
                        break;
                    }
                }
            }
            // Every worker is joined before the destination handle is released,
            // including spawn failure, codec failure and an unwinding worker.
            for handle in handles {
                if handle.join().is_err() {
                    cancel.store(true, Ordering::Release);
                    let mut first = first_error.lock().unwrap();
                    if first.is_none() {
                        *first = Some(Error::internal("ring worker panicked"));
                    }
                }
            }
            Ok(())
        })?;
        if let Some(error) = first_error.into_inner().unwrap() {
            return Err(error);
        }
        self.folder
            .verify_runs(&completions.into_inner().unwrap())
            .map_err(located)?;
        set_extract_times(&file, entry);
        Ok(())
    }
}
