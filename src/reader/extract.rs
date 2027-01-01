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
        #[cfg(any(unix, windows))]
        if self.rings_allowed() {
            let keyed = self.keys_kept();
            return self.walk_in_order(&mut into, |reader, block, into| {
                reader.extract_ring(block, keyed, into)
            });
        }
        self.walk_in_order(&mut into, |_, _, _| Ok(false))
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
            let pairs = runs
                .iter()
                .map(|run| run.packed_range().size.saturating_add(run.output_len()));
            match ring_workers(wanted, left / each.max(1), pairs, limit) {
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
mod tests {
    use super::*;
    use std::{io::Cursor, path::PathBuf};

    fn fixture() -> (ArchiveReader<Cursor<Vec<u8>>>, Vec<u8>) {
        let expected: Vec<_> = (0..(3 << 20) + 17)
            .map(|i| ((i * 29) ^ (i >> 7)) as u8)
            .collect();
        let bytes = multirun::archive(&[("nested/member", &expected)]);
        let source = bytes.clone();
        let mut reader = ArchiveReader::new(Cursor::new(bytes), Password::empty()).unwrap();
        reader.set_positional_source(source);
        reader.set_input_complete(true);
        reader.set_threads(4);
        (reader, expected)
    }

    #[test]
    fn file_open_enables_complete_input_ring_extraction() {
        let (source, expected) = fixture();
        let input = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(input.path(), source.source.get_ref()).unwrap();
        let mut reader = ArchiveReader::open(input.path(), Password::empty()).unwrap();
        reader.set_threads(4);
        assert!(reader.ring_extraction_plan(0).unwrap().is_some());
        let output = tempfile::tempdir().unwrap();
        reader.extract_to(output.path()).unwrap();
        assert_eq!(
            std::fs::read(output.path().join("nested/member")).unwrap(),
            expected
        );
    }

    #[test]
    fn ring_extract_uses_bounded_runs_and_matches_ordered_extraction() {
        let (mut reader, expected) = fixture();
        let plan = reader.ring_extraction_plan(0).unwrap().unwrap();
        assert!(plan.runs.len() >= 3);
        assert!(
            plan.runs
                .iter()
                .all(|run| run.memory_required().unwrap() < 1 << 20)
        );
        let ring = tempfile::tempdir().unwrap();
        reader.extract_to(ring.path()).unwrap();
        assert_eq!(
            std::fs::read(ring.path().join("nested/member")).unwrap(),
            expected
        );
        assert!(reader.lzma2_progress().is_none());
        reader.clear_positional_source();
        let ordered = tempfile::tempdir().unwrap();
        reader.extract_to(ordered.path()).unwrap();
        assert_eq!(
            std::fs::read(ordered.path().join("nested/member")).unwrap(),
            expected
        );
    }

    /// Files written from the decoder's own output match files read through
    /// the public callback, around every piece size the delivery uses, and a
    /// member whose CRC is wrong still fails the extraction.
    #[test]
    fn ordered_extract_matches_the_read_callback_and_checks_every_member() {
        use crate::{ArchiveWriter, EncoderConfiguration, NtTime, SourceReader};

        let modified = NtTime::new(133_000_000_000_000_000);
        let sizes = [
            1,
            (8 << 10) - 1,
            8 << 10,
            (8 << 10) + 1,
            100,
            64 << 10,
            (64 << 10) + 3,
            (1 << 20) + 77,
            5,
        ];
        let members: Vec<(String, Vec<u8>)> = sizes
            .iter()
            .enumerate()
            .map(|(n, &size)| {
                let bytes = (0..size).map(|i| ((i * 31) ^ (i >> 9) ^ n) as u8).collect();
                (format!("dir{}/member{n}", n % 2), bytes)
            })
            .collect();
        for method in [
            EncoderMethod::COPY,
            EncoderMethod::LZMA2,
            EncoderMethod::LZMA,
        ] {
            for solid in [true, false] {
                let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
                writer.set_content_methods(vec![EncoderConfiguration::new(method)]);
                let entry = |name: &str| {
                    let mut entry = ArchiveEntry::new_file(name);
                    entry.has_last_modified_date = true;
                    entry.last_modified_date = modified;
                    entry
                };
                if solid {
                    writer
                        .push_archive_entries(
                            members.iter().map(|(name, _)| entry(name)).collect(),
                            members
                                .iter()
                                .map(|(_, bytes)| SourceReader::new(&bytes[..]))
                                .collect(),
                        )
                        .unwrap();
                } else {
                    for (name, bytes) in &members {
                        writer
                            .push_archive_entry(entry(name), Some(&bytes[..]))
                            .unwrap();
                    }
                }
                writer
                    .push_archive_entry(entry("empty"), None::<&[u8]>)
                    .unwrap();
                let archive = writer.finish().unwrap().into_inner();

                for threads in [1, 4] {
                    let what = format!("{method:?} solid={solid} threads={threads}");
                    let mut reader =
                        ArchiveReader::new(Cursor::new(archive.clone()), Password::empty())
                            .unwrap();
                    reader.set_positional_source(archive.clone());
                    reader.set_input_complete(true);
                    reader.set_threads(threads);

                    let direct = tempfile::tempdir().unwrap();
                    reader.extract_to(direct.path()).unwrap();
                    let through_read = tempfile::tempdir().unwrap();
                    reader
                        .for_each_entries(|entry, read| {
                            let dest = through_read.path().join(entry.name());
                            crate::default_entry_extract_fn(entry, read, &dest)
                        })
                        .unwrap();
                    for dest in [direct.path(), through_read.path()] {
                        for (name, bytes) in &members {
                            let path = dest.join(name);
                            assert!(std::fs::read(&path).unwrap() == *bytes, "{what} {name}");
                            assert_eq!(
                                std::fs::metadata(&path).unwrap().modified().unwrap(),
                                modified.checked_system_time().unwrap(),
                                "{what} {name}"
                            );
                        }
                        assert_eq!(std::fs::read(dest.join("empty")).unwrap(), b"", "{what}");
                    }

                    let damaged = reader
                        .archive
                        .files
                        .iter()
                        .position(|file| file.size == (64 << 10) + 3)
                        .unwrap();
                    reader.archive.files[damaged].crc ^= 1;
                    let dest = tempfile::tempdir().unwrap();
                    let error = reader.extract_to(dest.path()).unwrap_err();
                    assert!(
                        matches!(
                            error,
                            Error::BlockDecode {
                                kind: crate::BlockErrorKind::ChecksumMismatch,
                                ..
                            }
                        ),
                        "{what}: {error:?}"
                    );
                }
            }
        }
    }

    /// A source that ends a read at each armed offset and is then interrupted
    /// there, once.
    struct Interrupting {
        bytes: Vec<u8>,
        armed: std::sync::Mutex<Vec<u64>>,
    }

    impl ReadAt for Interrupting {
        fn size(&self) -> io::Result<u64> {
            Ok(self.bytes.len() as u64)
        }
        fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
            let mut armed = self.armed.lock().unwrap();
            if let Some(at) = armed.iter().position(|&at| at == offset) {
                armed.remove(at);
                return Err(io::ErrorKind::Interrupted.into());
            }
            let next = armed.iter().filter(|&&at| at > offset).min();
            let most = next.map_or(u64::MAX, |at| at - offset);
            let len = buf.len().min(usize::try_from(most).unwrap_or(usize::MAX));
            self.bytes.read_at(&mut buf[..len], offset)
        }
    }

    /// Every walk of `archive`, whose folders start at `folders`, gives
    /// `members` when its packed reads are interrupted.
    fn check_interrupted(
        archive: Vec<u8>,
        members: &[(&str, &[u8])],
        folders: &[u64],
        positional: bool,
    ) {
        let piece = crate::codec::lzma_turbo::MT_INPUT_READ_BYTES as u64;
        // A piece's first read, the middle of one, the first read after a
        // carried header tail, and the middle of the piece that follows it.
        let points: Vec<u64> = folders
            .iter()
            .flat_map(|start| [0, 100_000, piece, piece + 40_000].map(|at| start + at))
            .collect();
        let source = Arc::new(Interrupting {
            bytes: archive,
            armed: Default::default(),
        });
        let expected: Vec<Vec<u8>> = members.iter().map(|(_, bytes)| bytes.to_vec()).collect();
        for threads in [2, 4] {
            for walk in ["extract_to", "read", "write_rest", "unordered"] {
                let what = format!("{walk} threads={threads} positional={positional}");
                let cursor = ReadAtCursor::new(Arc::clone(&source));
                let mut reader = ArchiveReader::new(cursor, Password::empty()).unwrap();
                if positional {
                    reader.set_positional_source(Arc::clone(&source));
                }
                reader.set_threads(threads);
                // Only now, so that opening the archive meets none of them.
                *source.armed.lock().unwrap() = points.clone();

                let mut got: Vec<Vec<u8>> = Vec::new();
                match walk {
                    "extract_to" => {
                        let dest = tempfile::tempdir().unwrap();
                        reader.extract_to(dest.path()).expect(&what);
                        got.extend(
                            members
                                .iter()
                                .map(|(name, _)| std::fs::read(dest.path().join(name)).unwrap()),
                        );
                    }
                    "read" => reader
                        .for_each_entries(|_, read| {
                            let mut bytes = Vec::new();
                            read.read_to_end(&mut bytes)?;
                            got.push(bytes);
                            Ok(true)
                        })
                        .expect(&what),
                    "write_rest" => reader
                        .for_each_entries_direct(|_, read| {
                            let mut bytes = Vec::new();
                            read.write_rest(&mut bytes)?;
                            got.push(bytes);
                            Ok(true)
                        })
                        .expect(&what),
                    _ => {
                        got.resize(members.len(), Vec::new());
                        let mut ended = 0;
                        reader
                            .for_each_entries_unordered(|event| {
                                match event {
                                    crate::UnorderedEntry::Data {
                                        file_index, bytes, ..
                                    } => got[file_index].extend_from_slice(bytes),
                                    crate::UnorderedEntry::End { .. } => ended += 1,
                                    crate::UnorderedEntry::Begin { .. } => {}
                                }
                                Ok(true)
                            })
                            .expect(&what);
                        assert_eq!(ended, members.len(), "{what}");
                    }
                }
                assert!(got == expected, "{what}: the bytes differ");
                let left = source.armed.lock().unwrap().clone();
                assert!(left.is_empty(), "{what}: never interrupted at {left:?}");
            }
        }
    }

    /// Bytes no coder shrinks.
    fn noise(len: usize, mut state: u32) -> Vec<u8> {
        std::iter::repeat_with(|| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state >> 24) as u8
        })
        .take(len)
        .collect()
    }

    /// An interrupted read of a parallel LZMA2 folder is tried again, and
    /// loses none of the bytes already read for the piece it was part of.
    #[test]
    fn interrupted_reads_of_a_parallel_folder_lose_nothing() {
        let piece = crate::codec::lzma_turbo::MT_INPUT_READ_BYTES;
        // Runs of four stored chunks, the last one short enough for the next
        // run's three-byte header to start two bytes before a piece ends.
        let sizes = [1 << 16, 1 << 16, 1 << 16, piece - 2 - 3 * (1 << 16) - 4 * 3];
        let plain = noise(6 * sizes.iter().sum::<usize>(), 0x9E37_79B9);
        let mut packed = Vec::new();
        let mut rest = &plain[..];
        for size in sizes.into_iter().cycle().take(6 * sizes.len()) {
            let (chunk, after) = rest.split_at(size);
            rest = after;
            packed.push(if packed.len() % (piece - 2) == 0 {
                1
            } else {
                2
            });
            packed.extend_from_slice(&((size - 1) as u16).to_be_bytes());
            packed.extend_from_slice(chunk);
        }
        packed.push(0);
        assert_eq!(packed[piece - 2], 1, "a header straddles the first piece");
        let (first, second) = plain.split_at(700_001);
        let members = [("first", first), ("second", second)];
        // A dictionary of 64 KiB, and the packed stream behind the signature
        // header.
        let archive = multirun::archive_of(&members, 8, &packed);
        check_interrupted(archive, &members, &[32], false);
    }

    /// The same with a folder a member, decoded beside each other from a
    /// positional source.
    #[test]
    fn interrupted_reads_of_folders_decoded_together_lose_nothing() {
        let members = [
            noise((3 << 20) / 2, 0x9E37_79B9),
            noise((3 << 20) / 2 + 5, 0x1234_5678),
        ];
        let members = [("first", &members[0][..]), ("second", &members[1][..])];
        let mut writer = crate::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        writer.set_content_methods(vec![EncoderMethod::LZMA2.into()]);
        for (name, bytes) in members {
            writer
                .push_archive_entry(ArchiveEntry::new_file(name), Some(bytes))
                .unwrap();
        }
        let archive = writer.finish().unwrap().into_inner();
        let second = {
            let reader = ArchiveReader::new(Cursor::new(&archive), Password::empty()).unwrap();
            32 + reader.archive().pack_sizes[0]
        };
        check_interrupted(archive, &members, &[32, second], true);
    }

    /// `extract_to`, which holds the last parent open, leaves the tree and the
    /// error that the callback route does, which resolves every path afresh.
    #[test]
    fn extract_matches_a_walk_that_holds_no_directory() {
        use crate::{ArchiveWriter, NtTime};

        fn tree(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>, Option<std::time::SystemTime>)> {
            let mut found = Vec::new();
            let mut dirs = vec![root.to_path_buf()];
            while let Some(dir) = dirs.pop() {
                for item in std::fs::read_dir(dir).unwrap() {
                    let path = item.unwrap().path();
                    let name = path.strip_prefix(root).unwrap().to_path_buf();
                    if path.is_dir() {
                        found.push((name, None, None));
                        dirs.push(path);
                    } else {
                        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
                        found.push((name, Some(std::fs::read(path).unwrap()), Some(modified)));
                    }
                }
            }
            found.sort();
            found
        }

        // A name ending in `/` is a directory entry. The flag is whether the
        // extraction succeeds.
        let cases: [(&[&str], bool); 5] = [
            (
                &[
                    "a/b/c/1", "a/b/c/2", "a/b/c/3", "a/b/4", "a/b/5", "a/b/6", "top", "a/b/c/7",
                    "a/b/c/8", "a/b/", "a/b/c/9", "a/b/c/10", "e/f/",
                ],
                true,
            ),
            (&["p/1", "q/1", "p/2", "q/2", "p/3", "q/3"], true),
            (&["d/1", "d/2", "d/3", "d"], false),
            (&["d/e/1", "d/e/2", "d/e/3", "d/e", "d/e/4"], false),
            (&["d", "d/1", "d/2"], false),
        ];
        for (names, succeeds) in cases {
            let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
            for name in names {
                if let Some(dir) = name.strip_suffix('/') {
                    writer
                        .push_archive_entry(ArchiveEntry::new_directory(dir), None::<&[u8]>)
                        .unwrap();
                    continue;
                }
                let mut entry = ArchiveEntry::new_file(name);
                entry.has_last_modified_date = true;
                entry.last_modified_date = NtTime::new(133_000_000_000_000_000);
                writer
                    .push_archive_entry(entry, Some(format!("data of {name}").as_bytes()))
                    .unwrap();
            }
            let archive = writer.finish().unwrap().into_inner();
            for threads in [1, 4] {
                let mut reader =
                    ArchiveReader::new(Cursor::new(archive.clone()), Password::empty()).unwrap();
                reader.set_positional_source(archive.clone());
                reader.set_input_complete(true);
                reader.set_threads(threads);
                let held = tempfile::tempdir().unwrap();
                let afresh = tempfile::tempdir().unwrap();
                // The second pass replaces what the first one left.
                for pass in 0..2 {
                    let what = format!("{names:?} threads={threads} pass={pass}");
                    let with = reader.extract_to(held.path()).map_err(|e| format!("{e:?}"));
                    let without = reader
                        .for_each_entries(|entry, read| {
                            let dest = afresh.path().join(entry.name());
                            crate::default_entry_extract_fn(entry, read, &dest)
                        })
                        .map_err(|e| format!("{e:?}"));
                    assert_eq!(with, without, "{what}");
                    assert_eq!(with.is_ok(), succeeds, "{what}: {with:?}");
                    assert_eq!(tree(held.path()), tree(afresh.path()), "{what}");
                }
            }
        }
    }

    #[test]
    fn ring_extract_scans_headers_with_short_reads_without_reading_payload() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Counted {
            bytes: Vec<u8>,
            step: usize,
            read: AtomicUsize,
        }
        impl ReadAt for Counted {
            fn size(&self) -> io::Result<u64> {
                Ok(self.bytes.len() as u64)
            }
            fn read_at(&self, bytes: &mut [u8], offset: u64) -> io::Result<usize> {
                let count = bytes.len().min(self.step);
                let got = self.bytes.read_at(&mut bytes[..count], offset)?;
                self.read.fetch_add(got, Ordering::Relaxed);
                Ok(got)
            }
        }
        let (mut reader, _) = fixture();
        let original = reader.ring_extraction_plan(0).unwrap().unwrap();
        let ranges: Vec<_> = original.runs.iter().map(|run| run.packed_range()).collect();
        for step in [1, 3, 64] {
            let source = Arc::new(Counted {
                bytes: reader.source.get_ref().clone(),
                step,
                read: AtomicUsize::new(0),
            });
            reader.set_positional_source(Arc::clone(&source));
            let plan = reader.ring_extraction_plan(0).unwrap().unwrap();
            assert_eq!(
                plan.runs
                    .iter()
                    .map(|run| run.packed_range())
                    .collect::<Vec<_>>(),
                ranges
            );
            assert!(
                (source.read.load(Ordering::Relaxed) as u64) < plan.folder.packed_range().size / 2
            );
        }
        let mut short = reader.source.get_ref().clone();
        short.truncate(original.folder.packed_range().end() as usize - 1);
        reader.set_positional_source(short);
        assert!(reader.ring_extraction_plan(0).is_err());
    }

    #[test]
    fn ring_extract_preserves_control_and_limit_fallbacks() {
        let (mut reader, _) = fixture();
        reader.set_input_complete(false);
        assert!(reader.ring_extraction_plan(0).unwrap().is_none());
        reader.set_input_complete(true);
        let handle = reader.lzma2_handle();
        assert!(reader.ring_extraction_plan(0).unwrap().is_none());
        drop(handle);
        assert!(reader.ring_extraction_plan(0).unwrap().is_some());
        reader.set_adaptive_lzma2(true);
        assert!(reader.ring_extraction_plan(0).unwrap().is_none());
        reader.set_adaptive_lzma2(false);
        // A limit keeps the rings where it has room for them.
        reader.limits.memory_limit_bytes = 64 << 20;
        assert!(reader.ring_extraction_plan(0).unwrap().is_some());
        reader.limits.memory_limit_bytes = 64 << 10;
        assert!(reader.ring_extraction_plan(0).unwrap().is_none());
        reader.limits.memory_limit_bytes = u64::MAX;
        reader.set_block_complete_hook(|_| {});
        assert!(reader.ring_extraction_plan(0).unwrap().is_none());
        reader.clear_block_complete_hook();
        reader.set_verify_checksums(false);
        assert!(reader.ring_extraction_plan(0).unwrap().is_none());
        reader.set_verify_checksums(true);
        assert!(reader.ring_extraction_plan(0).unwrap().is_some());
        // A dictionary the caller's limits lend decodes on the ordinary
        // path; one they keep in RAM still takes the rings.
        let heap = Arc::new(crate::window_memory::TestHeap {
            asked: std::sync::atomic::AtomicUsize::new(0),
        });
        reader.limits = reader
            .limits
            .clone()
            .with_window_allocator(Arc::clone(&heap) as Arc<dyn crate::WindowAllocator>, 0);
        assert!(reader.ring_extraction_plan(0).unwrap().is_none());
        reader.limits.max_in_ram_window_bytes = u64::MAX;
        assert!(reader.ring_extraction_plan(0).unwrap().is_some());
        assert_eq!(heap.asked.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A reader of one member of sixteen 1 MiB runs on sixteen threads, and
    /// the member.
    fn many_runs() -> (ArchiveReader<Cursor<Vec<u8>>>, Vec<u8>) {
        let expected: Vec<_> = (0..16usize << 20)
            .map(|i| ((i * 29) ^ (i >> 7) ^ (i >> 19)) as u8)
            .collect();
        let bytes = multirun::archive(&[("member", &expected)]);
        let mut reader = ArchiveReader::new(Cursor::new(bytes.clone()), Password::empty()).unwrap();
        reader.set_positional_source(bytes);
        reader.set_input_complete(true);
        reader.set_threads(16);
        (reader, expected)
    }

    /// Extracts through `plan`, and with the ordinary walk of the same reader
    /// and limit, which must give the same.
    fn check_against_ordered(
        reader: &mut ArchiveReader<Cursor<Vec<u8>>>,
        plan: RingExtraction,
        what: &str,
    ) -> Result<Vec<u8>, Error> {
        let ring = tempfile::tempdir().unwrap();
        let root = open_extract_root(ring.path()).unwrap();
        let got = plan.extract(&root, &reader.archive.files[0]);
        let source = reader.positional.take();
        let ordered = tempfile::tempdir().unwrap();
        let want = reader.extract_to(ordered.path());
        reader.positional = source;
        let kind = |error: &Error| match error {
            Error::BlockDecode {
                block_index,
                packed_offset,
                kind,
                ..
            } => (*block_index, *packed_offset, *kind),
            other => panic!("{what}: {other:?}"),
        };
        assert_eq!(
            got.as_ref().map_err(kind),
            want.as_ref().map_err(kind),
            "{what}"
        );
        got?;
        let bytes = std::fs::read(ring.path().join("member")).unwrap();
        assert!(
            bytes == std::fs::read(ordered.path().join("member")).unwrap(),
            "{what}"
        );
        Ok(bytes)
    }

    #[test]
    fn ring_extract_under_a_limit_runs_the_workers_it_has_room_for() {
        let (mut reader, expected) = many_runs();
        let plan = reader.ring_extraction_plan(0).unwrap().unwrap();
        assert_eq!((plan.runs.len(), plan.workers), (16, 16));
        let each = plan
            .runs
            .iter()
            .map(|run| run.memory_required().unwrap())
            .max()
            .unwrap();
        let beside = planned_bytes(metadata_bytes(&reader.archive), &plan.runs);
        let least = (8..16)
            .find(|&workers| {
                reader.limits.memory_limit_bytes = beside + workers * each;
                reader.ring_extraction_plan(0).unwrap().is_some()
            })
            .expect("a limit below all the rings keeps some of them");
        for workers in [least, least + 1, 16, 17] {
            for short in [0, 1] {
                let limit = beside + workers * each - short;
                reader.limits.memory_limit_bytes = limit;
                let what = format!("limit={limit}");
                let Some(plan) = reader.ring_extraction_plan(0).unwrap() else {
                    assert_eq!((workers, short), (least, 1), "{what}");
                    continue;
                };
                assert_eq!(plan.workers as u64, (workers - short).min(16), "{what}");
                assert!(
                    planned_bytes(metadata_bytes(&reader.archive), &plan.runs)
                        + plan.workers as u64 * each
                        <= limit,
                    "{what}"
                );
                let got = check_against_ordered(&mut reader, plan, &what).expect(&what);
                assert!(got == expected, "{what}");
            }
        }
        // One worker, which only a file of one run is planned with.
        let mut one = reader.ring_extraction_plan(0).unwrap().unwrap();
        one.workers = 1;
        assert!(check_against_ordered(&mut reader, one, "one").unwrap() == expected);
    }

    /// Below the ordinary walk's own requirement the rings are not tried and
    /// its refusal is returned.
    #[test]
    fn ring_extract_keeps_the_ordinary_refusal() {
        let (mut reader, _) = many_runs();
        reader.limits.memory_limit_bytes = 1 << 20;
        let dest = tempfile::tempdir().unwrap();
        let error = reader.extract_to(dest.path()).unwrap_err();
        assert!(
            matches!(&error, Error::BlockDecode { cause, .. }
                if matches!(**cause, Error::MaxMemLimited { .. })),
            "{error:?}"
        );
        reader.clear_positional_source();
        let ordinary = reader.extract_to(dest.path()).unwrap_err();
        assert_eq!(format!("{error:?}"), format!("{ordinary:?}"));
    }

    #[test]
    fn ring_extract_under_a_limit_reports_a_corrupt_run_as_without_one() {
        let (reader, _) = many_runs();
        let run = reader.ring_extraction_plan(0).unwrap().unwrap().runs[5].packed_range();
        let mut bytes = reader.source.get_ref().clone();
        // A chunk's range coder starts with a zero byte, behind a header of
        // six; anything else is corrupt.
        let at = run.offset as usize + 6;
        assert_eq!(bytes[at], 0);
        bytes[at] = 1;
        let mut reader = ArchiveReader::new(Cursor::new(bytes.clone()), Password::empty()).unwrap();
        reader.set_positional_source(bytes);
        reader.set_input_complete(true);
        reader.set_threads(16);
        let mut errors = Vec::new();
        for limit in [u64::MAX, 64 << 20, 3 << 20] {
            reader.limits.memory_limit_bytes = limit;
            let plan = reader.ring_extraction_plan(0).unwrap().unwrap();
            let error = check_against_ordered(&mut reader, plan, &format!("limit={limit}"));
            errors.push(format!("{:?}", error.unwrap_err()));
        }
        assert!(
            errors.iter().all(|error| *error == errors[0]),
            "{errors:#?}"
        );
    }

    #[test]
    fn ring_workers_must_outnumber_the_runs_the_ordinary_walk_could_have_out() {
        const MIB: u64 = 1 << 20;
        let workers = |wanted, fit, pairs: &[u64], limit| {
            ring_workers(wanted, fit, pairs.iter().copied(), limit)
        };
        let runs = [240 * MIB; 8];
        // Room for every worker wanted: as without a limit.
        assert_eq!(workers(8, 15, &runs, 512 * MIB), Some(8));
        assert_eq!(workers(1, 1, &runs[..1], 64 * MIB), Some(1));
        // Two pairs fit and a third run can decode as it arrives.
        assert_eq!(workers(8, 4, &runs, 512 * MIB), Some(4));
        assert_eq!(workers(8, 3, &runs, 512 * MIB), None);
        // No pair fits.
        assert_eq!(workers(8, 2, &runs, 128 * MIB), Some(2));
        assert_eq!(workers(8, 1, &runs, 64 * MIB), None);
        assert_eq!(workers(8, 0, &runs, 64 * MIB), None);
        // Small runs count only as many as lie together.
        let mixed = [240, 1, 240, 1, 1, 1, 240].map(|mib| mib * MIB);
        assert_eq!(workers(7, 5, &mixed, 64 * MIB), Some(5));
        assert_eq!(workers(7, 4, &mixed, 64 * MIB), None);
    }

    #[test]
    fn ring_extract_rejects_crc_damage_and_unsafe_names() {
        let (mut reader, _) = fixture();
        reader.archive.blocks[0].has_crc = true;
        reader.archive.blocks[0].crc = 0;
        let dest = tempfile::tempdir().unwrap();
        let error = reader.extract_to(dest.path()).unwrap_err();
        assert!(
            matches!(
                error,
                Error::BlockDecode {
                    block_index: 0,
                    kind: crate::BlockErrorKind::ChecksumMismatch,
                    ..
                }
            ),
            "{error:?}"
        );
        reader.archive.files[0].name = "../outside".into();
        assert!(matches!(
            reader.extract_to(dest.path()),
            Err(Error::UnsafeEntryName { .. })
        ));
    }

    #[cfg(feature = "aes256")]
    use super::super::by_offset::encrypted as fixtures;

    /// An encrypted member of several runs.
    #[cfg(feature = "aes256")]
    fn encrypted() -> (ArchiveReader<Cursor<Vec<u8>>>, Vec<u8>) {
        let expected = fixtures::sample((5 << 20) + 17, 3);
        let methods = vec![fixtures::aes(1), fixtures::runs()];
        let bytes = fixtures::write(&[(&[("member", &expected)], methods)]);
        let mut reader = ArchiveReader::new(Cursor::new(bytes.clone()), "pass".into()).unwrap();
        reader.set_positional_source(bytes);
        reader.set_input_complete(true);
        reader.set_threads(4);
        (reader, expected)
    }

    #[cfg(feature = "aes256")]
    #[test]
    fn ring_extract_takes_encrypted_runs_within_the_limit() {
        let (mut reader, expected) = encrypted();
        for threads in [2, 4, 16] {
            for limit in [u64::MAX, 64 << 20, 4 << 20, 3 << 20] {
                reader.set_threads(threads);
                reader.limits.memory_limit_bytes = limit;
                let what = format!("threads={threads} limit={limit}");
                let Some(plan) = reader.ring_extraction_plan(0).unwrap() else {
                    assert!(limit < 64 << 20, "{what}");
                    continue;
                };
                let each = plan
                    .runs
                    .iter()
                    .map(|run| run.memory_required().unwrap())
                    .max()
                    .unwrap();
                let beside = planned_bytes(metadata_bytes(&reader.archive), &plan.runs);
                assert!(beside + plan.workers as u64 * each < limit, "{what}");
                let got = check_against_ordered(&mut reader, plan, &what).expect(&what);
                assert!(got == expected, "{what}");
            }
        }
        reader.limits.memory_limit_bytes = u64::MAX;
        let before = reader.folders_decoded_by_offset();
        let dest = tempfile::tempdir().unwrap();
        reader.extract_to(dest.path()).unwrap();
        assert_eq!(reader.folders_decoded_by_offset(), before + 1);
        assert!(std::fs::read(dest.path().join("member")).unwrap() == expected);
    }

    #[cfg(feature = "aes256")]
    #[test]
    fn ring_extract_reports_encrypted_damage_as_the_ordinary_walk_does() {
        let (mut reader, _) = encrypted();
        // A checksum only the finished folder is held to.
        reader.archive.blocks[0].has_crc = true;
        reader.archive.blocks[0].crc = 1;
        let plan = reader.ring_extraction_plan(0).unwrap().unwrap();
        let error = check_against_ordered(&mut reader, plan, "checksum").unwrap_err();
        assert!(matches!(
            error,
            Error::BlockDecode {
                kind: crate::BlockErrorKind::Password,
                ..
            }
        ));
        reader.archive.blocks[0].has_crc = false;

        // A block of ciphertext inside a run.
        let run = reader.ring_extraction_plan(0).unwrap().unwrap().runs[2].packed_range();
        let mut bytes = reader.source.get_ref().clone();
        let at = 32 + (run.offset + 1024) as usize / 16 * 16;
        bytes[at] ^= 1;
        reader.source = Cursor::new(bytes.clone());
        reader.set_positional_source(bytes);
        let plan = reader.ring_extraction_plan(0).unwrap().unwrap();
        check_against_ordered(&mut reader, plan, "ciphertext").unwrap_err();

        // The wrong password, whose framing makes no sense.
        reader.password = "another".into();
        assert!(reader.ring_extraction_plan(0).unwrap().is_none());
        let dest = tempfile::tempdir().unwrap();
        let got = reader.extract_to(dest.path()).unwrap_err();
        reader.clear_positional_source();
        let want = reader.extract_to(dest.path()).unwrap_err();
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
    }

    #[cfg(unix)]
    #[test]
    fn ring_extract_reuses_link_guards_and_never_truncates_shared_inodes() {
        let (mut reader, expected) = fixture();
        let dest = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("member"), b"untouched").unwrap();
        std::os::unix::fs::symlink(outside.path(), dest.path().join("nested")).unwrap();
        assert!(reader.extract_to(dest.path()).is_err());
        std::fs::remove_file(dest.path().join("nested")).unwrap();
        std::fs::create_dir(dest.path().join("nested")).unwrap();
        std::fs::hard_link(
            outside.path().join("member"),
            dest.path().join("nested/member"),
        )
        .unwrap();
        reader.extract_to(dest.path()).unwrap();
        assert_eq!(
            std::fs::read(outside.path().join("member")).unwrap(),
            b"untouched"
        );
        assert_eq!(
            std::fs::read(dest.path().join("nested/member")).unwrap(),
            expected
        );
    }

    #[test]
    fn ring_extract_joins_workers_on_source_error_or_panic() {
        struct Source {
            bytes: Vec<u8>,
            scanner: std::thread::ThreadId,
            panic: bool,
        }
        impl ReadAt for Source {
            fn size(&self) -> io::Result<u64> {
                Ok(self.bytes.len() as u64)
            }

            fn read_at(&self, bytes: &mut [u8], offset: u64) -> io::Result<usize> {
                if std::thread::current().id() != self.scanner {
                    assert!(!self.panic, "injected worker panic");
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "injected source error",
                    ));
                }
                assert!(bytes.len() <= 64 << 10);
                self.bytes.read_at(bytes, offset)
            }
        }
        let (mut reader, _) = fixture();
        for panic in [false, true] {
            let source = Arc::new(Source {
                bytes: reader.source.get_ref().clone(),
                scanner: std::thread::current().id(),
                panic,
            });
            reader.set_positional_source(Arc::clone(&source));
            let dest = tempfile::tempdir().unwrap();
            let error = reader.extract_to(dest.path()).unwrap_err();
            if panic {
                assert!(error.to_string().contains("worker panicked"));
            } else {
                assert!(matches!(
                    error,
                    Error::BlockDecode {
                        block_index: 0,
                        kind: crate::BlockErrorKind::Io,
                        ..
                    }
                ));
            }
            reader.clear_positional_source();
            assert_eq!(
                Arc::strong_count(&source),
                1,
                "a worker retained the source"
            );
        }
    }
}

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
