//! Folders whose LZMA2 runs are decoded side by side and handed to one
//! callback by offset, for [`ArchiveReader::for_each_entries_by_offset`].

use super::*;
use crate::codec::lzma_turbo::MT_INPUT_READ_BYTES;
use crate::ordered::{Flow, JobSender};
use crate::{
    Lzma2RunCompletion, Lzma2RunCrc, PackStreamRange, PositionalLzma2Folder, PositionalLzma2Run,
};
use std::sync::atomic::{AtomicBool, Ordering};

/// Planning metadata is bounded as well as decoder buffers: a stream with
/// more dictionary resets than this takes another route.
const MAX_RUNS: usize = 4096;

/// One planned run.
pub(super) const RUN_BYTES: u64 = size_of::<PositionalLzma2Run>() as u64;

/// What one file of a folder costs a plan: its entry, size and checksum in
/// the folder's own archive, its place in the folder, and the checksum
/// segment it can add to a run, in the two vectors a segment can be in.
const FILE_BYTES: u64 = (size_of::<ArchiveEntry>()
    + size_of::<crate::SubStream>()
    + 3 * size_of::<Lzma2RunCrc>()
    + size_of::<(u64, usize)>()
    + size_of::<Option<usize>>()
    + 6 * size_of::<u64>()) as u64;

/// What one run costs the calling thread beside its plan: its completion,
/// with the segments of a run no file boundary cuts, and its queue's weight.
const RUN_RECORD_BYTES: u64 =
    (size_of::<Completed>() + 3 * size_of::<Lzma2RunCrc>() + size_of::<usize>()) as u64;

/// A run's checksum segments, once it has been decoded.
type Completed = Option<Vec<Lzma2RunCrc>>;

/// What a worker reading an encrypted folder holds while it decrypts: the key
/// schedule and the block it chains from. The bytes are decrypted in place, in
/// the input buffer a run is charged for.
const CIPHER_BYTES: u64 = 2 << 10;

/// The coders of a folder rings can decode.
pub(super) struct RingCoders {
    /// The LZMA2 coder, and the AES coder directly below it.
    pub(super) lzma2: usize,
    aes: Option<usize>,
}

/// A folder's runs, and the source they are read from.
type OpenedRing = (PositionalLzma2Folder, Arc<dyn ReadAt>);

impl RingCoders {
    /// `None` unless `block` is one LZMA2 coder, alone or reading what one AES
    /// coder decrypts, over one pack stream.
    pub(super) fn of(block: &Block) -> Option<Self> {
        let is = |coder: &Coder, method| coder.encoder_method_id() == method;
        if block.packed_streams().len() != 1
            || block.bind_pairs().len() + 1 != block.coders.len()
            || block
                .coders
                .iter()
                .any(|coder| coder.num_in_streams() != 1 || coder.num_out_streams() != 1)
        {
            return None;
        }
        let mut chain = block.ordered_coder_iter();
        let (first, bottom) = chain.next()?;
        match (block.coders.len(), chain.next()) {
            (1, _) if is(bottom, EncoderMethod::ID_LZMA2) => Some(Self {
                lzma2: first,
                aes: None,
            }),
            (2, Some((second, above)))
                if second != first
                    && is(bottom, EncoderMethod::ID_AES256_SHA256)
                    && is(above, EncoderMethod::ID_LZMA2) =>
            {
                Some(Self {
                    lzma2: second,
                    aes: Some(first),
                })
            }
            _ => None,
        }
    }

    pub(super) fn encrypted(&self) -> bool {
        self.aes.is_some()
    }

    /// What decrypting adds to a worker's memory.
    pub(super) fn cipher_bytes(&self) -> u64 {
        if self.encrypted() { CIPHER_BYTES } else { 0 }
    }

    /// The folder `block` is, as block 0 of `archive`, and what its runs are
    /// read from, with the key derived once for all of them. `None` where the
    /// walk in order is to decode it, and to report whatever is wrong with an
    /// encrypted folder's sizes, its key or the length of `source`.
    pub(super) fn open(
        &self,
        archive: Archive,
        source: &Arc<dyn ReadAt>,
        pack: PackStreamRange,
        password: &Password,
        limits: &ArchiveLimits,
    ) -> Result<Option<OpenedRing>, Error> {
        let Some(aes) = self.aes else {
            let folder = PositionalLzma2Folder::new(
                Arc::new(archive),
                Arc::clone(source),
                0,
                limits.clone(),
            )?;
            return Ok(folder.map(|folder| (folder, Arc::clone(source))));
        };
        let block = &archive.blocks[0];
        // The runs are found without reading what is in them, so the whole of
        // the ciphertext has to be there.
        let end = pack.offset.checked_add(pack.size);
        let whole =
            pack.size.is_multiple_of(16) && block.get_unpack_size_at_index(aes) <= pack.size;
        if !whole || end.is_none_or(|end| source.size().map_or(true, |size| size < end)) {
            return Ok(None);
        }
        let range = (pack.offset, pack.size);
        let Some(input) = bottom_lzma2_input(block, source, range, password, limits) else {
            return Ok(None);
        };
        let plain = Arc::clone(&input.source);
        let folder = PositionalLzma2Folder::decrypted(
            Arc::new(archive),
            input,
            0,
            self.lzma2,
            limits.clone(),
        )?;
        Ok(Some((folder, plain)))
    }
}

/// A located error of a run or of its folder as the walk in order reports it:
/// it names `block` and where its pack stream starts, and in an encrypted
/// folder damage may be the wrong password. Any other error, such as the
/// destination's, is returned as it is.
pub(super) fn as_in_order(
    error: Error,
    encrypted: bool,
    block_index: usize,
    packed_offset: u64,
) -> Error {
    match error {
        Error::BlockDecode { cause, .. } if encrypted => match *cause {
            damage @ (Error::ChecksumVerificationFailed | Error::Corrupted(_)) => {
                Error::from(io::Error::other(damage))
            }
            cause => cause,
        }
        .maybe_bad_password(true)
        .in_block(block_index, packed_offset),
        Error::BlockDecode { kind, cause, .. } => Error::BlockDecode {
            block_index,
            packed_offset,
            kind,
            cause,
        },
        error => error,
    }
}

/// Finds every run of `folder`, which is block 0 of its own archive, by
/// reading its framing from `source`, which its packed range is in, and
/// skipping its payload. `None` if there are more runs than are planned for,
/// or if the list would not fit `limit`.
pub(super) fn scan_runs(
    folder: &PositionalLzma2Folder,
    source: &Arc<dyn ReadAt>,
    limit: u64,
) -> Result<Option<Vec<PositionalLzma2Run>>, Error> {
    let packed = folder.packed_range();
    if source.size()? < packed.end() {
        return Err(
            Error::from(io::Error::from(io::ErrorKind::UnexpectedEof)).in_block(0, packed.offset)
        );
    }
    let mut scanner = folder.scanner();
    let mut input = [0u8; 64];
    let mut position = 0;
    let mut runs = Vec::new();
    while position < packed.size {
        position += scanner.skip_available_payload(packed.size - position);
        if position == packed.size {
            break;
        }
        let want = (packed.size - position).min(input.len() as u64) as usize;
        let size = loop {
            match source.read_at(&mut input[..want], packed.offset + position) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => break result.map_err(|e| Error::from(e).in_block(0, packed.offset))?,
            }
        };
        if size == 0 || size > want {
            return Err(Error::from(io::Error::from(io::ErrorKind::UnexpectedEof))
                .in_block(0, packed.offset));
        }
        let mut used = 0;
        while used < size {
            let count = scanner
                .feed(&input[used..size])
                .map_err(|e| e.in_block(0, packed.offset))?;
            if let Some(run) = scanner.next_run() {
                // A growing list holds its old storage and twice as much
                // again until it has moved.
                let growing = 3 * (runs.len() as u64 + 1) * RUN_BYTES;
                if runs.len() == MAX_RUNS || growing > limit {
                    return Ok(None);
                }
                runs.try_reserve(1)
                    .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
                runs.push(run);
            } else if count == 0 {
                return Err(
                    Error::corrupted("LZMA2 scanner made no progress").in_block(0, packed.offset)
                );
            }
            used += count;
        }
        position += size as u64;
    }
    scanner.finish().map_err(|e| e.in_block(0, packed.offset))?;
    Ok(Some(runs))
}

/// How many workers decode through rings under a memory limit, or `None` to
/// leave the folder to the ordinary walk. `wanted` is the count with no
/// limit, `fit` how many rings there is room for, and `outputs` each run's
/// unpacked bytes, in order.
///
/// Every worker decodes, checks and passes on its own run, so what decides
/// which route is faster is how many runs are decoded at once. With all the
/// workers it wants, this is the decode there is without a limit. With fewer,
/// it has to beat the most the ordinary walk could have out: that hands its
/// output over in order, and its workers read their own runs from the source
/// the rings would, so it holds every run it has out decoded, with the piece
/// being read of it. Those are consecutive runs that fit the limit together,
/// or one on its calling thread where none fits. On a tie the ordinary walk
/// has its writing beside the decode, and is kept.
pub(super) fn ring_workers(
    wanted: usize,
    fit: u64,
    outputs: impl Iterator<Item = u64> + Clone,
    limit: u64,
) -> Option<usize> {
    let workers = usize::try_from(fit).map_or(wanted, |fit| fit.min(wanted));
    if workers == wanted {
        return Some(workers);
    }
    let costs = outputs.map(|len| u128::from(len) + MT_INPUT_READ_BYTES as u128);
    let mut first = costs.clone();
    let (mut held, mut out, mut most) = (0u128, 0usize, 1usize);
    for cost in costs {
        held += cost;
        out += 1;
        while held > u128::from(limit) {
            held -= first.next().expect("no more are let go than were held");
            out -= 1;
        }
        most = most.max(out);
    }
    (workers > most).then_some(workers)
}

/// Block `block` of `archive`, which its stream map describes, alone in an
/// archive of its own: a copy of the whole archive for each folder would cost
/// their product. `files` are its entries with a stream, and `sub_streams`
/// their sizes and checksums.
pub(super) fn folder_alone(
    archive: &Archive,
    block: usize,
    files: Vec<ArchiveEntry>,
    sub_streams: SubStreamsInfo,
) -> Archive {
    let first_pack = archive.stream_map.block_first_pack_stream_index[block];
    Archive {
        pack_pos: archive.pack_pos,
        pack_sizes: vec![archive.pack_sizes[first_pack]],
        blocks: vec![archive.blocks[block].clone()],
        sub_streams_info: Some(sub_streams),
        stream_map: StreamMap {
            block_first_pack_stream_index: vec![0],
            pack_stream_offsets: vec![archive.stream_map.pack_stream_offsets[first_pack]],
            block_first_sub_stream_index: SubStreamOffsets::Identity(1),
            block_first_file_index: vec![0],
            file_block_index: vec![Some(0); files.len()],
        },
        files,
        ..Archive::default()
    }
}

/// A folder to be decoded through rings.
pub(super) struct RingFolder {
    block: usize,
    /// Where the block's pack stream starts, which its errors name.
    packed_offset: u64,
    encrypted: bool,
    output_len: u64,
    runs: Vec<PositionalLzma2Run>,
    /// Where each file with bytes starts in the folder, and its index.
    starts: Vec<(u64, usize)>,
    /// How many runs are decoded at once, which the memory limit has room for.
    workers: usize,
    /// The most bytes handed over at once.
    piece: usize,
}

impl<R: Read + Seek> ArchiveReader<R> {
    /// Whether this reader's settings allow decoding by offset at all. Live
    /// adaptive controls and completion callbacks use the existing scheduler
    /// and its full progress contract.
    pub(super) fn rings_allowed(&self) -> bool {
        self.input_complete
            && self.thread_count > 1
            && !self.adaptive_lzma2
            // No live `Lzma2Handle` may retune this decode. Counts are racy in
            // general, but the walks hold `&mut self`, so no clone can be
            // taken from the reader while they run, and a count of one means
            // that no handle exists. One dropped meanwhile only sends the
            // decode down the ordinary path, which is never wrong.
            && Arc::strong_count(&self.lzma2) == 1
            && self.verify_checksums
            && self.on_block_complete.is_none()
            && self.on_sub_stream_complete.is_none()
            && self.positional.is_some()
    }

    /// Whether the key of an encrypted folder, derived when the folder is
    /// planned, is still there when it is decoded.
    pub(super) fn keys_kept(&self) -> bool {
        #[cfg(feature = "aes256")]
        {
            crate::encryption::keys_stay_cached(
                &self.password,
                self.archive.blocks.iter().flat_map(|block| &block.coders),
            )
        }
        #[cfg(not(feature = "aes256"))]
        {
            false
        }
    }

    /// The folders of `set`, handed over by offset where they can be and as
    /// [`ArchiveReader::walk_unordered`] hands them over where not. Returns
    /// whether `each` let the walk go on.
    pub(super) fn walk_by_offset<S, F>(&mut self, set: S, each: &mut F) -> Result<bool, Error>
    where
        S: FolderSet,
        F: FnMut(UnorderedEntry<'_>) -> Result<bool, Error>,
    {
        if !self.rings_allowed() {
            return self.walk_unordered(set, each);
        }
        self.check_stream_map()?;
        let keyed = self.keys_kept();
        // Folders passed over, which the other walk plans and decodes
        // together before the next folder that is not.
        let mut others: Vec<usize> = Vec::new();
        for phase in self.unordered_phases(set) {
            let (folders, at_once) = match phase {
                UnorderedPhase::Ordered(FolderPhase::Alone { block }) => (block..block + 1, 0),
                UnorderedPhase::Unordered {
                    blocks,
                    workers,
                    threads_per_folder,
                    ..
                } if workers < self.thread_count => (blocks, workers * threads_per_folder),
                UnorderedPhase::Ordered(FolderPhase::Parallel { blocks, .. })
                | UnorderedPhase::Unordered { blocks, .. } => {
                    others.extend(blocks.map(|position| set.block(position)));
                    continue;
                }
            };
            for block in folders.map(|position| set.block(position)) {
                // One after another must be no narrower than side by side.
                let wide = |ring: &RingFolder| {
                    ring.workers > at_once as usize || ring.workers == self.thread_count as usize
                };
                let ring = if keyed || !self.archive.blocks[block].is_encrypted() {
                    self.ring_folder(block).filter(wide)
                } else {
                    None
                };
                let Some(mut ring) = ring else {
                    others.push(block);
                    continue;
                };
                if !others.is_empty() {
                    // The plan is the limit's too, so it is not held through
                    // another decode.
                    drop(ring);
                    if !self.walk_unordered(ChosenFolders(&others), each)? {
                        return Ok(false);
                    }
                    others.clear();
                    let Some(again) = self.ring_folder(block) else {
                        others.push(block);
                        continue;
                    };
                    ring = again;
                }
                let (started, outcome) = self.decode_ring_folder(ring, each);
                self.decoded_by_offset += u64::from(started);
                let go_on = match outcome? {
                    Some(go_on) => go_on,
                    // Not one worker could be started, and nothing was said.
                    None => self.walk_unordered(ChosenFolders(&[block]), each)?,
                };
                if !go_on {
                    return Ok(false);
                }
            }
        }
        if others.is_empty() {
            return Ok(true);
        }
        self.walk_unordered(ChosenFolders(&others), each)
    }

    /// Plans block `block` for rings, or `None` to leave it to the other
    /// walk: also where planning met an error, which that walk then meets
    /// and reports after the bytes before it.
    fn ring_folder(&self, block: usize) -> Option<RingFolder> {
        self.ring_folder_beside(block, 0)
    }

    /// [`Self::ring_folder`] for a callback that holds `per_entry` bytes for
    /// each entry, which the limit has to cover too.
    pub(super) fn ring_folder_beside(&self, block: usize, per_entry: u64) -> Option<RingFolder> {
        let source = self.positional.as_ref()?;
        let archive = &self.archive;
        check_block_mapping(archive, block).ok()?;
        let coded = &archive.blocks[block];
        let coders = RingCoders::of(coded)?;
        let properties = coded.coders[coders.lzma2].properties();
        let dict = crate::codec::lzma_turbo::lzma2_dictionary_size(properties).ok()?;
        let window = crate::codec::lzma_turbo::lzma2_window_bytes(properties[0]).ok()?;
        let output_len = coded.get_unpack_size();
        if u64::from(dict) >= output_len || self.limits.lends(window) {
            return None;
        }
        let limit = self.limits.memory_limit_bytes;
        // What the other walk refuses stays refused, by it and with its
        // error: a ring can be shorter than the dictionary it is admitted for.
        let chain = || {
            coded
                .ordered_coder_iter()
                .map(|(index, coder)| (coder, coded.get_unpack_size_at_index(index)))
        };
        if limit != u64::MAX
            && admit_chain(chain, &self.limits, crate::decoder::INPUT_BUF_SIZE / 1024).is_err()
        {
            return None;
        }

        let range = block_file_range(archive, block);
        let files = &archive.files[range.clone()];
        let count = files.iter().filter(|file| file.has_stream).count();
        // Refused in its turn by the other walk.
        if count != coded.num_unpack_sub_streams
            || files.iter().any(|file| {
                !(file.has_stream && file.size > 0)
                    && empty_file_crc_mismatch(file, self.verify_checksums)
            })
        {
            return None;
        }
        const BLOCK_BYTES: u64 =
            (size_of::<Archive>() + size_of::<Block>() + 2 * size_of::<Coder>() + 1024) as u64;
        let fixed = BLOCK_BYTES + count as u64 * FILE_BYTES + files.len() as u64 * per_entry;
        if fixed > limit {
            return None;
        }

        // The folder's files have no names here and nothing for a checksum:
        // their checksums are compared on the calling thread, as their runs
        // come in.
        let mut starts = Vec::new();
        starts.try_reserve_exact(count).ok()?;
        let mut entries = Vec::new();
        entries.try_reserve_exact(count).ok()?;
        let mut sizes = Vec::new();
        sizes.try_reserve_exact(count).ok()?;
        let mut start = 0u64;
        for (index, file) in range.clone().zip(files) {
            if !file.has_stream {
                continue;
            }
            if file.size > 0 {
                starts.push((start, index));
            }
            start = start.checked_add(file.size)?;
            sizes.push(file.size);
            entries.push(ArchiveEntry {
                has_stream: true,
                size: file.size,
                ..ArchiveEntry::default()
            });
        }
        let sub_streams = SubStreamsInfo {
            unpack_sizes: sizes,
            ..SubStreamsInfo::default()
        };
        let own = folder_alone(archive, block, entries, sub_streams);
        let pack = own.block_pack_streams(0).pop()?;
        let (folder, input) = coders
            .open(own, source, pack, &self.password, &self.limits)
            .ok()??;
        let runs = scan_runs(&folder, &input, limit - fixed).ok()??;
        if runs.len() < 2 {
            return None;
        }

        let longest = runs.iter().map(PositionalLzma2Run::output_len).max()?;
        let piece = longest.min(FOLDER_CHUNK_BYTES as u64) as usize;
        let wanted = (self.thread_count as usize).min(runs.len());
        let workers = if limit == u64::MAX {
            wanted
        } else {
            let mut each = 0;
            for run in &runs {
                each = run.memory_required().ok()?.max(each);
            }
            // A worker's ring, what it has queued and the piece it is
            // filling; and, once, the piece the callback is reading.
            let each = each
                .saturating_add(coders.cipher_bytes())
                .saturating_add(queue_bytes(piece) as u64)
                .saturating_add(piece as u64);
            let planned =
                fixed + runs.capacity() as u64 * RUN_BYTES + runs.len() as u64 * RUN_RECORD_BYTES;
            let left = limit.saturating_sub(planned.saturating_add(piece as u64));
            let outputs = runs.iter().map(PositionalLzma2Run::output_len);
            ring_workers(wanted, left / each, outputs, limit)?
        };
        Some(RingFolder {
            block,
            packed_offset: pack.offset,
            encrypted: coders.encrypted(),
            output_len,
            runs,
            starts,
            workers,
            piece,
        })
    }

    /// Decodes a planned folder, handing its entries to `each`. Returns
    /// whether the decode started, which the caller counts, and whether `each`
    /// let the walk go on, or `None`, having handed nothing over, if not one
    /// worker could be started.
    pub(super) fn decode_ring_folder<F>(
        &self,
        ring: RingFolder,
        each: &mut F,
    ) -> (bool, Result<Option<bool>, Error>)
    where
        F: FnMut(UnorderedEntry<'_>) -> Result<bool, Error>,
    {
        // The plan has the whole memory limit: nothing stays parked beside
        // its rings.
        self.reader_slot.clear();
        self.lzma2.set_block_index(ring.block);
        let archive = &self.archive;
        let mut taken = match TakenFolder::new(archive, &ring) {
            Ok(taken) => taken,
            Err(error) => return (false, Err(error)),
        };
        let cancel = AtomicBool::new(false);
        // The earliest run that failed, and the caller's own error or
        // `false`, which end the walk whichever run they came from.
        let mut failed: Option<(usize, Error)> = None;
        let mut caller: Option<Result<bool, Error>> = None;
        let started = crate::ordered::run_unordered(
            ring.runs.len(),
            ring.workers,
            queue_bytes(ring.piece),
            &|| ring.workers,
            |job, tx| decode_run(&ring.runs[job], ring.piece, &cancel, tx),
            |job, message| {
                let (at, error) = match taken.take(job, message, each) {
                    Ok(true) => return Flow::Go,
                    Ok(false) => {
                        caller = Some(Ok(false));
                        cancel.store(true, Ordering::Release);
                        return Flow::Stop;
                    }
                    Err((_, Fail::Caller(error))) => {
                        caller = Some(Err(error));
                        cancel.store(true, Ordering::Release);
                        return Flow::Stop;
                    }
                    Err((at, Fail::Folder(error))) => (at, error),
                };
                if failed.as_ref().is_none_or(|(before, _)| at < *before) {
                    failed = Some((at, error));
                }
                Flow::HaltAfter(at)
            },
        );
        let outcome = if let Some(outcome) = caller {
            outcome.map(Some)
        } else if let Some((_, error)) = failed {
            Err(error)
        } else if started.is_none() {
            Ok(None)
        } else {
            match taken.finish(each) {
                Ok(go_on) => Ok(Some(go_on)),
                Err(Fail::Caller(error) | Fail::Folder(error)) => Err(error),
            }
        };
        (started.is_some(), outcome)
    }
}

/// What one run may have queued for the callback: two pieces.
fn queue_bytes(piece: usize) -> usize {
    2 * (piece + FOLDER_MESSAGE_WEIGHT)
}

/// What a worker tells the calling thread about the run it is decoding.
enum RunMessage {
    /// Decoded bytes at an offset in the folder.
    Data(u64, Vec<u8>),
    /// The run is decoded, and all of it has been sent.
    Done(Lzma2RunCompletion),
    Failed(Error),
}

/// Decodes `run`, sending its output in pieces of `piece` bytes.
fn decode_run<T: JobSender<RunMessage>>(
    run: &PositionalLzma2Run,
    piece: usize,
    cancel: &AtomicBool,
    tx: &mut T,
) {
    let end = run.output_offset() + run.output_len();
    // The piece being filled, where it starts and how long it will be.
    let mut held = Vec::new();
    let mut start = 0;
    let mut whole = 0;
    let mut cancelled = false;
    let result = run.clone().decode(cancel, &mut |offset, bytes: &[u8]| {
        if held.is_empty() {
            start = offset;
            whole = end.saturating_sub(offset).min(piece as u64) as usize;
            held.try_reserve_exact(whole)
                .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        }
        let size = bytes.len().min(whole - held.len());
        held.extend_from_slice(&bytes[..size]);
        if held.len() == whole {
            let message = RunMessage::Data(start, std::mem::take(&mut held));
            if tx.send(message, whole + FOLDER_MESSAGE_WEIGHT).is_err() {
                cancelled = true;
                return Err(io::Error::other("the walk stopped"));
            }
        }
        Ok(size)
    });
    if cancelled {
        return;
    }
    let message = match result {
        Ok(done) => RunMessage::Done(done),
        Err(error) => RunMessage::Failed(error),
    };
    let _ = tx.send(message, FOLDER_MESSAGE_WEIGHT);
}

/// Where a folder decoded through rings stands on the calling thread.
///
/// Checksums are joined in folder order as far as the runs from the first
/// one on are decoded, and a file is ended as they pass its last byte.
struct TakenFolder<'a> {
    archive: &'a Archive,
    block: usize,
    packed_offset: u64,
    encrypted: bool,
    output_len: u64,
    /// The folder's files, and the next to begin and to end among them.
    end: usize,
    begun: usize,
    ended: usize,
    starts: &'a [(u64, usize)],
    /// Runs decoded and not yet joined.
    completed: Vec<Completed>,
    /// How many runs are joined, and how many bytes that is.
    joined: usize,
    position: u64,
    /// The checksums of the folder and of the next file to end, so far.
    folder_crc: u32,
    file_crc: u32,
    file_len: u64,
}

impl<'a> TakenFolder<'a> {
    fn new(archive: &'a Archive, ring: &'a RingFolder) -> Result<Self, Error> {
        let files = block_file_range(archive, ring.block);
        let mut completed = Vec::new();
        completed
            .try_reserve_exact(ring.runs.len())
            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        completed.resize_with(ring.runs.len(), || None);
        Ok(Self {
            archive,
            block: ring.block,
            packed_offset: ring.packed_offset,
            encrypted: ring.encrypted,
            output_len: ring.output_len,
            end: files.end,
            begun: files.start,
            ended: files.start,
            starts: &ring.starts,
            completed,
            joined: 0,
            position: 0,
            folder_crc: 0,
            file_crc: 0,
            file_len: 0,
        })
    }

    /// Takes run `job`'s next message, `None` once its worker is done with
    /// it. Returns whether `each` said to go on; a failure comes with the run
    /// it belongs to.
    fn take<F>(
        &mut self,
        job: usize,
        message: Option<RunMessage>,
        each: &mut F,
    ) -> Result<bool, (usize, Fail)>
    where
        F: FnMut(UnorderedEntry<'_>) -> Result<bool, Error>,
    {
        match message {
            Some(RunMessage::Data(offset, bytes)) => {
                self.data(offset, &bytes, each).map_err(|fail| (job, fail))
            }
            Some(RunMessage::Done(done)) => {
                self.completed[job] = Some(done.checks);
                while let Some(checks) = self.completed.get_mut(self.joined).and_then(Option::take)
                {
                    let run = self.joined;
                    self.joined += 1;
                    for check in checks {
                        if !self.join(check, each).map_err(|fail| (run, fail))? {
                            return Ok(false);
                        }
                    }
                }
                Ok(true)
            }
            Some(RunMessage::Failed(error)) => Err((job, self.fail(error))),
            None if job < self.joined || self.completed[job].is_some() => Ok(true),
            None => Err((job, Fail::Folder(lost_folder(self.archive, self.block)))),
        }
    }

    /// `error` as this folder's, whose run named itself.
    fn fail(&self, error: Error) -> Fail {
        let error = match error {
            Error::ChecksumVerificationFailed => folded_mismatch(self.encrypted),
            error => as_in_order(error, self.encrypted, self.block, self.packed_offset),
        };
        Fail::Folder(error.in_block(self.block, self.packed_offset))
    }

    /// Begins the files before `until` that have not begun.
    fn begin<F>(&mut self, until: usize, each: &mut F) -> Result<bool, Fail>
    where
        F: FnMut(UnorderedEntry<'_>) -> Result<bool, Error>,
    {
        while self.begun < until {
            let file_index = self.begun;
            self.begun += 1;
            let entry = &self.archive.files[file_index];
            if !each(UnorderedEntry::Begin { file_index, entry }).map_err(Fail::Caller)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Ends the next file.
    fn end_next<F>(&mut self, each: &mut F) -> Result<bool, Fail>
    where
        F: FnMut(UnorderedEntry<'_>) -> Result<bool, Error>,
    {
        let file_index = self.ended;
        self.ended += 1;
        Ok(self.begin(self.ended, each)?
            && each(UnorderedEntry::End { file_index }).map_err(Fail::Caller)?)
    }

    /// Hands over `bytes`, cut where files meet.
    fn data<F>(&mut self, mut offset: u64, mut bytes: &[u8], each: &mut F) -> Result<bool, Fail>
    where
        F: FnMut(UnorderedEntry<'_>) -> Result<bool, Error>,
    {
        let starts = self.starts;
        let mut next = starts.partition_point(|&(start, _)| start <= offset);
        while !bytes.is_empty() {
            let (start, file_index) = starts[next - 1];
            let until = starts
                .get(next)
                .map_or(self.output_len, |&(start, _)| start);
            let size = (until - offset).min(bytes.len() as u64) as usize;
            let (piece, rest) = bytes.split_at(size);
            if !self.begin(file_index + 1, each)?
                || !each(UnorderedEntry::Data {
                    file_index,
                    offset: offset - start,
                    bytes: piece,
                })
                .map_err(Fail::Caller)?
            {
                return Ok(false);
            }
            offset += size as u64;
            bytes = rest;
            next += 1;
        }
        Ok(true)
    }

    /// Joins the next checksum segment, ending the file it completes. The
    /// folder's last file waits for [`Self::finish`].
    fn join<F>(&mut self, check: Lzma2RunCrc, each: &mut F) -> Result<bool, Fail>
    where
        F: FnMut(UnorderedEntry<'_>) -> Result<bool, Error>,
    {
        if !self.end_empty(each)? {
            return Ok(false);
        }
        // Segments are cut where files meet, so each belongs to one file.
        let size = match self.archive.files.get(self.ended) {
            Some(file) if self.ended < self.end => file.size,
            _ => return Err(self.fail(Error::ChecksumVerificationFailed)),
        };
        if check.offset != self.position || check.len > size - self.file_len {
            return Err(self.fail(Error::ChecksumVerificationFailed));
        }
        self.position += check.len;
        self.file_len += check.len;
        self.folder_crc = crate::crc32_combine(self.folder_crc, check.crc32, check.len);
        self.file_crc = crate::crc32_combine(self.file_crc, check.crc32, check.len);
        if self.file_len < size {
            return Ok(true);
        }
        let file = &self.archive.files[self.ended];
        if file.has_crc && u64::from(self.file_crc) != file.crc {
            return Err(self.fail(Error::ChecksumVerificationFailed));
        }
        self.file_crc = 0;
        self.file_len = 0;
        if self.position == self.output_len {
            return Ok(true);
        }
        Ok(self.end_next(each)? && self.end_empty(each)?)
    }

    /// Ends the files with no bytes that are next to end. The plan refused a
    /// folder in which one of them states another checksum than nothing's.
    fn end_empty<F>(&mut self, each: &mut F) -> Result<bool, Fail>
    where
        F: FnMut(UnorderedEntry<'_>) -> Result<bool, Error>,
    {
        while self.ended < self.end {
            let file = &self.archive.files[self.ended];
            if file.has_stream && file.size > 0 {
                break;
            }
            if !self.end_next(each)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Checks the folder once every run is joined, and ends what is left.
    fn finish<F>(&mut self, each: &mut F) -> Result<bool, Fail>
    where
        F: FnMut(UnorderedEntry<'_>) -> Result<bool, Error>,
    {
        if self.joined != self.completed.len() || self.position != self.output_len {
            return Err(Fail::Folder(lost_folder(self.archive, self.block)));
        }
        let block = &self.archive.blocks[self.block];
        if block.has_crc && u64::from(self.folder_crc) != block.crc {
            return Err(self.fail(Error::ChecksumVerificationFailed));
        }
        while self.ended < self.end {
            if !self.end_next(each)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[cfg(all(test, feature = "compress"))]
#[path = "../../tests/support/multirun.rs"]
pub(super) mod multirun;

/// Encrypted folders of several runs, for these tests and `extract.rs`'s.
#[cfg(all(test, feature = "compress", feature = "aes256"))]
pub(super) mod encrypted;

#[cfg(all(test, feature = "compress"))]
mod tests;
