//! Folders whose LZMA2 runs are decoded side by side and handed to one
//! callback by offset, for [`ArchiveReader::for_each_entries_by_offset`].

use super::*;
use crate::ordered::{Flow, JobSender};
use crate::{Lzma2RunCompletion, Lzma2RunCrc, PositionalLzma2Folder, PositionalLzma2Run};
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

/// Finds every run of `folder`, which is block 0 of its own archive, by
/// reading its framing from `source` and skipping its payload. `None` if
/// there are more runs than are planned for, or if the list would not fit
/// `limit`.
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
/// limit, `fit` how many rings there is room for, and `pairs` each run's
/// packed and unpacked bytes together, in order.
///
/// Every worker decodes, checks and passes on its own run, so what decides
/// which route is faster is how many runs are decoded at once. With all the
/// workers it wants, this is the decode there is without a limit. With fewer,
/// it has to beat the most the ordinary walk could have out: that hands its
/// output over in order and holds the packed and unpacked bytes of every run
/// it has out, so those are consecutive runs that fit the limit together, and
/// one more may decode on its calling thread as it arrives. On a tie the
/// ordinary walk has its reading and writing beside the decode, and is kept.
pub(super) fn ring_workers(
    wanted: usize,
    fit: u64,
    pairs: impl Iterator<Item = u64> + Clone,
    limit: u64,
) -> Option<usize> {
    let workers = usize::try_from(fit).map_or(wanted, |fit| fit.min(wanted));
    if workers == wanted {
        return Some(workers);
    }
    let mut first = pairs.clone();
    let (mut held, mut out, mut most) = (0u128, 0usize, 0usize);
    for pair in pairs {
        held += u128::from(pair);
        out += 1;
        while held > u128::from(limit) {
            held -= u128::from(first.next().expect("no more are let go than were held"));
            out -= 1;
        }
        most = most.max(out);
    }
    (workers > most + 1).then_some(workers)
}

/// A folder to be decoded through rings.
struct RingFolder {
    block: usize,
    /// Where the block's pack stream starts, which its errors name.
    packed_offset: u64,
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
    /// Whether this reader's settings allow decoding by offset at all: the
    /// conditions [`ArchiveReader::extract_to`] sets for its own ring route,
    /// with the same meaning.
    fn rings_allowed(&self) -> bool {
        self.input_complete
            && self.thread_count > 1
            && !self.adaptive_lzma2
            // No live `Lzma2Handle`: `&mut self` is held, so none can appear.
            && Arc::strong_count(&self.lzma2) == 1
            && self.verify_checksums
            && self.on_block_complete.is_none()
            && self.on_sub_stream_complete.is_none()
            && self.positional.is_some()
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
                let Some(mut ring) = self.ring_folder(block).filter(wide) else {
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
                let go_on = match self.decode_ring_folder(ring, each)? {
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
        let source = self.positional.as_ref()?;
        let archive = &self.archive;
        check_block_mapping(archive, block).ok()?;
        let coded = &archive.blocks[block];
        if coded.coders.len() != 1 || coded.coders[0].encoder_method_id() != EncoderMethod::ID_LZMA2
        {
            return None;
        }
        let properties = coded.coders[0].properties();
        let dict = crate::codec::lzma_turbo::lzma2_dictionary_size(properties).ok()?;
        let window = crate::codec::lzma_turbo::lzma2_window_bytes(properties[0]).ok()?;
        let output_len = coded.get_unpack_size();
        if u64::from(dict) >= output_len || self.limits.lends(window) {
            return None;
        }
        let limit = self.limits.memory_limit_bytes;
        // What the other walk refuses stays refused, by it and with its
        // error: a ring can be shorter than the dictionary it is admitted for.
        let coder = || std::iter::once((&coded.coders[0], output_len));
        if limit != u64::MAX
            && admit_chain(coder, &self.limits, crate::decoder::INPUT_BUF_SIZE / 1024).is_err()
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
            (size_of::<Archive>() + size_of::<Block>() + size_of::<Coder>() + 1024) as u64;
        let fixed = BLOCK_BYTES + count as u64 * FILE_BYTES;
        if fixed > limit {
            return None;
        }

        // The folder alone in an archive of its own, its files without names
        // and with nothing for a checksum: a copy of the whole archive for
        // each folder would cost their product, and the files' checksums are
        // compared on the calling thread, as their runs come in.
        let first_pack = archive.stream_map.block_first_pack_stream_index[block];
        let mut own = Archive {
            pack_pos: archive.pack_pos,
            pack_sizes: vec![archive.pack_sizes[first_pack]],
            blocks: vec![coded.clone()],
            ..Archive::default()
        };
        let mut starts = Vec::new();
        starts.try_reserve_exact(count).ok()?;
        own.files.try_reserve_exact(count).ok()?;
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
            own.files.push(ArchiveEntry {
                has_stream: true,
                size: file.size,
                ..ArchiveEntry::default()
            });
        }
        own.sub_streams_info = Some(SubStreamsInfo {
            unpack_sizes: sizes,
            ..SubStreamsInfo::default()
        });
        own.stream_map = StreamMap {
            block_first_pack_stream_index: vec![0],
            pack_stream_offsets: vec![archive.stream_map.pack_stream_offsets[first_pack]],
            block_first_sub_stream_index: SubStreamOffsets::Identity(1),
            block_first_file_index: vec![0],
            file_block_index: vec![Some(0); count],
        };
        let folder =
            PositionalLzma2Folder::new(Arc::new(own), Arc::clone(source), 0, self.limits.clone())
                .ok()??;
        let runs = scan_runs(&folder, source, limit - fixed).ok()??;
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
                .saturating_add(queue_bytes(piece) as u64)
                .saturating_add(piece as u64);
            let planned =
                fixed + runs.capacity() as u64 * RUN_BYTES + runs.len() as u64 * RUN_RECORD_BYTES;
            let left = limit.saturating_sub(planned.saturating_add(piece as u64));
            let pairs = runs
                .iter()
                .map(|run| run.packed_range().size.saturating_add(run.output_len()));
            ring_workers(wanted, left / each, pairs, limit)?
        };
        Some(RingFolder {
            block,
            packed_offset: folder.packed_range().offset,
            output_len,
            runs,
            starts,
            workers,
            piece,
        })
    }

    /// Decodes a planned folder, handing its entries to `each`. Returns
    /// whether `each` let the walk go on, or `None`, having handed nothing
    /// over, if not one worker could be started.
    fn decode_ring_folder<F>(
        &mut self,
        ring: RingFolder,
        each: &mut F,
    ) -> Result<Option<bool>, Error>
    where
        F: FnMut(UnorderedEntry<'_>) -> Result<bool, Error>,
    {
        self.lzma2.set_block_index(ring.block);
        let archive = &self.archive;
        let mut taken = TakenFolder::new(archive, &ring)?;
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
        if let Some(outcome) = caller {
            return outcome.map(Some);
        }
        if let Some((_, error)) = failed {
            return Err(error);
        }
        if started.is_none() {
            return Ok(None);
        }
        match taken.finish(each) {
            Ok(go_on) => Ok(Some(go_on)),
            Err(Fail::Caller(error) | Fail::Folder(error)) => Err(error),
        }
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
        Fail::Folder(match error {
            Error::BlockDecode { kind, cause, .. } => Error::BlockDecode {
                block_index: self.block,
                packed_offset: self.packed_offset,
                kind,
                cause,
            },
            error => error.in_block(self.block, self.packed_offset),
        })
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

#[cfg(all(test, feature = "compress"))]
mod tests {
    use super::*;
    use crate::encoder_options::Lzma2Options;
    use crate::{ArchiveWriter, BlockErrorKind, SourceReader};
    use std::io::Cursor;

    const MIB: usize = 1 << 20;

    type Reader = ArchiveReader<Cursor<Vec<u8>>>;
    type Setting = (&'static str, fn(&mut Reader));

    /// Bytes that compress, different for every seed.
    fn sample(len: usize, seed: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i * 29) ^ (i >> 7) ^ (i >> 19) ^ (seed * 77)) as u8)
            .collect()
    }

    fn open(bytes: &[u8], threads: u32, limit: u64) -> Reader {
        let mut reader =
            ArchiveReader::new(Cursor::new(bytes.to_vec()), Password::empty()).unwrap();
        reader.set_positional_source(bytes.to_vec());
        reader.set_input_complete(true);
        reader.set_threads(threads);
        reader.limits.memory_limit_bytes = limit;
        reader
    }

    /// Files of one folder: within a run, across several, and ending where a
    /// run does.
    fn members() -> Vec<(&'static str, Vec<u8>)> {
        [
            ("a", 10),
            ("b", 300_000),
            ("c", 2 * MIB + 5),
            ("d", MIB - 300_015),
            ("e", 1),
            ("f", 4 * MIB + 77),
        ]
        .into_iter()
        .enumerate()
        .map(|(seed, (name, len))| (name, sample(len, seed)))
        .collect()
    }

    fn one_folder(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let members: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(name, bytes)| (*name, &bytes[..]))
            .collect();
        multirun::archive(&members)
    }

    /// What a walk handed over, put together as its contract says it may be.
    #[derive(Default, PartialEq)]
    struct Heard {
        /// The bytes of each entry begun, and how many of them came.
        files: std::collections::BTreeMap<usize, (Vec<u8>, usize)>,
        begun: Vec<usize>,
        ended: Vec<usize>,
    }

    fn take(heard: &mut Heard, event: UnorderedEntry<'_>) {
        match event {
            UnorderedEntry::Begin { file_index, entry } => {
                let bytes = vec![0; entry.size as usize];
                assert!(heard.files.insert(file_index, (bytes, 0)).is_none());
                heard.begun.push(file_index);
            }
            UnorderedEntry::Data {
                file_index,
                offset,
                bytes,
            } => {
                assert!(!heard.ended.contains(&file_index), "bytes after an end");
                let (file, got) = heard.files.get_mut(&file_index).expect("begun");
                let at = offset as usize;
                file[at..at + bytes.len()].copy_from_slice(bytes);
                *got += bytes.len();
            }
            UnorderedEntry::End { file_index } => {
                let (file, got) = &heard.files[&file_index];
                assert_eq!(*got, file.len(), "file {file_index} ended early");
                assert!(!heard.ended.contains(&file_index));
                heard.ended.push(file_index);
            }
        }
    }

    fn by_offset(reader: &mut Reader) -> (Heard, Result<(), Error>) {
        let mut heard = Heard::default();
        let result = reader.for_each_entries_by_offset(|event| {
            take(&mut heard, event);
            Ok(true)
        });
        (heard, result)
    }

    fn in_order(reader: &mut Reader) -> (Heard, Result<(), Error>) {
        let mut heard = Heard::default();
        let result = reader.for_each_entries_unordered(|event| {
            take(&mut heard, event);
            Ok(true)
        });
        (heard, result)
    }

    /// Both walks of `reader`, which must succeed and give the same files.
    fn assert_same(reader: &mut Reader, what: &str) -> Heard {
        let (got, result) = by_offset(reader);
        result.unwrap_or_else(|error| panic!("{what}: {error:?}"));
        let (want, result) = in_order(reader);
        result.unwrap();
        assert!(got.files == want.files, "{what}");
        let sorted = |ended: &[usize]| {
            let mut ended = ended.to_vec();
            ended.sort_unstable();
            ended
        };
        assert_eq!(sorted(&got.ended), sorted(&want.ended), "{what}");
        assert_eq!(got.ended.len(), reader.archive.files.len(), "{what}");
        got
    }

    fn place(error: &Error) -> (usize, u64, BlockErrorKind) {
        match error {
            Error::BlockDecode {
                block_index,
                packed_offset,
                kind,
                ..
            } => (*block_index, *packed_offset, *kind),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn several_files_of_one_folder_match_the_walk_in_order() {
        let members = members();
        let bytes = one_folder(&members);
        for threads in [1, 2, 3, 16] {
            for limit in [u64::MAX, 1 << 30, 16 << 20, 6 << 20] {
                let mut reader = open(&bytes, threads, limit);
                let what = format!("threads={threads} limit={limit}");
                if threads > 1 && limit >= 1 << 30 {
                    let ring = reader.ring_folder(0).expect(&what);
                    assert_eq!(ring.workers, ring.runs.len().min(threads as usize));
                }
                let heard = assert_same(&mut reader, &what);
                assert_eq!(heard.begun, [0, 1, 2, 3, 4, 5], "{what}");
                assert_eq!(heard.ended, [0, 1, 2, 3, 4, 5], "{what}");
                for (index, (_, bytes)) in members.iter().enumerate() {
                    assert!(heard.files[&index].0 == *bytes, "{what}");
                }
            }
        }
    }

    #[test]
    fn a_limit_sets_the_workers_and_covers_what_they_hold() {
        use lzma_turbo::{LzmaEncProps, encode_lzma2};

        let data = vec![7u8; 36 * MIB];
        let props = LzmaEncProps::new().with_level(1).with_dict_size(1 << 16);
        let mut packed = Vec::new();
        let mut property = 0;
        for run in data.chunks(6 * MIB) {
            let (prop, mut bytes) = encode_lzma2(run, &props).unwrap();
            assert_eq!(bytes.pop(), Some(0));
            packed.extend(bytes);
            property = prop;
        }
        packed.push(0);
        let bytes = multirun::archive_of(&[("member", &data)], property, &packed);

        // Two whole runs fit 16 MiB in order, and four windows with theirs.
        for (limit, workers) in [(64usize, Some(6)), (16, Some(4)), (4, None)] {
            let limit = (limit * MIB) as u64;
            let mut reader = open(&bytes, 8, limit);
            let ring = reader.ring_folder(0);
            assert_eq!(ring.as_ref().map(|ring| ring.workers), workers);
            if let Some(ring) = ring {
                let window = ring
                    .runs
                    .iter()
                    .map(|run| run.memory_required().unwrap())
                    .max()
                    .unwrap();
                let each = window + (queue_bytes(ring.piece) + ring.piece) as u64;
                assert!(ring.workers as u64 * each + ring.piece as u64 <= limit);
            }
            assert_same(&mut reader, &format!("limit={limit}"));
        }
    }

    /// An archive with a folder of each kind: several files with empty ones
    /// between them, stored, one large file, and two small ones; then
    /// entries of no folder.
    fn mixed() -> Vec<u8> {
        let mut lzma2 = Lzma2Options::from_level_mt(1, 2, MIB as u64);
        lzma2.set_dictionary_size(1 << 16);
        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        writer.set_content_methods(vec![lzma2.into()]);
        let solid = [3 * MIB, 0, 100, 0, 2 * MIB + 9];
        writer
            .push_archive_entries(
                (0..solid.len())
                    .map(|n| ArchiveEntry::new_file(&format!("solid/{n}")))
                    .collect(),
                solid
                    .iter()
                    .enumerate()
                    .map(|(n, &len)| SourceReader::new(Cursor::new(sample(len, n))))
                    .collect(),
            )
            .unwrap();
        for (name, method, len) in [
            ("stored", EncoderMethod::COPY, MIB + 3),
            ("large", EncoderMethod::LZMA2, 5 * MIB + 1),
            ("small-1", EncoderMethod::LZMA2, 1000),
            ("small-2", EncoderMethod::LZMA2, 2000),
        ] {
            if method == EncoderMethod::COPY {
                writer.set_content_methods(vec![method.into()]);
            } else {
                let mut lzma2 = Lzma2Options::from_level_mt(1, 2, MIB as u64);
                lzma2.set_dictionary_size(1 << 16);
                writer.set_content_methods(vec![lzma2.into()]);
            }
            writer
                .push_archive_entry(
                    ArchiveEntry::new_file(name),
                    Some(Cursor::new(sample(len, name.len()))),
                )
                .unwrap();
        }
        writer
            .push_archive_entry(ArchiveEntry::new_directory("dir"), None::<&[u8]>)
            .unwrap();
        writer
            .push_archive_entry(ArchiveEntry::new_file("empty"), None::<&[u8]>)
            .unwrap();
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn a_whole_archive_is_walked_whatever_its_folders_are() {
        let bytes = mixed();
        for threads in [1, 4] {
            for limit in [u64::MAX, 64 << 20, 8 << 20] {
                let mut reader = open(&bytes, threads, limit);
                if limit == u64::MAX {
                    let rings: Vec<bool> = (0..reader.archive.blocks.len())
                        .map(|block| reader.ring_folder(block).is_some())
                        .collect();
                    // Built unthreaded, the writer makes one solid LZMA2
                    // stream, which has one run and nothing to share.
                    let runs = !cfg!(sevenz_turbo_unthreaded);
                    assert_eq!(rings, [runs, false, runs, false, false]);
                }
                assert_same(&mut reader, &format!("threads={threads} limit={limit}"));
            }
        }
    }

    #[test]
    fn chosen_folders_match_the_same_folders_in_order() {
        let mut reader = open(&mixed(), 4, u64::MAX);
        for folders in [&[][..], &[2], &[1, 0], &[4, 2, 1, 2], &[0, 1, 2, 3, 4]] {
            let mut got = Heard::default();
            reader
                .for_each_entries_by_offset_in(folders, |event| {
                    take(&mut got, event);
                    Ok(true)
                })
                .unwrap();
            let mut want = Heard::default();
            reader
                .for_each_entries_unordered_in(folders, |event| {
                    take(&mut want, event);
                    Ok(true)
                })
                .unwrap();
            assert!(got.files == want.files, "{folders:?}");
            assert_eq!(got.ended.len(), want.ended.len(), "{folders:?}");
        }
        let past = reader.for_each_entries_by_offset_in(&[0, 5], |_| panic!("decoded"));
        assert!(matches!(past, Err(Error::FileNotFound)));
    }

    #[test]
    fn a_reader_that_cannot_hands_everything_over_in_order() {
        let bytes = one_folder(&members());
        let settings: [Setting; 5] = [
            ("input not complete", |reader| {
                reader.set_input_complete(false)
            }),
            ("no positional source", |reader| {
                reader.clear_positional_source()
            }),
            ("no checks", |reader| reader.set_verify_checksums(false)),
            ("a block hook", |reader| {
                reader.set_block_complete_hook(|_| {})
            }),
            ("one thread", |reader| reader.set_threads(1)),
        ];
        for (what, set) in settings {
            let mut reader = open(&bytes, 4, u64::MAX);
            set(&mut reader);
            assert!(!reader.rings_allowed(), "{what}");
            let mut next = std::collections::BTreeMap::<usize, u64>::new();
            reader
                .for_each_entries_by_offset(|event| {
                    if let UnorderedEntry::Data {
                        file_index,
                        offset,
                        bytes,
                    } = event
                    {
                        let next = next.entry(file_index).or_default();
                        assert_eq!(*next, offset, "{what}");
                        *next += bytes.len() as u64;
                    }
                    Ok(true)
                })
                .unwrap();
            assert_eq!(next.len(), 6, "{what}");
        }
    }

    #[test]
    fn a_corrupt_run_fails_as_in_order_after_the_files_before_it() {
        let mut bytes = one_folder(&members());
        let run = open(&bytes, 4, u64::MAX).ring_folder(0).unwrap().runs[5].packed_range();
        // A chunk's range coder starts with a zero byte, behind a header of
        // six; anything else is corrupt.
        let at = run.offset as usize + 6;
        assert_eq!(bytes[at], 0);
        bytes[at] = 1;
        for threads in [2, 16] {
            let mut reader = open(&bytes, threads, u64::MAX);
            assert!(reader.ring_folder(0).is_some());
            let (heard, got) = by_offset(&mut reader);
            let (_, want) = in_order(&mut reader);
            assert_eq!(place(&got.unwrap_err()), place(&want.unwrap_err()));
            // Run 5 is in the last file.
            assert_eq!(heard.ended, [0, 1, 2, 3, 4]);
        }
    }

    #[test]
    fn a_truncated_or_unframed_folder_fails_as_in_order() {
        let bytes = one_folder(&members());
        let packed = open(&bytes, 4, u64::MAX)
            .archive
            .block_pack_streams(0)
            .remove(0);
        let mut short = bytes.clone();
        short.truncate((packed.offset + packed.size / 2) as usize);
        let mut unframed = bytes.clone();
        // The end marker, which no scan finds the end of the folder without.
        unframed[(packed.offset + packed.size - 1) as usize] = 0x7f;
        for source in [short, unframed] {
            let damaged = || {
                let mut reader = open(&bytes, 4, u64::MAX);
                reader.set_positional_source(source.clone());
                reader.source = Cursor::new(source.clone());
                reader
            };
            assert!(damaged().ring_folder(0).is_none());
            let (_, got) = by_offset(&mut damaged());
            let (_, want) = in_order(&mut damaged());
            assert_eq!(format!("{got:?}"), format!("{want:?}"));
            assert!(got.is_err());
        }
    }

    #[test]
    fn a_wrong_checksum_is_reported_and_its_file_never_ends() {
        let bytes = one_folder(&members());
        for wrong in 0..6 {
            let mut reader = open(&bytes, 4, u64::MAX);
            reader.archive.files[wrong].crc ^= 1;
            assert!(reader.ring_folder(0).is_some());
            let (heard, got) = by_offset(&mut reader);
            let (_, want) = in_order(&mut reader);
            let got = got.unwrap_err();
            assert_eq!(place(&got), place(&want.unwrap_err()));
            assert_eq!(place(&got).2, BlockErrorKind::ChecksumMismatch);
            assert_eq!(heard.ended, (0..wrong).collect::<Vec<_>>());
        }
        // The folder's own, which the last file waits for.
        let mut reader = open(&bytes, 4, u64::MAX);
        reader.archive.blocks[0].has_crc = true;
        reader.archive.blocks[0].crc = 1;
        let (heard, got) = by_offset(&mut reader);
        assert_eq!(place(&got.unwrap_err()).2, BlockErrorKind::ChecksumMismatch);
        assert_eq!(heard.ended, [0, 1, 2, 3, 4]);
    }

    #[test]
    fn the_callback_stops_the_walk_with_its_own_answer() {
        let bytes = one_folder(&members());
        let mut total = 0;
        open(&bytes, 4, u64::MAX)
            .for_each_entries_by_offset(|_| {
                total += 1;
                Ok(true)
            })
            .unwrap();
        for at in [1, 2, 5, total / 2, total] {
            let mut reader = open(&bytes, 4, u64::MAX);
            let mut heard = 0;
            reader
                .for_each_entries_by_offset(|_| {
                    heard += 1;
                    Ok(heard < at)
                })
                .unwrap();
            assert_eq!(heard, at);
            let mut heard = 0;
            let error = reader
                .for_each_entries_by_offset(|_| {
                    heard += 1;
                    if heard < at {
                        Ok(true)
                    } else {
                        Err(Error::FileNotFound)
                    }
                })
                .unwrap_err();
            assert!(matches!(error, Error::FileNotFound));
            assert_eq!(heard, at);
        }
    }
}
