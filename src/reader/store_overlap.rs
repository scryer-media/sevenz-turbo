//! Stored folders read, checksummed and decrypted off the calling thread.
//!
//! A stored (COPY) folder has no coder to speak of: decoding it is reading
//! the pack stream, checking each file's CRC-32 and handing the bytes to the
//! caller's sink, and an AES folder over stored data adds the cipher. None
//! of that depends on what came before it. A positional source reads
//! anywhere, a CRC-32 is folded from the CRCs of its pieces, and CBC
//! decrypts from any block given the ciphertext block in front of it. So the
//! folder is cut into spans of [`SPAN_BYTES`] or less and each is one worker's
//! from end to end: it reads the span, decrypts it where it lies and checksums
//! it, while its bytes are still in that core's cache, and the calling
//! thread only takes the spans in order and writes them. No checksum is
//! taken on the thread that delivers the bytes (see `AGENTS.md`).
//!
//! The checksums go where the parallel LZMA2 coder's go, into the reader's
//! [`Lzma2Control`] fold, a piece per file: a worker cuts its span at the
//! file boundaries inside it and takes the CRC-32 of each part, and the
//! calling thread combines the parts as it takes the span, before any byte
//! of it is handed over. So a file is always covered by the time the caller
//! has read its last byte, and `BlockDecoder::walk_entries` checks it exactly
//! as it checks a file the LZMA2 workers checksummed.
//!
//! What is in flight is bounded by the spans there are, [`Shape::spans`]: a
//! worker starts a span only when it has a buffer for it. They are
//! full-length buffers that go round, with the filled length carried beside
//! them, so none is zeroed twice. The
//! reader's live thread ceiling bounds how many workers start another span.
//!
//! An error reaches the caller after every byte before it, and every read
//! after that returns it again rather than an end of stream. A consumer that
//! is dropped, because the callback stopped early or its sink failed, stops
//! the workers and waits for them, so nothing reads on once the caller has
//! moved on. A worker that panics is resumed on the thread that reads.

use std::collections::VecDeque;
use std::io::{self, Read};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

#[cfg(feature = "bzip2")]
use lzma_turbo::crc::crc32;
use lzma_turbo::crc::{Crc32, crc32_combine};

use crate::codec::lzma_turbo::Lzma2Control;
#[cfg(feature = "aes256")]
use crate::crypto_backend::AES_BLOCK_LEN;
use crate::decoder::DecodeRead;
#[cfg(feature = "aes256")]
use crate::encryption::SpanCipher;
use crate::positional::ReadAt;
#[cfg(feature = "aes256")]
use zeroize::Zeroize;

/// Bytes a worker reads, decrypts and hands on at a time: a whole number of
/// cipher blocks. More than [`FULL_SPAN_WORKERS`] workers take half as much
/// each, so that twice the workers do not hold twice the memory.
const SPAN_BYTES: usize = 256 << 10;
const FULL_SPAN_WORKERS: u32 = 4;

/// The most workers one folder is given, whatever the thread count.
const MAX_WORKERS: u32 = 8;

/// Bytes decrypted and then checksummed at a time, so that the checksum
/// reads its plaintext out of the nearest cache. A whole number of cipher
/// blocks.
#[cfg(feature = "aes256")]
const DECRYPT_PIECE_BYTES: usize = 32 << 10;

/// What a span keeps in front of its bytes: the ciphertext block before it,
/// which decrypting it starts from.
#[cfg(feature = "aes256")]
const LEAD_BYTES: usize = AES_BLOCK_LEN;
#[cfg(not(feature = "aes256"))]
const LEAD_BYTES: usize = 0;

/// How many workers a folder gets, and how many spans go round them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shape {
    workers: u32,
    spans: usize,
    /// How long each span is.
    span_bytes: usize,
    /// The most checksums one span carries: one for each file that has a
    /// byte in it.
    parts: usize,
}

impl Shape {
    /// The shape for `threads` threads that holds at most `room` bytes, or
    /// `None` when not even one worker fits. `files` is how many files the
    /// folder's checksums are taken for, none when they are not wanted: a
    /// span carries a checksum for each file with a byte in it, so a folder
    /// of very small files holds as much in checksums as in bytes.
    pub(crate) fn new(threads: u32, room: u64, files: usize) -> Option<Self> {
        (1..=threads.clamp(1, MAX_WORKERS))
            .rev()
            .map(|workers| Self {
                workers,
                // One being read by the caller and one being filled by each
                // worker, and as many waiting, so that a span finished out
                // of turn does not idle the worker that finished it. Two or
                // three workers get what four do: with fewer, all are full
                // before a caller that slept is up again.
                spans: match workers {
                    1 => 3,
                    2..=FULL_SPAN_WORKERS => 2 * FULL_SPAN_WORKERS as usize + 1,
                    _ => 2 * workers as usize + 1,
                },
                span_bytes: if workers > FULL_SPAN_WORKERS {
                    SPAN_BYTES / 2
                } else {
                    SPAN_BYTES
                },
                parts: 0,
            })
            .map(|shape| Self {
                parts: files.min(shape.span_bytes),
                ..shape
            })
            .find(|shape| shape.bytes() <= room)
    }

    /// What the spans hold at most, for the memory limit.
    pub(crate) fn bytes(self) -> u64 {
        let span = LEAD_BYTES + self.span_bytes + self.parts * size_of::<u32>();
        (self.spans * span) as u64
    }
}

/// The CRC-32 of each file of a folder, folded into the reader's control a
/// file at a time from the checksums its bytes' producers took.
pub(crate) struct Checksums {
    control: Arc<Lzma2Control>,
    /// Where each file after the first starts; `u64::MAX` alone for a
    /// folder whose one range is the whole stream. See
    /// `BlockDecoder::file_boundaries`.
    splits: Arc<[u64]>,
    next: usize,
    /// Where the piece being checksummed starts.
    start: u64,
    pos: u64,
    end: u64,
    /// The CRC-32 of `[start, pos)`.
    acc: u32,
}

impl Checksums {
    pub(crate) fn new(control: Arc<Lzma2Control>, splits: &[u64], end: u64) -> Self {
        Self {
            control,
            splits: splits.into(),
            next: 0,
            start: 0,
            pos: 0,
            end,
            acc: 0,
        }
    }

    /// Folds in the next `len` bytes of the stream, given the CRC-32 of each
    /// part a [`Cutter`] cut them into.
    fn fold_parts(&mut self, mut len: u64, parts: &[u32]) {
        for &part in parts {
            let boundary = self.boundary();
            let take = (boundary - self.pos).min(len);
            self.acc = if self.pos == self.start {
                part
            } else {
                crc32_combine(self.acc, part, take)
            };
            self.pos += take;
            len -= take;
            if self.pos == boundary {
                let piece = std::mem::take(&mut self.acc);
                self.finish_piece(piece);
            }
        }
    }

    /// Where the piece at `pos` ends: the next file boundary, or the end.
    fn boundary(&self) -> u64 {
        next_boundary(&self.splits, self.next, self.pos, self.end)
    }

    /// Folds the piece `[start, pos)`, whose CRC-32 is `crc`, and starts the
    /// next one.
    fn finish_piece(&mut self, crc: u32) {
        self.control
            .fold_piece(self.start, self.pos - self.start, crc);
        self.start = self.pos;
        while self
            .splits
            .get(self.next)
            .is_some_and(|&split| split <= self.pos)
        {
            self.next += 1;
        }
    }

    /// Folds in the next bytes of the stream, whose CRC-32 their producer
    /// took as a whole, on the worker that decoded them. A chunk inside one
    /// file is folded in by a combine, whose cost does not grow with its
    /// length; only a chunk a file boundary cuts is checksummed here, and
    /// only up to its last boundary: the part after it is the chunk's CRC
    /// with that prefix's contribution taken out.
    #[cfg(feature = "bzip2")]
    pub(crate) fn update_checked(&mut self, bytes: &[u8], crc: u32) {
        let mut rest = bytes;
        // The CRC-32 of the part of `bytes` already used.
        let mut used = 0u32;
        while !rest.is_empty() && self.pos < self.end {
            let boundary = self.boundary();
            let len = rest.len() as u64;
            if boundary - self.pos >= len {
                // The rest of the chunk is inside one piece: its CRC is the
                // chunk's with the used prefix's taken out.
                let tail = crc ^ crc32_combine(used, 0, len);
                self.acc = crc32_combine(self.acc, tail, len);
                self.pos += len;
                if self.pos == boundary {
                    let piece = std::mem::take(&mut self.acc);
                    self.finish_piece(piece);
                }
                return;
            }
            let take = (boundary - self.pos) as usize;
            let part = crc32(&rest[..take]);
            used = crc32_combine(used, part, take as u64);
            self.acc = crc32_combine(self.acc, part, take as u64);
            self.pos += take as u64;
            rest = &rest[take..];
            let piece = std::mem::take(&mut self.acc);
            self.finish_piece(piece);
        }
    }
}

/// Where the piece of a stream at `pos` ends: the first file boundary past
/// it, which is `splits[next]` if there is one, or the stream's `end`.
fn next_boundary(splits: &[u64], next: usize, pos: u64, end: u64) -> u64 {
    splits
        .get(next)
        .copied()
        .filter(|&split| split > pos && split < end)
        .unwrap_or(end)
}

/// Takes the CRC-32 of a span on the worker that made it, in parts cut where
/// [`Checksums::fold_parts`] expects them.
struct Cutter<'a> {
    splits: &'a [u64],
    next: usize,
    pos: u64,
    end: u64,
    crc: Crc32,
    /// Whether `crc` has seen a byte.
    open: bool,
    parts: &'a mut Vec<u32>,
}

impl<'a> Cutter<'a> {
    fn new(splits: &'a [u64], end: u64, pos: u64, parts: &'a mut Vec<u32>) -> Self {
        parts.clear();
        Self {
            splits,
            next: splits.partition_point(|&split| split <= pos),
            pos,
            end,
            crc: Crc32::new(),
            open: false,
            parts,
        }
    }

    fn update(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() && self.pos < self.end {
            let boundary = next_boundary(self.splits, self.next, self.pos, self.end);
            let take = (boundary - self.pos).min(bytes.len() as u64) as usize;
            self.crc.update(&bytes[..take]);
            self.open = true;
            self.pos += take as u64;
            bytes = &bytes[take..];
            if self.pos == boundary {
                self.cut();
                self.next += self.splits[self.next..].partition_point(|&split| split <= boundary);
            }
        }
    }

    fn cut(&mut self) {
        if std::mem::take(&mut self.open) {
            let crc = std::mem::replace(&mut self.crc, Crc32::new());
            self.parts.push(crc.finalize());
        }
    }
}

/// A stored folder's stream: where it lies and what is done to it.
pub(crate) struct Stream {
    pub(crate) source: Arc<dyn ReadAt>,
    /// Where the pack stream starts in `source`, and how long it is.
    pub(crate) offset: u64,
    pub(crate) packed: u64,
    /// How much of what it holds is the folder's.
    pub(crate) len: u64,
    #[cfg(feature = "aes256")]
    pub(crate) cipher: Option<SpanCipher>,
}

impl Stream {
    fn encrypted(&self) -> bool {
        #[cfg(feature = "aes256")]
        return self.cipher.is_some();
        #[cfg(not(feature = "aes256"))]
        false
    }

    /// How much of the pack stream has to be read. CBC pads the last block,
    /// and the padding is no part of the folder.
    fn total(&self) -> u64 {
        let len = if self.encrypted() {
            self.len.checked_next_multiple_of(16).unwrap_or(u64::MAX)
        } else {
            self.len
        };
        len.min(self.packed)
    }
}

/// One span, and what a worker made of it.
#[derive(Default)]
struct Span {
    /// [`LEAD_BYTES`], then the span's own.
    data: Vec<u8>,
    /// How many of the span's own bytes are the folder's.
    filled: usize,
    /// The CRC-32 of each part of them; see [`Cutter`].
    parts: Vec<u32>,
    /// Set when the stream ends after those bytes, and how.
    end: Option<io::Result<()>>,
    /// The worker that filled it last.
    worker: u32,
}

struct State {
    /// The next span a worker will start.
    next: u64,
    /// The span the caller takes next; `done[0]` is its.
    front: u64,
    /// Buffers in use: being filled, waiting, or being read by the caller.
    out: usize,
    /// Finished spans from `front` on, `None` where one is still being made.
    done: VecDeque<Option<Span>>,
    /// Buffers nothing is in.
    spares: Vec<Span>,
    /// Nothing more is to be started.
    stopped: bool,
    /// A worker unwound: its span will never arrive.
    lost: bool,
    /// The caller is asleep on `ready`, and nothing has woken it yet.
    receiving: bool,
    /// Workers asleep on `room`.
    waiting: usize,
    /// The lowest thread ceiling a worker went to sleep on `held` under, or
    /// `u32::MAX` when there is none to wake.
    held_at: u32,
}

impl State {
    /// A buffer for `worker` to fill: the one it filled last if that is back,
    /// since it is still in that core's cache, else any, else a new one.
    fn spare(&mut self, worker: u32) -> Span {
        let own = self.spares.iter().rposition(|span| span.worker == worker);
        let mut span = match own {
            Some(at) => self.spares.remove(at),
            None => self.spares.pop().unwrap_or_default(),
        };
        span.worker = worker;
        span
    }
}

/// What the workers of one folder and its reader share.
struct Pool {
    stream: Stream,
    /// How much of the pack stream is read, and in how many spans.
    total: u64,
    count: u64,
    span_bytes: usize,
    spans: usize,
    /// How few buffers are in use when the caller wakes a worker that ran out
    /// of them. Waking a thread costs the caller more than a span's bytes do,
    /// so a worker is woken to make several and not for each one handed back,
    /// and only as many are awake as the caller keeps up with.
    low: usize,
    /// Where the files start, and the end, when checksums are wanted.
    splits: Option<(Arc<[u64]>, u64)>,
    /// The reader's live thread ceiling.
    ceiling: Arc<Lzma2Control>,
    state: Mutex<State>,
    /// The caller waits here for the span at the front.
    ready: Condvar,
    /// Workers wait here for a buffer.
    room: Condvar,
    /// Workers above the thread ceiling wait here for it to rise.
    held: Condvar,
}

impl Pool {
    fn lock(&self) -> MutexGuard<'_, State> {
        // Nothing but this module's bookkeeping runs under the lock.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes spans until there are none left to start or the reader is gone.
    fn work(&self, worker: u32) {
        /// Tells the reader that its span is not coming if the worker unwinds.
        struct Unwinding<'a>(&'a Pool);
        impl Drop for Unwinding<'_> {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    let mut state = self.0.lock();
                    state.lost = true;
                    state.stopped = true;
                    drop(state);
                    self.0.ready.notify_one();
                    self.0.room.notify_all();
                    self.0.held.notify_all();
                }
            }
        }
        let _unwinding = Unwinding(self);
        let mut state = self.lock();
        loop {
            if state.stopped || state.next >= self.count {
                return;
            }
            // The first worker always goes on, so a span is always coming.
            let ceiling = self.ceiling.threads().max(1);
            if worker >= ceiling {
                state.held_at = state.held_at.min(ceiling);
                // The caller may have woken this worker for a buffer.
                if state.waiting != 0 && state.out < self.spans {
                    self.room.notify_one();
                }
                state = self
                    .held
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            if state.out >= self.spans {
                state.waiting += 1;
                state = self
                    .room
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
                state.waiting -= 1;
                continue;
            }
            let index = state.next;
            state.next += 1;
            state.out += 1;
            let mut span = state.spare(worker);
            drop(state);

            self.make(index, &mut span);

            state = self.lock();
            if state.stopped {
                state.spares.push(span);
                return;
            }
            let slot = (index - state.front) as usize;
            if state.done.len() <= slot {
                state.done.resize_with(slot + 1, || None);
            }
            state.done[slot] = Some(span);
            if slot == 0 && std::mem::take(&mut state.receiving) {
                drop(state);
                self.ready.notify_one();
                state = self.lock();
            }
        }
    }

    /// Reads, decrypts and checksums span `index`.
    fn make(&self, index: u64, span: &mut Span) {
        let span_bytes = self.span_bytes as u64;
        let offset = index * span_bytes;
        let want = (self.total - offset).min(span_bytes) as usize;
        span.filled = 0;
        span.parts.clear();
        span.end = None;
        if span.data.is_empty() {
            let len = LEAD_BYTES + self.total.min(span_bytes) as usize;
            if let Err(error) = span.data.try_reserve_exact(len) {
                span.end = Some(Err(io::Error::new(io::ErrorKind::OutOfMemory, error)));
                return;
            }
            span.data.resize(len, 0);
        }
        // The block in front of the span comes with it: one read, not two.
        let lead = if index != 0 && self.stream.encrypted() {
            LEAD_BYTES
        } else {
            0
        };
        let target = &mut span.data[LEAD_BYTES - lead..LEAD_BYTES + want];
        let mut got = 0;
        let mut end = Ok(());
        while got < target.len() {
            let at = self
                .stream
                .offset
                .checked_add(offset - lead as u64 + got as u64);
            let Some(at) = at else { break };
            match self.stream.source.read_at(&mut target[got..], at) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    end = Err(error);
                    break;
                }
            }
        }
        let whole = got == target.len();
        let got = got.saturating_sub(lead);
        let folder = self.stream.len.saturating_sub(offset);
        span.filled = usize::try_from(folder).map_or(got, |folder| folder.min(got));
        if !whole || end.is_err() || index + 1 == self.count {
            span.end = Some(end);
        }
        let mut cutter = self
            .splits
            .as_ref()
            .map(|(splits, end)| Cutter::new(splits, *end, offset, &mut span.parts));
        let data = &mut span.data;
        #[cfg(feature = "aes256")]
        if let Some(cipher) = &self.stream.cipher {
            let blocks = got - got % AES_BLOCK_LEN;
            if blocks != got {
                // Only the last read of the stream can end inside a block.
                span.filled = span.filled.min(blocks);
                if let Some(end @ Ok(())) = &mut span.end {
                    *end = Err(crate::encryption::illegal_block_size());
                }
            }
            let (previous, data) = data.split_at_mut(LEAD_BYTES);
            let previous = (lead != 0).then_some(&*previous);
            let mut left = span.filled;
            let decrypted = cipher.starting_after(previous).and_then(|mut cipher| {
                for piece in data[..blocks].chunks_mut(DECRYPT_PIECE_BYTES) {
                    cipher.decrypt(piece)?;
                    let take = left.min(piece.len());
                    if let Some(cutter) = cutter.as_mut() {
                        cutter.update(&piece[..take]);
                    }
                    left -= take;
                }
                Ok(())
            });
            if let Some(cutter) = &mut cutter {
                cutter.cut();
            }
            if let Err(error) = decrypted {
                span.filled = 0;
                span.parts.clear();
                span.end = Some(Err(error));
            }
            return;
        }
        if let Some(cutter) = &mut cutter {
            cutter.update(&data[LEAD_BYTES..LEAD_BYTES + span.filled]);
            cutter.cut();
        }
    }

    /// Hands `spent` back and takes the next span, waiting for it; `None`
    /// when it will never come, because a worker panicked.
    fn next(&self, spent: Option<Span>) -> Option<Span> {
        let mut state = self.lock();
        if let Some(spent) = spent {
            state.spares.push(spent);
            state.out -= 1;
            let wake = state.waiting != 0 && state.out <= self.low;
            let raised = self.ceiling.threads() > state.held_at;
            if raised {
                state.held_at = u32::MAX;
            }
            if wake || raised {
                drop(state);
                if wake {
                    self.room.notify_one();
                }
                if raised {
                    self.held.notify_all();
                }
                state = self.lock();
            }
        }
        loop {
            if state.done.front().is_some_and(Option::is_some) {
                state.receiving = false;
                state.front += 1;
                return state.done.pop_front().flatten();
            }
            if state.lost {
                return None;
            }
            state.receiving = true;
            state = self
                .ready
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// A decrypted folder's plaintext does not outlive its reader, as it does not
/// outlive the serial decoder's buffer. Every span is back by now: the reader
/// returned its own and joined the workers.
#[cfg(feature = "aes256")]
impl Drop for Pool {
    fn drop(&mut self) {
        if self.stream.encrypted() {
            let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
            for span in state
                .spares
                .iter_mut()
                .chain(state.done.iter_mut().flatten())
            {
                // The slice, not the `Vec`: that one goes byte by byte, which
                // over all the spans takes as long as decrypting a small
                // folder.
                span.data.as_mut_slice().zeroize();
            }
        }
    }
}

/// Starts the workers that read, decrypt and checksum `stream`.
///
/// # Errors
///
/// Whatever the system refused the first worker with. Nothing has been read
/// then. Fewer workers than `shape` asks for are not an error.
pub(crate) fn spawn(
    stream: Stream,
    shape: Shape,
    checksums: Option<Checksums>,
    ceiling: Arc<Lzma2Control>,
) -> io::Result<SpanReader> {
    let total = stream.total();
    let count = total.div_ceil(shape.span_bytes as u64);
    let pool = Arc::new(Pool {
        total,
        count,
        span_bytes: shape.span_bytes,
        spans: shape.spans,
        low: shape.spans / 2,
        splits: checksums
            .as_ref()
            .map(|checksums| (Arc::clone(&checksums.splits), checksums.end)),
        stream,
        ceiling,
        state: Mutex::new(State {
            next: 0,
            front: 0,
            out: 0,
            done: VecDeque::with_capacity(shape.spans),
            spares: Vec::with_capacity(shape.spans),
            stopped: false,
            lost: false,
            receiving: false,
            waiting: 0,
            held_at: u32::MAX,
        }),
        ready: Condvar::new(),
        room: Condvar::new(),
        held: Condvar::new(),
    });
    let mut reader = SpanReader {
        pool,
        workers: Vec::with_capacity(shape.workers as usize),
        checksums,
        span: None,
        pos: 0,
        tail: if count == 0 { Tail::Ended } else { Tail::Open },
    };
    for worker in 0..u64::from(shape.workers).min(count) as u32 {
        let pool = Arc::clone(&reader.pool);
        let started = std::thread::Builder::new()
            .name("sevenz-store".into())
            .spawn(move || pool.work(worker));
        match started {
            Ok(handle) => reader.workers.push(handle),
            Err(error) if worker == 0 => return Err(error),
            Err(_) => break,
        }
    }
    Ok(reader)
}

/// How the stream ends after the span in hand.
enum Tail {
    /// It goes on.
    Open,
    Ended,
    /// With an error the caller has not been given yet.
    Failing(io::Error),
    Failed(io::Error),
}

/// What the workers made of the folder, in order.
pub(crate) struct SpanReader {
    pool: Arc<Pool>,
    workers: Vec<JoinHandle<()>>,
    checksums: Option<Checksums>,
    span: Option<Span>,
    pos: usize,
    tail: Tail,
}

impl SpanReader {
    /// Makes the next bytes current, and returns them; none at the end of
    /// the stream.
    fn ready(&mut self) -> io::Result<&[u8]> {
        while self
            .span
            .as_ref()
            .is_none_or(|span| self.pos == span.filled)
        {
            match &self.tail {
                Tail::Open => {}
                Tail::Ended => return Ok(&[]),
                Tail::Failing(error) => {
                    let again = Tail::Failed(crate::error::copy_io(error));
                    let Tail::Failing(error) = std::mem::replace(&mut self.tail, again) else {
                        unreachable!()
                    };
                    return Err(error);
                }
                Tail::Failed(error) => return Err(crate::error::copy_io(error)),
            }
            let Some(mut span) = self.pool.next(self.span.take()) else {
                self.tail = Tail::Failed(io::Error::other("a stored folder's worker stopped"));
                // Resumes the panic that stopped it.
                self.stop();
                continue;
            };
            if let Some(checksums) = self.checksums.as_mut() {
                checksums.fold_parts(span.filled as u64, &span.parts);
            }
            self.pos = 0;
            let end = span.end.take();
            self.span = Some(span);
            if let Some(end) = end {
                self.tail = match end {
                    Ok(()) => Tail::Ended,
                    Err(error) => Tail::Failing(error),
                };
                self.stop();
            }
        }
        Ok(self.span.as_ref().map_or(&[], |span| {
            &span.data[LEAD_BYTES + self.pos..LEAD_BYTES + span.filled]
        }))
    }

    /// Stops the workers and waits for them, resuming a panic of theirs here.
    fn stop(&mut self) {
        self.pool.lock().stopped = true;
        self.pool.room.notify_all();
        self.pool.held.notify_all();
        let mut panicked = None;
        for worker in self.workers.drain(..) {
            if let Err(payload) = worker.join() {
                panicked = Some(payload);
            }
        }
        if let Some(payload) = panicked
            && !std::thread::panicking()
        {
            std::panic::resume_unwind(payload);
        }
    }
}

impl Read for SpanReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let bytes = self.ready()?;
        let n = out.len().min(bytes.len());
        out[..n].copy_from_slice(&bytes[..n]);
        self.pos += n;
        Ok(n)
    }
}

impl DecodeRead for SpanReader {
    fn push(&mut self, max: usize, sink: &mut dyn FnMut(&[u8])) -> Option<io::Result<usize>> {
        if max == 0 {
            return Some(Ok(0));
        }
        let bytes = match self.ready() {
            Ok(bytes) => bytes,
            Err(error) => return Some(Err(error)),
        };
        let n = max.min(bytes.len());
        if n != 0 {
            sink(&bytes[..n]);
        }
        self.pos += n;
        Some(Ok(n))
    }
}

impl Drop for SpanReader {
    fn drop(&mut self) {
        if let Some(span) = self.span.take() {
            self.pool.lock().spares.push(span);
        }
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn data(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + i / 977) as u8).collect()
    }

    fn stream(source: impl ReadAt + 'static, packed: u64, len: u64) -> Stream {
        Stream {
            source: Arc::new(source),
            offset: 0,
            packed,
            len,
            #[cfg(feature = "aes256")]
            cipher: None,
        }
    }

    fn start(stream: Stream, workers: u32, checksums: Option<Checksums>) -> SpanReader {
        let shape = Shape::new(workers, u64::MAX, 0).unwrap();
        spawn(
            stream,
            shape,
            checksums,
            Arc::new(Lzma2Control::new(workers)),
        )
        .unwrap()
    }

    /// Fails every read from `good` on, and reads a little at a time.
    struct FailsAfter {
        data: Vec<u8>,
        good: u64,
    }

    impl ReadAt for FailsAfter {
        fn read_at(&self, out: &mut [u8], offset: u64) -> io::Result<usize> {
            if offset >= self.good {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "damaged"));
            }
            let n = (self.good - offset).min(100_003).min(out.len() as u64);
            self.data.read_at(&mut out[..n as usize], offset)
        }

        fn size(&self) -> io::Result<u64> {
            Ok(self.data.len() as u64)
        }
    }

    struct Panics;

    impl ReadAt for Panics {
        fn read_at(&self, _: &mut [u8], _: u64) -> io::Result<usize> {
            panic!("worker panicked");
        }

        fn size(&self) -> io::Result<u64> {
            Ok(u64::MAX)
        }
    }

    #[test]
    fn the_shape_fits_its_room_and_its_threads() {
        let one = Shape::new(1, u64::MAX, 0).unwrap();
        assert_eq!((one.workers, one.spans), (1, 3));
        let most = Shape::new(256, u64::MAX, 0).unwrap();
        assert_eq!(most.workers, MAX_WORKERS);
        let four = Shape::new(4, u64::MAX, 0).unwrap();
        assert_eq!((four.workers, four.spans), (4, 9));
        assert_eq!(Shape::new(2, u64::MAX, 0).unwrap().spans, 9);
        // Halving the spans is what keeps the widest shape no larger.
        assert!(most.bytes() <= four.bytes());
        assert_eq!(Shape::new(8, most.bytes() - 1, 0).unwrap().workers, 7);
        assert_eq!(Shape::new(8, one.bytes(), 0), Some(one));
        assert_eq!(Shape::new(8, one.bytes() - 1, 0), None);
        // A folder of files smaller than a span holds a checksum for each of
        // them, up to one a byte, and that is counted with the bytes.
        let few = Shape::new(4, u64::MAX, 3).unwrap();
        assert_eq!(few.bytes(), four.bytes() + 9 * 3 * 4);
        let tiny = Shape::new(4, u64::MAX, usize::MAX).unwrap();
        assert_eq!(tiny.bytes(), four.bytes() + 9 * SPAN_BYTES as u64 * 4);
        assert_eq!(Shape::new(4, four.bytes(), usize::MAX), None);
        assert_eq!(
            Shape::new(4, tiny.bytes() - 1, usize::MAX).unwrap().workers,
            1
        );
        assert_eq!(Shape::new(1, one.bytes(), 1), None);
    }

    /// A short stream's one span is its own size.
    #[test]
    fn a_short_stream_allocates_what_it_fills() {
        let input = data(4_097);
        let mut reader = start(stream(input.clone(), 4_097, 4_097), 4, None);
        assert_eq!(reader.workers.len(), 1);
        let mut out = vec![0; 1];
        assert_eq!(reader.read(&mut out).unwrap(), 1);
        let span = reader.span.as_ref().unwrap();
        assert_eq!(span.data.capacity(), LEAD_BYTES + 4_097);
        reader.read_to_end(&mut out).unwrap();
        assert!(out == input);
    }

    #[test]
    fn spans_arrive_in_order_and_stop_at_the_limit() {
        let input = data(21 * SPAN_BYTES + 12_345);
        for workers in [1, 2, 5, 8] {
            for limit in [0, 1, SPAN_BYTES, 20 * SPAN_BYTES + 7, usize::MAX] {
                let packed = input.len() as u64;
                let mut reader = start(stream(input.clone(), packed, limit as u64), workers, None);
                let mut out = Vec::new();
                reader.read_to_end(&mut out).unwrap();
                assert!(out == input[..limit.min(input.len())]);
                assert_eq!(reader.read(&mut [0; 8]).unwrap(), 0);
            }
        }
    }

    /// A source shorter than its pack stream ends where it ends.
    #[test]
    fn a_source_cut_short_ends_the_stream_there() {
        let input = data(3 * SPAN_BYTES + 5);
        for have in [2 * SPAN_BYTES, input.len()] {
            let source = input[..have].to_vec();
            let mut reader = start(stream(source, u64::MAX, u64::MAX), 4, None);
            let mut out = Vec::new();
            reader.read_to_end(&mut out).unwrap();
            assert!(out == input[..have]);
        }
    }

    #[test]
    fn an_error_follows_every_byte_before_it_and_stays() {
        let input = data(9 * SPAN_BYTES);
        let good = 5 * SPAN_BYTES + 777;
        for workers in [1, 4, 8] {
            let source = FailsAfter {
                data: input.clone(),
                good: good as u64,
            };
            let mut reader = start(stream(source, u64::MAX, u64::MAX), workers, None);
            let mut out = Vec::new();
            let error = loop {
                match reader.push(SPAN_BYTES, &mut |bytes| out.extend_from_slice(bytes)) {
                    Some(Ok(0)) => panic!("ended instead of failing"),
                    Some(Ok(_)) => {}
                    Some(Err(error)) => break error,
                    None => unreachable!(),
                }
            };
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(out == input[..good]);
            // A retried read fails again; it is not the end of the stream.
            for _ in 0..2 {
                let again = reader.read(&mut [0; 16]).unwrap_err();
                assert_eq!(again.kind(), io::ErrorKind::InvalidData);
            }
        }
    }

    /// Reads `reader` to its end, checking after each file of `input` that
    /// its checksum has been folded.
    fn folded_as_they_arrive(
        mut reader: SpanReader,
        control: &Lzma2Control,
        input: &[u8],
        splits: &[u64],
    ) {
        let end = input.len() as u64;
        let mut starts = vec![0];
        starts.extend(splits);
        starts.push(end);
        let mut out = Vec::new();
        for pair in starts.windows(2) {
            let (start, stop) = (pair[0] as usize, pair[1] as usize);
            let took = (&mut reader)
                .take((stop - start) as u64)
                .read_to_end(&mut out);
            assert_eq!(took.unwrap(), stop - start);
            assert_eq!(
                control.folded(start as u64, (stop - start) as u64),
                Some(lzma_turbo::crc::crc32(&input[start..stop]))
            );
        }
        assert!(out == input);
        assert_eq!(control.folded(0, end), Some(lzma_turbo::crc::crc32(input)));
    }

    fn awkward_splits() -> [u64; 6] {
        let span = SPAN_BYTES as u64;
        [10, 11, span, span + 1, 2 * span + 5, 7 * span - 1]
    }

    #[test]
    fn checksums_are_folded_per_file_before_the_bytes_arrive() {
        let input = data(9 * SPAN_BYTES + 99);
        let end = input.len() as u64;
        for workers in [1, 4, 8] {
            let control = Arc::new(Lzma2Control::new(1));
            let checksums = Checksums::new(Arc::clone(&control), &awkward_splits(), end);
            let reader = start(stream(input.clone(), end, end), workers, Some(checksums));
            folded_as_they_arrive(reader, &control, &input, &awkward_splits());
        }
    }

    /// A folder whose one range is the whole stream has the split no byte
    /// reaches.
    #[test]
    fn a_folder_without_boundaries_folds_one_piece() {
        let input = data(3 * SPAN_BYTES + 1);
        let end = input.len() as u64;
        let control = Arc::new(Lzma2Control::new(1));
        let checksums = Checksums::new(Arc::clone(&control), &[u64::MAX], end);
        let reader = start(stream(input.clone(), end, end), 3, Some(checksums));
        folded_as_they_arrive(reader, &control, &input, &[]);
    }

    /// A consumer that goes away stops its workers after at most the spans
    /// they may be ahead by, and the drop waits for them.
    #[test]
    fn dropping_the_consumer_stops_the_workers() {
        struct Counting(Arc<AtomicU64>);
        impl ReadAt for Counting {
            fn read_at(&self, out: &mut [u8], _: u64) -> io::Result<usize> {
                self.0.fetch_add(out.len() as u64, Ordering::Relaxed);
                Ok(out.len())
            }

            fn size(&self) -> io::Result<u64> {
                Ok(u64::MAX)
            }
        }
        for workers in [1, 4] {
            let read = Arc::new(AtomicU64::new(0));
            let source = Counting(Arc::clone(&read));
            let mut reader = start(stream(source, u64::MAX, u64::MAX), workers, None);
            reader.read_exact(&mut [0u8; 10]).unwrap();
            drop(reader);
            let total = read.load(Ordering::Relaxed);
            let most = Shape::new(workers, u64::MAX, 0).unwrap().bytes();
            assert!(total <= most, "read {total} bytes ahead");
            // The drop joined them, so nothing holds the source any more.
            assert_eq!(Arc::strong_count(&read), 1);
        }
    }

    /// The live ceiling holds back every worker but as many as it allows,
    /// and never the first.
    #[test]
    fn a_ceiling_of_one_reads_on_one_worker() {
        struct Readers(Vec<u8>, Arc<Mutex<Vec<std::thread::ThreadId>>>);
        impl ReadAt for Readers {
            fn read_at(&self, out: &mut [u8], offset: u64) -> io::Result<usize> {
                let id = std::thread::current().id();
                let mut seen = self.1.lock().unwrap();
                if !seen.contains(&id) {
                    seen.push(id);
                }
                self.0.read_at(out, offset)
            }

            fn size(&self) -> io::Result<u64> {
                Ok(self.0.len() as u64)
            }
        }
        let input = data(9 * SPAN_BYTES);
        let len = input.len() as u64;
        let seen = Arc::default();
        let source = Readers(input.clone(), Arc::clone(&seen));
        let shape = Shape::new(4, u64::MAX, 0).unwrap();
        let ceiling = Arc::new(Lzma2Control::new(1));
        let mut reader = spawn(stream(source, len, len), shape, None, ceiling).unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert!(out == input);
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    /// Raising the ceiling part way wakes the workers it held back: from the
    /// span no worker can have started by then, a read waits for a second
    /// reader.
    #[test]
    fn a_raised_ceiling_wakes_the_workers_it_held_back() {
        struct Meeting {
            data: Vec<u8>,
            from: u64,
            readers: Mutex<Vec<std::thread::ThreadId>>,
            met: Condvar,
        }
        impl ReadAt for Meeting {
            fn read_at(&self, out: &mut [u8], offset: u64) -> io::Result<usize> {
                if offset >= self.from {
                    let id = std::thread::current().id();
                    let mut readers = self.readers.lock().unwrap();
                    if !readers.contains(&id) {
                        readers.push(id);
                        self.met.notify_all();
                    }
                    drop(self.met.wait_while(readers, |readers| readers.len() < 2));
                }
                self.data.read_at(out, offset)
            }

            fn size(&self) -> io::Result<u64> {
                Ok(self.data.len() as u64)
            }
        }
        let shape = Shape::new(3, u64::MAX, 0).unwrap();
        let spans = shape.spans + 9;
        let input = data(spans * SPAN_BYTES);
        let len = input.len() as u64;
        let source = Meeting {
            data: input.clone(),
            from: (shape.spans + 1) as u64 * SPAN_BYTES as u64,
            readers: Mutex::default(),
            met: Condvar::new(),
        };
        let ceiling = Arc::new(Lzma2Control::new(1));
        let mut reader =
            spawn(stream(source, len, len), shape, None, Arc::clone(&ceiling)).unwrap();
        let mut out = vec![0; 1];
        reader.read_exact(&mut out).unwrap();
        ceiling.set_threads(3);
        reader.read_to_end(&mut out).unwrap();
        assert!(out == input);
    }

    #[test]
    #[should_panic(expected = "worker panicked")]
    fn a_panicking_worker_panics_its_consumer() {
        let mut reader = start(stream(Panics, u64::MAX, u64::MAX), 4, None);
        let _ = reader.read(&mut [0; 4]);
    }

    /// Encrypted folders, over a key of the tests' own.
    #[cfg(all(feature = "aes256", feature = "compress"))]
    mod decrypting {
        use super::*;
        use crate::crypto_backend::{Aes256CbcEnc, Aes256CbcEncLike};
        use crate::{ArchiveLimits, Password};

        /// AES properties that take the password itself as the key, with a
        /// zero IV: the format's raw-key mode.
        const RAW_KEY: [u8; 1] = [63];

        fn encrypted_stream(source: impl ReadAt + 'static, packed: u64, len: u64) -> Stream {
            let password = Password::from("a key");
            let cipher = SpanCipher::new(&RAW_KEY, &password, &ArchiveLimits::default());
            Stream {
                cipher: Some(cipher.unwrap()),
                ..stream(source, packed, len)
            }
        }

        /// `plain`, zero-padded to whole blocks and encrypted.
        fn encrypted(plain: &[u8]) -> Vec<u8> {
            let password = Password::from("a key");
            let mut key = [0; 32];
            key[..password.as_slice().len()].copy_from_slice(password.as_slice());
            let mut data = plain.to_vec();
            data.resize(plain.len().next_multiple_of(AES_BLOCK_LEN), 0);
            Aes256CbcEnc::new(&key, &[0; AES_BLOCK_LEN])
                .unwrap()
                .encrypt(&mut data)
                .unwrap();
            data
        }

        #[test]
        fn plaintext_arrives_in_order_without_its_padding() {
            for workers in [1, 4, 8] {
                for len in [1, 16, SPAN_BYTES, SPAN_BYTES + 1, 9 * SPAN_BYTES + 12_345] {
                    let plain = data(len);
                    let packed = encrypted(&plain);
                    let len = len as u64;
                    let splits: Vec<u64> =
                        awkward_splits().into_iter().filter(|&s| s < len).collect();
                    let control = Arc::new(Lzma2Control::new(1));
                    let checksums = Checksums::new(Arc::clone(&control), &splits, len);
                    let size = packed.len() as u64;
                    let stream = encrypted_stream(packed, size, len);
                    let reader = start(stream, workers, Some(checksums));
                    folded_as_they_arrive(reader, &control, &plain, &splits);
                }
            }
        }

        /// A folder shorter than its pack stream ends where the folder does.
        #[test]
        fn a_limit_inside_the_stream_ends_it() {
            let plain = data(4 * SPAN_BYTES);
            for limit in [5, SPAN_BYTES, SPAN_BYTES + 5] {
                let mut packed = encrypted(&plain);
                // Past the limit even a torn block is nobody's concern.
                packed.pop();
                let size = packed.len() as u64;
                let mut reader = start(encrypted_stream(packed, size, limit as u64), 4, None);
                let mut out = Vec::new();
                reader.read_to_end(&mut out).unwrap();
                assert!(out == plain[..limit]);
            }
        }

        #[test]
        fn a_torn_last_block_follows_every_whole_one() {
            // Torn a little into a span, and in the block a span begins with.
            for len in [2 * SPAN_BYTES + 64, 2 * SPAN_BYTES + 16] {
                let plain = data(len);
                for cut in [1, 15, 16 + 3] {
                    let mut packed = encrypted(&plain);
                    let declared = packed.len() as u64;
                    packed.truncate(packed.len() - cut);
                    let held = packed.len() as u64;
                    let whole = packed.len() - packed.len() % AES_BLOCK_LEN;
                    // Whether the header or the source is what is short.
                    for size in [held, declared] {
                        let stream = encrypted_stream(packed.clone(), size, len as u64);
                        let mut reader = start(stream, 4, None);
                        let mut out = Vec::new();
                        let error = reader.read_to_end(&mut out).unwrap_err();
                        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                        assert_eq!(error.to_string(), "IllegalBlockSize");
                        assert!(out == plain[..whole], "{cut} bytes cut");
                    }
                }
            }
        }

        #[test]
        fn a_read_error_follows_every_whole_block_before_it() {
            let plain = data(5 * SPAN_BYTES);
            // Inside a span, and inside the block a span is decrypted from.
            for good in [SPAN_BYTES + 777, 2 * SPAN_BYTES - 5, 2 * SPAN_BYTES] {
                let source = FailsAfter {
                    data: encrypted(&plain),
                    good: good as u64,
                };
                let stream = encrypted_stream(source, u64::MAX, plain.len() as u64);
                let mut reader = start(stream, 4, None);
                let mut out = Vec::new();
                let error = reader.read_to_end(&mut out).unwrap_err();
                assert_eq!(error.to_string(), "damaged");
                assert!(out == plain[..good - good % AES_BLOCK_LEN]);
            }
        }
    }
}
