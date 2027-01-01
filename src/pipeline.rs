//! Coder stages of one block on threads of their own.
//!
//! A block's coders run as a chain of readers, each pulling from the one
//! below it, and on one thread that is one coder at a time: AES decrypting
//! while the LZMA coder above it waits, or the three LZMA coders of a BCJ2
//! graph taking turns. When the chain holds two or more coders that cost real
//! CPU, or one below a filter, the ones below the top can each be given a
//! thread, and the chain then runs as a pipeline: every stage decodes its next
//! piece while the stage above it is still on the last one.
//!
//! The stages are joined by pipes of a few [`PIPE_CHUNK`]-sized pieces each.
//! A stage whose pipe is full waits until the stage above has taken a piece,
//! so nothing runs further ahead than [`PIPE_DEPTH`] pieces, whatever the
//! speeds. Borrowed pack streams stay on the caller's thread, which tops up
//! their input pipes each time it takes a piece and whenever it has to wait.
//! Complete positional graph inputs instead have independent owned cursors:
//! workers read those directly, without a caller-fed input pipe. Progressive
//! and adaptive inputs retain the borrowed path.
//!
//! An error keeps its place in the stream: whatever a stage produced before it
//! is delivered first, and the error itself, unchanged, is what the stage
//! above then reads. The block's context is added where it always was, above
//! the whole chain, so an error reads the same whether its coder ran on a
//! thread of its own or not.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{self, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::{JoinHandle, ThreadId};

use crate::archive::EncoderMethod;
use crate::block::Block;
use crate::codec::lzma_turbo::MT_MIN_BLOCK_BYTES;
use crate::decoder::{DecodeOptions, DecodeRead, PackInput, ReadOnly, add_decoder};
use crate::{Error, Password};

/// Bytes a stage hands on at a time.
pub(crate) const PIPE_CHUNK: usize = 256 << 10;

/// Pieces a pipe holds before the stage writing it waits. This permits
/// 512 KiB queued at each edge, the buffer size CMixerMT::Init negotiates
/// between SDK coders, plus the piece the consumer is reading.
pub(crate) const PIPE_DEPTH: usize = 2;

/// The most one pipe holds: its queued pieces and the one its reader is
/// working through. A piece being filled is one the reader handed back, or
/// one the queue has room for.
pub(crate) const PIPE_BYTES: usize = (PIPE_DEPTH + 1) * PIPE_CHUNK;

/// The least output a coder must have to be worth a thread: below this the
/// thread costs more to start than the coder takes to run.
pub(crate) const MIN_STAGE_BYTES: u64 = 1 << 20;

#[cfg(test)]
thread_local! {
    /// A lower [`MIN_STAGE_BYTES`] for this thread's decodes, so that the
    /// small archives the tests carry can be run as pipelines too.
    static MIN_STAGE_BYTES_OVERRIDE: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

fn min_stage_bytes() -> u64 {
    #[cfg(test)]
    if let Some(bytes) = MIN_STAGE_BYTES_OVERRIDE.with(std::cell::Cell::get) {
        return bytes;
    }
    MIN_STAGE_BYTES
}

/// Runs `f` with every coder of any size counted as worth a thread.
#[cfg(test)]
pub(crate) fn with_any_stage_size<T>(f: impl FnOnce() -> T) -> T {
    MIN_STAGE_BYTES_OVERRIDE.with(|cell| cell.set(Some(0)));
    let out = f();
    MIN_STAGE_BYTES_OVERRIDE.with(|cell| cell.set(None));
    out
}

#[cfg(test)]
thread_local! {
    /// How many more stage threads this thread's decodes may start, when a
    /// test is running a chain that cannot have every thread it planned.
    static STAGE_THREADS_LEFT: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

/// Takes one of the stage threads a test allowed; `false` when none is left.
#[cfg(test)]
fn take_stage_thread() -> bool {
    STAGE_THREADS_LEFT.with(|cell| match cell.get() {
        None => true,
        Some(0) => false,
        Some(left) => {
            cell.set(Some(left - 1));
            true
        }
    })
}

/// Runs `f` with only `allowed` stage threads to be had: every one asked for
/// after those is refused, as a system out of threads refuses it.
#[cfg(test)]
pub(crate) fn with_stage_threads<T>(allowed: usize, f: impl FnOnce() -> T) -> T {
    STAGE_THREADS_LEFT.with(|cell| cell.set(Some(allowed)));
    let out = f();
    STAGE_THREADS_LEFT.with(|cell| cell.set(None));
    out
}

/// Whether a coder spends real CPU on every byte. The filters (BCJ, BCJ2's
/// combiner, Delta) and Copy run at memory speed and never are.
fn is_heavy(method: &[u8]) -> bool {
    [
        EncoderMethod::ID_LZMA,
        EncoderMethod::ID_LZMA2,
        EncoderMethod::ID_PPMD,
        EncoderMethod::ID_BZIP2,
        EncoderMethod::ID_ZSTD,
        EncoderMethod::ID_BROTLI,
        EncoderMethod::ID_LZ4,
        EncoderMethod::ID_DEFLATE,
        EncoderMethod::ID_DEFLATE64,
        EncoderMethod::ID_AES256_SHA256,
    ]
    .contains(&method)
}

/// Whether a coder is a filter that rewrites what one other coder made: light
/// beside a decompressor, yet run over every byte, as the checksum above it is.
fn is_filter(method: &[u8]) -> bool {
    [
        EncoderMethod::ID_DELTA,
        EncoderMethod::ID_BCJ_X86,
        EncoderMethod::ID_BCJ_PPC,
        EncoderMethod::ID_BCJ_IA64,
        EncoderMethod::ID_BCJ_ARM,
        EncoderMethod::ID_BCJ_ARM64,
        EncoderMethod::ID_BCJ_ARM_THUMB,
        EncoderMethod::ID_BCJ_SPARC,
        EncoderMethod::ID_BCJ_RISCV,
    ]
    .contains(&method)
}

/// The LZMA2 coder of `block` that may decode on worker threads of its own:
/// the one with the most to decode, and the first of several that tie.
///
/// A chain has one parallel reader. Each LZMA2 coder used to plan for itself,
/// so a chain of two started twice the workers the block was given threads
/// for, each with the whole of the in-flight budget the memory limit leaves.
pub(crate) fn parallel_lzma2_coder(block: &Block) -> Option<usize> {
    let mut best: Option<(usize, u64)> = None;
    for (index, coder) in block.coders.iter().enumerate() {
        if coder.encoder_method_id() != EncoderMethod::ID_LZMA2 {
            continue;
        }
        let size = block.get_unpack_size_at_index(index);
        if best.is_none_or(|(_, largest)| size > largest) {
            best = Some((index, size));
        }
    }
    best.map(|(index, _)| index)
}

/// Which of a block's coders, as a bit per coder index, decode on a thread of
/// their own when the block is given `threads`.
///
/// None of them unless at least two coders that cost real CPU, or one and a
/// filter, would otherwise share the caller's thread, and there is more than
/// one thread to run them on. The LZMA2 coder that will decode in parallel, which is one coder of a
/// chain at most ([`parallel_lzma2_coder`]), is not one of the two: its work
/// is on its own workers already, and the caller's thread only hands its
/// output on. That is the AES-over-LZMA2 chain, where the cipher alone was
/// left on the caller's thread and a thread of its own measured as a wash.
///
/// The filter counts only where no coder of the block decodes in parallel.
/// The caller's thread keeps it and the checksum over it, and both then
/// overlap the decompressor below.
///
/// The stages of a chain with such a coder run beside its workers and are not
/// taken out of them: for the BCJ2 chain 7-Zip writes they are the call and
/// jump coders, two threads doing what the caller's thread did between its
/// reads of the main stream. The work is the same and only overlaps, which is
/// what the chain gains; the reader's live ceiling narrows the main coder's
/// workers and leaves the stages be.
///
/// The top coder is never given a thread: the caller's thread runs it. Of the
/// rest, those with at least [`MIN_STAGE_BYTES`] of output are given the
/// threads beyond the caller's, largest first, each once every coder it reads
/// from is a pack stream or has a thread too.
pub(crate) fn offload_plan(block: &Block, threads: u32) -> u64 {
    offload_plan_with(block, threads, None, None)
}

/// [`offload_plan`], where the coder at `serial` is known to decode on one
/// thread and the one at `workers` on workers of its own.
fn offload_plan_with(
    block: &Block,
    threads: u32,
    serial: Option<usize>,
    workers: Option<usize>,
) -> u64 {
    let coders = &block.coders;
    let count = coders.len();
    // T1 deliberately has no auxiliary pipeline threads. SDK CDecoder::Decode
    // selects CMixerMT independently of -mmt=1 via the default-enabled mtf
    // property. Benchmark that SDK pipeline against our T2, or disable its
    // mixer with -mmtf=off for a serial control. Never relax this guard to fix
    // a mismatched T1 wall-time comparison; see docs/benchmarking.md.
    // A lone coder is the top one, which is never given a thread.
    if cfg!(target_arch = "wasm32") || threads < 2 || !(2..=64).contains(&count) {
        return 0;
    }
    let size = |index: usize| block.get_unpack_size_at_index(index);
    let parallel_coder = parallel_lzma2_coder(block);
    let parallel = |index: usize| {
        workers == Some(index)
            || (parallel_coder == Some(index)
                && serial != Some(index)
                && size(index) > MT_MIN_BLOCK_BYTES)
    };
    let heavy: Vec<bool> = (0..count)
        .map(|index| is_heavy(coders[index].encoder_method_id()) && !parallel(index))
        .collect();
    let filtered = coders
        .iter()
        .any(|coder| is_filter(coder.encoder_method_id()))
        && !(0..count).any(parallel);
    // Under a BZip2 coder with workers, the caller's thread only scans what
    // the coder reads. A cipher keeps far ahead of the workers from there; a
    // decompressor does not, and is worth a thread even alone.
    let slow = |index: usize| {
        heavy[index] && coders[index].encoder_method_id() != EncoderMethod::ID_AES256_SHA256
    };
    let wanted = match workers {
        Some(_) => (0..count).any(slow),
        None => heavy.iter().filter(|&&h| h).count() >= if filtered { 1 } else { 2 },
    };
    if !wanted {
        return 0;
    }
    let bound = |index: usize| {
        block
            .bind_pairs()
            .iter()
            .any(|bp| bp.out_index == index as u64)
    };
    let Some(top) = (0..count).find(|&index| !bound(index)) else {
        return 0;
    };
    let mut first_in = Vec::with_capacity(count);
    let mut stream = 0u64;
    for coder in coders {
        first_in.push(stream);
        stream = stream.saturating_add(coder.num_in_streams());
    }
    let candidate = |index: usize| {
        let coder = &coders[index];
        heavy[index]
            && index != top
            && coder.num_in_streams() == 1
            && coder.num_out_streams() == 1
            && size(index) >= min_stage_bytes()
    };
    // Whether a coder's one input is a pack stream or a coder already chosen.
    let fed = |index: usize, chosen: u64| {
        let stream = first_in[index];
        if block.packed_streams().contains(&stream) {
            return true;
        }
        block
            .find_bind_pair_for_in_stream(stream)
            .is_some_and(|bp| bp.out_index < 64 && chosen & (1 << bp.out_index) != 0)
    };
    let mut chosen = 0u64;
    for _ in 1..threads {
        let next = (0..count)
            .filter(|&index| chosen & (1 << index) == 0 && candidate(index) && fed(index, chosen))
            .max_by_key(|&index| size(index));
        match next {
            Some(index) => chosen |= 1 << index,
            None => break,
        }
    }
    chosen
}

/// Pipes a plan opens: one for the output of each coder given a thread, and
/// one more for each of those that reads a pack stream, which the caller's
/// thread fills.
fn plan_pipes(block: &Block, offload: u64) -> usize {
    let mut stream = 0u64;
    let mut pipes = 0;
    for (index, coder) in block.coders.iter().enumerate() {
        // A coder given a thread has one input: see `offload_plan`.
        if index < 64 && offload & (1 << index) != 0 {
            pipes += 1 + usize::from(block.packed_streams().contains(&stream));
        }
        stream = stream.saturating_add(coder.num_in_streams());
    }
    pipes
}

/// Where a coder's input comes from while a chain is being assembled.
pub(crate) enum Stage<'r> {
    /// A pack stream, read on the caller's thread, and its length.
    Leaf(Box<dyn Read + 'r>, u64),
    /// A complete pack stream with its own cursor, safe to move to a worker,
    /// and its length.
    OwnedLeaf(Box<dyn Read + Send>, u64),
    /// A coder on the caller's thread.
    Here(Box<dyn DecodeRead + 'r>),
    /// The pipe a coder on a thread of its own writes.
    There(usize),
}

/// The BZip2 coder of `block` that may decode on workers of its own: the one
/// on top, or the one with nothing over it but filters and enough output to be
/// worth starting workers for. A filter reads the coder's output in order, as
/// the block's reader does when the coder is on top.
fn parallel_bzip2_coder(block: &Block) -> Option<usize> {
    if !block
        .coders
        .iter()
        .any(|coder| coder.encoder_method_id() == EncoderMethod::ID_BZIP2)
    {
        return None;
    }
    let mut stream = 0u64;
    let mut first_in = Vec::with_capacity(block.coders.len());
    for coder in &block.coders {
        first_in.push(stream);
        stream = stream.saturating_add(coder.num_in_streams());
    }
    let top = (0..block.coders.len()).find(|&index| {
        !block
            .bind_pairs()
            .iter()
            .any(|bp| bp.out_index == index as u64)
    })?;
    let mut at = top;
    // A chain visits each coder at most once.
    for _ in 0..block.coders.len() {
        let method = block.coders[at].encoder_method_id();
        if !is_filter(method) {
            return (method == EncoderMethod::ID_BZIP2
                && (at == top || block.get_unpack_size_at_index(at) >= min_stage_bytes()))
            .then_some(at);
        }
        let below = block.find_bind_pair_for_in_stream(first_in[at])?;
        at = usize::try_from(below.out_index)
            .ok()
            .filter(|&index| index < block.coders.len())?;
    }
    None
}

/// How a pipe ends, once the stage writing it has stopped.
enum End {
    Open,
    Done,
    Failed(io::Error),
    /// The error has been handed on; a read after it gets another.
    Reported,
}

struct PipeState {
    chunks: VecDeque<Vec<u8>>,
    /// Emptied pieces, handed back for the writer to fill again.
    spare: Vec<Vec<u8>>,
    end: End,
}

impl PipeState {
    fn has_room(&self) -> bool {
        self.chunks.len() < PIPE_DEPTH
    }

    fn spare(&mut self) -> Vec<u8> {
        self.spare
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(PIPE_CHUNK))
    }

    /// Hands on a filled piece and, when the writer has stopped, how.
    fn send(&mut self, chunk: Vec<u8>, outcome: io::Result<bool>) {
        if !chunk.is_empty() {
            self.chunks.push_back(chunk);
        } else if self.spare.len() < PIPE_DEPTH {
            self.spare.push(chunk);
        }
        match outcome {
            Ok(true) => {}
            Ok(false) => self.end = End::Done,
            Err(error) => self.end = End::Failed(error),
        }
    }

    /// Swaps the next piece into `buf`; `Ok(false)` at the end of the stream,
    /// `None` when the writer has more to come but has not sent it yet. At
    /// the end, or at an error, `buf` is left empty: the piece in it has been
    /// read, and a read after the end must not find it again.
    fn take(&mut self, buf: &mut Vec<u8>) -> Option<io::Result<bool>> {
        if let Some(chunk) = self.chunks.pop_front() {
            let used = std::mem::replace(buf, chunk);
            if used.capacity() > 0 && self.spare.len() < PIPE_DEPTH {
                // Keep initialized storage: fill overwrites from byte zero
                // and truncates to the bytes read, including before errors.
                // Clearing here makes every recycled full piece zero-fill.
                self.spare.push(used);
            }
            return Some(Ok(true));
        }
        if !matches!(self.end, End::Open) {
            buf.clear();
        }
        match std::mem::replace(&mut self.end, End::Reported) {
            End::Open => {
                self.end = End::Open;
                None
            }
            End::Done => {
                self.end = End::Done;
                Some(Ok(false))
            }
            End::Failed(error) => Some(Err(error)),
            End::Reported => Some(Err(
                Error::internal("a coder stage already failed").into_io()
            )),
        }
    }
}

struct State {
    pipes: Vec<PipeState>,
    /// The block's reader is gone: every stage stops at its next wait.
    abandoned: bool,
    /// Bumped on every change, for a waiter that has to know whether
    /// anything happened while it was not holding the lock.
    generation: u64,
}

struct Shared {
    state: Mutex<State>,
    changed: Condvar,
    /// The thread that assembles the chain and feeds its pack streams.
    caller: ThreadId,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, state: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.changed
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn changed(&self, state: &mut State) {
        state.generation = state.generation.wrapping_add(1);
        self.changed.notify_all();
    }
}

fn abandoned() -> io::Error {
    Error::Cancelled.into_io()
}

/// Fills `chunk` to [`PIPE_CHUNK`] from `reader`: `Ok(true)` when full,
/// `Ok(false)` at the end of the stream. What was read before an error stays
/// in `chunk`.
fn fill(reader: &mut dyn Read, chunk: &mut Vec<u8>) -> io::Result<bool> {
    chunk.resize(PIPE_CHUNK, 0);
    let mut len = 0;
    let outcome = loop {
        if len == PIPE_CHUNK {
            break Ok(true);
        }
        match reader.read(&mut chunk[len..]) {
            Ok(0) => break Ok(false),
            Ok(n) => len += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => break Err(error),
        }
    };
    chunk.truncate(len);
    outcome
}

/// Copies what is left of `buf` from `pos` into `out`.
fn copy_out(buf: &[u8], pos: &mut usize, out: &mut [u8]) -> usize {
    let n = out.len().min(buf.len() - *pos);
    out[..n].copy_from_slice(&buf[*pos..*pos + n]);
    *pos += n;
    n
}

/// A stage's thread: decodes into its pipe until the coder ends, fails, or
/// the block is abandoned.
fn run_stage(shared: &Shared, pipe: usize, coder: &mut dyn Read) {
    loop {
        let mut chunk = {
            let mut state = shared.lock();
            loop {
                if state.abandoned {
                    return;
                }
                if state.pipes[pipe].has_room() {
                    break state.pipes[pipe].spare();
                }
                state = shared.wait(state);
            }
        };
        let outcome = fill(coder, &mut chunk);
        let more = matches!(outcome, Ok(true));
        let mut state = shared.lock();
        state.pipes[pipe].send(chunk, outcome);
        shared.changed(&mut state);
        if !more {
            return;
        }
    }
}

/// What a stage on a thread of its own reads: another stage's pipe, or a pack
/// stream's that the caller's thread fills.
struct StageInput {
    shared: Arc<Shared>,
    pipe: usize,
    buf: Vec<u8>,
    pos: usize,
}

impl Read for StageInput {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos == self.buf.len() {
            let mut state = self.shared.lock();
            loop {
                if state.abandoned {
                    return Err(abandoned());
                }
                if let Some(outcome) = state.pipes[self.pipe].take(&mut self.buf) {
                    self.shared.changed(&mut state);
                    self.pos = 0;
                    if !outcome? {
                        return Ok(0);
                    }
                    break;
                }
                // The caller's thread is the one that fills the pipes, so it
                // would wait here for itself. A coder that reads its input
                // while it is being built does that; no coder may.
                if std::thread::current().id() == self.shared.caller {
                    return Err(Error::internal(
                        "a coder stage was read on the thread that feeds it",
                    )
                    .into_io());
                }
                state = self.shared.wait(state);
            }
        }
        Ok(copy_out(&self.buf, &mut self.pos, out))
    }
}

/// A pack stream the caller's thread reads into a pipe for a stage.
struct Feed<'r> {
    source: Box<dyn Read + 'r>,
    pipe: usize,
    done: bool,
}

struct Inner<'r> {
    shared: Arc<Shared>,
    feeds: RefCell<Vec<Feed<'r>>>,
    workers: RefCell<Vec<JoinHandle<()>>>,
}

impl Inner<'_> {
    /// Tops up every pack stream's pipe; whether anything was read.
    fn pump(&self) -> bool {
        let mut feeds = self.feeds.borrow_mut();
        let mut progressed = false;
        for feed in feeds.iter_mut().filter(|feed| !feed.done) {
            while !feed.done {
                let mut chunk = {
                    let mut state = self.shared.lock();
                    let pipe = &mut state.pipes[feed.pipe];
                    if !pipe.has_room() {
                        break;
                    }
                    pipe.spare()
                };
                let outcome = fill(&mut *feed.source, &mut chunk);
                feed.done = !matches!(outcome, Ok(true));
                let mut state = self.shared.lock();
                state.pipes[feed.pipe].send(chunk, outcome);
                self.shared.changed(&mut state);
                progressed = true;
            }
        }
        progressed
    }
}

impl Drop for Inner<'_> {
    fn drop(&mut self) {
        {
            let mut state = self.shared.lock();
            state.abandoned = true;
            self.shared.changed(&mut state);
        }
        for worker in self.workers.get_mut().drain(..) {
            let _ = worker.join();
        }
    }
}

/// What the caller's thread reads from a stage's pipe.
struct CallerInput<'r> {
    inner: Rc<Inner<'r>>,
    pipe: usize,
    buf: Vec<u8>,
    pos: usize,
}

impl CallerInput<'_> {
    fn refill(&mut self) -> io::Result<()> {
        if self.pos == self.buf.len() {
            let shared = &self.inner.shared;
            loop {
                let seen = {
                    let mut state = shared.lock();
                    if let Some(outcome) = state.pipes[self.pipe].take(&mut self.buf) {
                        shared.changed(&mut state);
                        drop(state);
                        self.pos = 0;
                        // The stages below keep going on what this tops up
                        // while this thread works through the piece.
                        self.inner.pump();
                        if !outcome? {
                            return Ok(());
                        }
                        break;
                    }
                    state.generation
                };
                if self.inner.pump() {
                    continue;
                }
                let mut state = shared.lock();
                while state.generation == seen {
                    state = shared.wait(state);
                }
            }
        }
        Ok(())
    }
}

impl Read for CallerInput<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        self.refill()?;
        Ok(copy_out(&self.buf, &mut self.pos, out))
    }
}

impl DecodeRead for CallerInput<'_> {
    fn take_chunk(&mut self, max: usize, spare: &mut Vec<u8>) -> Option<io::Result<usize>> {
        // A partial ordinary read must keep its cursor. The caller can
        // finish that piece with Read before asking for ownership again.
        if max < PIPE_CHUNK || (self.pos != 0 && self.pos != self.buf.len()) {
            return None;
        }
        if let Err(error) = self.refill() {
            return Some(Err(error));
        }
        // CStreamBinder::Read avoids an intermediate output copy. Transfer
        // the existing queue allocation instead of sharing a borrowed
        // pointer across threads. The returned spare replaces our consumed
        // buffer and joins the same bounded recycling pool on the next take.
        std::mem::swap(&mut self.buf, spare);
        self.pos = self.buf.len();
        Some(Ok(spare.len()))
    }
}

/// The stages of one block's chain that have threads of their own.
///
/// Built empty, and costs nothing until a coder is given a thread: a chain
/// with none is the same chain of readers as without this.
#[derive(Default)]
pub(crate) struct Pipeline<'r> {
    inner: Option<Rc<Inner<'r>>>,
}

impl<'r> Pipeline<'r> {
    fn inner(&mut self) -> &Rc<Inner<'r>> {
        self.inner.get_or_insert_with(|| {
            Rc::new(Inner {
                shared: Arc::new(Shared {
                    state: Mutex::new(State {
                        pipes: Vec::new(),
                        abandoned: false,
                        generation: 0,
                    }),
                    changed: Condvar::new(),
                    caller: std::thread::current().id(),
                }),
                feeds: RefCell::new(Vec::new()),
                workers: RefCell::new(Vec::new()),
            })
        })
    }

    fn new_pipe(&mut self) -> usize {
        let mut state = self.inner().shared.lock();
        state.pipes.push(PipeState {
            chunks: VecDeque::with_capacity(PIPE_DEPTH),
            spare: Vec::new(),
            end: End::Open,
        });
        state.pipes.len() - 1
    }

    /// The input for a coder on the caller's thread.
    pub(crate) fn here(&mut self, stage: Stage<'r>) -> Box<dyn Read + 'r> {
        match stage {
            Stage::Leaf(reader, _) => reader,
            Stage::OwnedLeaf(reader, _) => reader,
            Stage::Here(reader) => reader,
            Stage::There(pipe) => Box::new(CallerInput {
                inner: Rc::clone(self.inner()),
                pipe,
                buf: Vec::new(),
                pos: 0,
            }),
        }
    }

    /// The last stage of a chain, which the caller reads its bytes from:
    /// as [`Pipeline::here`], keeping a coder's own output for
    /// [`DecodeRead::push`].
    pub(crate) fn top(&mut self, stage: Stage<'r>) -> Box<dyn DecodeRead + 'r> {
        match stage {
            Stage::Here(reader) => reader,
            Stage::There(pipe) => Box::new(CallerInput {
                inner: Rc::clone(self.inner()),
                pipe,
                buf: Vec::new(),
                pos: 0,
            }),
            stage => Box::new(ReadOnly(self.here(stage))),
        }
    }

    /// The input for a coder on a thread of its own. A coder on the caller's
    /// thread cannot be one: [`offload_plan`] never asks for that.
    pub(crate) fn there(&mut self, stage: Stage<'r>) -> io::Result<Box<dyn Read + Send>> {
        let pipe = match stage {
            // CLockedSequentialInStreamMT::Read feeds SDK coders directly.
            // A complete positional source likewise needs no caller-fed
            // input pipe. Its buffer, 64 KiB at most, fits within the
            // conservative input-pipe reservation retained by
            // Chain::with_serial_coder.
            Stage::OwnedLeaf(source, len) => return Ok(Box::new(PackInput::new(source, len))),
            Stage::There(pipe) => pipe,
            Stage::Leaf(source, _) => {
                let pipe = self.new_pipe();
                self.inner().feeds.borrow_mut().push(Feed {
                    source,
                    pipe,
                    done: false,
                });
                pipe
            }
            Stage::Here(_) => {
                return Err(crate::Error::internal(
                    "a coder stage cannot read a coder on the caller's thread",
                )
                .into_io());
            }
        };
        Ok(Box::new(StageInput {
            shared: Arc::clone(&self.inner().shared),
            pipe,
            buf: Vec::new(),
            pos: 0,
        }))
    }

    /// Starts a thread for a coder that is still to be built.
    ///
    /// The thread comes first because building the coder takes its input,
    /// and a pack stream given to a stage cannot be taken back: a thread that
    /// cannot be had has to be known while the coder can still be built on
    /// the caller's.
    ///
    /// # Errors
    ///
    /// Whatever the system refused the thread with.
    pub(crate) fn reserve(&mut self) -> io::Result<Reserved> {
        #[cfg(test)]
        if !take_stage_thread() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let (coder, waiting) = mpsc::channel::<(usize, Box<dyn Read + Send>)>();
        let shared = Arc::clone(&self.inner().shared);
        let worker = std::thread::Builder::new()
            .name("sevenz-coder".into())
            .spawn(move || {
                // No coder: its chain failed to build, and is gone.
                let Ok((pipe, mut coder)) = waiting.recv() else {
                    return;
                };
                let ran = catch_unwind(AssertUnwindSafe(|| run_stage(&shared, pipe, &mut *coder)));
                if ran.is_err() {
                    let mut state = shared.lock();
                    state.pipes[pipe].end =
                        End::Failed(Error::internal("a coder stage panicked").into_io());
                    shared.changed(&mut state);
                }
            })?;
        self.inner().workers.borrow_mut().push(worker);
        Ok(Reserved { coder })
    }

    /// Hands `coder` to the thread reserved for it.
    pub(crate) fn start(&mut self, thread: Reserved, coder: Box<dyn Read + Send>) -> Stage<'r> {
        let pipe = self.new_pipe();
        if thread.coder.send((pipe, coder)).is_err() {
            // The thread waits for exactly this and cannot have gone. Were
            // it gone all the same, the pipe's reader is told so and is not
            // left waiting for a writer.
            let shared = &self.inner().shared;
            let mut state = shared.lock();
            state.pipes[pipe].end =
                End::Failed(Error::internal("a coder stage did not start").into_io());
            shared.changed(&mut state);
        }
        Stage::There(pipe)
    }

    /// Starts `coder` on a thread of its own.
    #[cfg(test)]
    fn spawn(&mut self, coder: Box<dyn Read + Send>) -> io::Result<Stage<'r>> {
        let thread = self.reserve()?;
        Ok(self.start(thread, coder))
    }
}

/// A coder another coder reads, held to the output size its header declares.
///
/// A coder's own output is counted by whoever reads the block, but what one
/// coder makes for the next is seen by nobody: unchecked, a coder that
/// decodes far past its declared size under one that discards its input (a
/// zstd skippable frame) does work no limit knows of. Output past the
/// declared size fails the read that finds it.
///
/// The cost is a comparison and a subtraction a call, none per byte, and the
/// one read past the end that a reader looking for the end makes anyway.
pub(crate) struct DeclaredOutput<R> {
    inner: R,
    left: u64,
}

impl<R: Read> DeclaredOutput<R> {
    pub(crate) fn new(inner: R, declared: u64) -> Self {
        Self {
            inner,
            left: declared,
        }
    }

    /// The end of the stream, if that is where the declared size leaves it.
    fn end(&mut self) -> io::Result<usize> {
        match self.inner.read(&mut [0u8; 1])? {
            0 => Ok(0),
            _ => Err(Error::corrupted("a coder's output runs past its declared size").into_io()),
        }
    }

    /// `max` held to what is left.
    fn within(&self, max: usize) -> usize {
        usize::try_from(self.left).map_or(max, |left| max.min(left))
    }
}

impl<R: Read> Read for DeclaredOutput<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max = self.within(buf.len());
        if max == 0 {
            return self.end();
        }
        let size = self.inner.read(&mut buf[..max])?;
        self.left = self.left.saturating_sub(size as u64);
        Ok(size)
    }
}

impl<R: DecodeRead> DecodeRead for DeclaredOutput<R> {
    fn supports_borrowed(&self) -> bool {
        self.inner.supports_borrowed()
    }

    fn read_borrowed(
        &mut self,
        max: usize,
        sink: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Option<io::Result<usize>> {
        if max == 0 {
            return Some(Ok(0));
        }
        let max = self.within(max);
        if max == 0 {
            return self.inner.supports_borrowed().then(|| self.end());
        }
        let left = &mut self.left;
        self.inner.read_borrowed(max, &mut |bytes| {
            *left = left.saturating_sub(bytes.len() as u64);
            sink(bytes)
        })
    }

    fn push(&mut self, max: usize, sink: &mut dyn FnMut(&[u8])) -> Option<io::Result<usize>> {
        if max == 0 {
            return Some(Ok(0));
        }
        let max = self.within(max);
        if max == 0 {
            return Some(self.end());
        }
        let size = self.inner.push(max, sink)?;
        if let Ok(size) = size {
            self.left = self.left.saturating_sub(size as u64);
        }
        Some(size)
    }
}

/// A thread waiting for the coder it will run. Dropped without one, it ends.
pub(crate) struct Reserved {
    coder: mpsc::Sender<(usize, Box<dyn Read + Send>)>,
}

/// One block's chain of coders as it is assembled, bottom up: each coder is
/// built on the caller's thread or given one of its own, as
/// [`offload_plan`] decided for the block.
pub(crate) struct Chain<'r> {
    pub(crate) pipeline: Pipeline<'r>,
    offload: u64,
    /// The one coder that is built with the reader's live LZMA2 control, and
    /// so may decode in parallel: see [`parallel_lzma2_coder`].
    parallel_lzma2: Option<usize>,
    /// At most one BZip2 coder decoding on workers of its own, and how many:
    /// its own thread's share and every thread left after the caller and the
    /// stage threads. LZMA2 retains its existing worker budget.
    parallel_bzip2: Option<(usize, u32)>,
}

impl<'r> Chain<'r> {
    /// Plans `block`'s chain for `opts.threads`.
    ///
    /// The pipes of a plan are memory the chain holds beyond its coders'.
    /// They are added to `opts.reserved_kb`, where the sized coders' own
    /// share already is, and a plan whose pipes do not fit under
    /// `memory_limit_bytes` beside the coders is given up: the block then
    /// decodes on the caller's thread, as it would with one thread.
    ///
    /// Beside every coder, that is, and not the sized ones alone: the
    /// filters and the fixed-size codecs are counted at the memory model's
    /// figures (`opts.unsized_kb`, from `unsized_coders_memory_kb`), so the
    /// pipes are opened only where the limit holds the whole chain and them.
    /// Those figures stay out of `opts.reserved_kb`, which a coder fitting
    /// itself to what is left subtracts: its own would be in it.
    ///
    /// A framing-only probe may prove the largest LZMA2 stream is one run.
    /// Keep its ring decoder serial, while allowing it a pipeline stage to
    /// overlap the other coders. An unproven stream retains the normal plan.
    pub(crate) fn with_serial_coder(
        block: &Block,
        opts: &mut DecodeOptions<'_>,
        serial: Option<usize>,
    ) -> Self {
        let parallel_lzma2 = parallel_lzma2_coder(block).filter(|&index| Some(index) != serial);
        // The BZip2 coder's own thread, the caller's, only scans and copies
        // once workers decode, so it counts as one of them. Where the threads
        // left or the limit have no room for two, the coder decodes on one
        // thread and the chain is planned like any other. Only `bzip2-turbo`
        // decodes with workers; `bzip2-permissive` is one thread.
        if cfg!(feature = "bzip2")
            && parallel_lzma2.is_none()
            && opts.threads > 1
            && let Some(index) = parallel_bzip2_coder(block)
        {
            let reserved_kb = opts.reserved_kb;
            let plan = offload_plan_with(block, opts.threads, serial, Some(index));
            let offload = Self::room_for_pipes(block, opts, plan);
            let budget = opts.threads.saturating_sub(offload.count_ones());
            if let Some(workers) = Self::room_for_bzip2_workers(opts, budget) {
                return Self {
                    pipeline: Pipeline::default(),
                    offload,
                    parallel_lzma2,
                    parallel_bzip2: Some((index, workers)),
                };
            }
            opts.reserved_kb = reserved_kb;
        }
        let plan = match serial {
            None => offload_plan(block, opts.threads),
            Some(_) => offload_plan_with(block, opts.threads, serial, None),
        };
        let offload = Self::room_for_pipes(block, opts, plan);
        Self {
            pipeline: Pipeline::default(),
            offload,
            parallel_lzma2,
            parallel_bzip2: None,
        }
    }

    /// [`Chain::with_serial_coder`], with nothing proven about the block.
    #[cfg(test)]
    fn new(block: &Block, opts: &mut DecodeOptions<'_>) -> Self {
        Self::with_serial_coder(block, opts, None)
    }

    /// `offload` with its pipes charged to `opts.reserved_kb`, or no plan at
    /// all where the limit does not hold them beside the chain's coders.
    fn room_for_pipes(block: &Block, opts: &mut DecodeOptions<'_>, offload: u64) -> u64 {
        if offload == 0 {
            return 0;
        }
        let pipes_kb = plan_pipes(block, offload)
            .saturating_mul(PIPE_BYTES)
            .div_ceil(1024);
        let chain_kb = opts.reserved_kb.saturating_add(pipes_kb);
        if chain_kb.saturating_add(opts.unsized_kb) > opts.limits.memory_limit_kb() {
            return 0;
        }
        opts.reserved_kb = chain_kb;
        offload
    }

    /// The most BZip2 decode workers, two up to `budget`, whose memory the
    /// limit holds, charging them to `opts.reserved_kb`; `None` when not even
    /// two fit.
    ///
    /// The memory model counts BZip2 at its compact single-threaded figure.
    /// Decode workers need more than that, and more for each one, so under a
    /// finite limit only as many are taken as fit beside everything the chain
    /// already holds; where two do not, the coder decodes on one thread, as it
    /// would with no thread to spare. Without a limit nothing is charged.
    fn room_for_bzip2_workers(opts: &mut DecodeOptions<'_>, budget: u32) -> Option<u32> {
        if budget < 2 {
            return None;
        }
        if opts.limits.memory_limit_bytes == u64::MAX {
            return Some(budget);
        }
        (2..=budget).rev().find(|&workers| {
            #[cfg(feature = "bzip2")]
            let extra_kb =
                usize::try_from(crate::container::bzip2_worker_bytes(workers).div_ceil(1024))
                    .unwrap_or(usize::MAX);
            // Without the codec no BZip2 coder is built, so nothing is charged.
            #[cfg(not(feature = "bzip2"))]
            let extra_kb = {
                let _ = workers;
                0
            };
            let chain_kb = opts.reserved_kb.saturating_add(extra_kb);
            if chain_kb.saturating_add(opts.unsized_kb) > opts.limits.memory_limit_kb() {
                return false;
            }
            opts.reserved_kb = chain_kb;
            true
        })
    }

    /// Builds the coder at `index` of `block` over `input`.
    pub(crate) fn add(
        &mut self,
        block: &Block,
        input: Stage<'r>,
        index: usize,
        password: &Password,
        opts: &DecodeOptions<'_>,
    ) -> Result<Stage<'r>, Error> {
        let coder = &block.coders[index];
        let len = block.get_unpack_size_at_index(index);
        // The block's own output is held to its size by the block's reader;
        // every other coder's is held here.
        let feeds_a_coder = block
            .bind_pairs()
            .iter()
            .any(|pair| pair.out_index == index as u64);
        if coder.encoder_method_id() == EncoderMethod::ID_COPY
            && opts.limits.memory_limit_bytes != u64::MAX
        {
            // COPY has no properties, allocation or length check in
            // add_decoder: it forwards the input. Preserve that stage's
            // push buffer, including AES plaintext, rather than hide it
            // behind a second COPY buffer. A leaf uses the same charged
            // pack buffer as the ordinary construction below. Declared
            // lengths and CRCs remain checked by the enclosing readers.
            let stage = match input {
                Stage::Leaf(source, len) => Stage::Here(Box::new(PackInput::new(source, len))),
                Stage::OwnedLeaf(source, len) => Stage::Here(Box::new(PackInput::new(source, len))),
                stage => stage,
            };
            return Ok(match stage {
                Stage::Here(source) if feeds_a_coder => {
                    Stage::Here(Box::new(DeclaredOutput::new(source, len)))
                }
                // A stage on a thread of its own was held to its own size
                // before it started.
                stage => stage,
            });
        }
        // Every other LZMA2 coder of the chain is built without the control,
        // which is what a single-threaded plan is.
        let single_threaded;
        let opts = if coder.encoder_method_id() == EncoderMethod::ID_BZIP2 {
            let threads = match self.parallel_bzip2 {
                Some((parallel, workers)) if parallel == index => workers,
                _ => 1,
            };
            single_threaded = DecodeOptions { threads, ..*opts };
            &single_threaded
        } else if coder.encoder_method_id() == EncoderMethod::ID_LZMA2
            && self.parallel_lzma2 != Some(index)
        {
            single_threaded = DecodeOptions {
                lzma2_control: None,
                ..*opts
            };
            &single_threaded
        } else {
            opts
        };
        if index < 64 && self.offload & (1 << index) != 0 {
            match self.pipeline.reserve() {
                Ok(thread) => {
                    let input = self.pipeline.there(input)?;
                    let decoder = add_decoder(input, len, coder, password, opts)?;
                    let decoder: Box<dyn Read + Send> = if feeds_a_coder {
                        Box::new(DeclaredOutput::new(decoder, len))
                    } else {
                        Box::new(decoder)
                    };
                    return Ok(self.pipeline.start(thread, decoder));
                }
                // No thread to be had. This coder and every one after it is
                // built on the caller's thread, reading the stages already
                // started through their pipes: slower, and the same bytes.
                Err(_) => self.offload = 0,
            }
        }
        // A pack stream read on this thread is buffered where the coder reads
        // it in small pieces: see `PackInput`.
        let input: Box<dyn Read + 'r> = match input {
            Stage::Leaf(source, len) => Box::new(PackInput::new(source, len)),
            Stage::OwnedLeaf(source, len) => Box::new(PackInput::new(source, len)),
            stage => self.pipeline.here(stage),
        };
        let decoder = add_decoder(input, len, coder, password, opts)?;
        Ok(Stage::Here(if feeds_a_coder {
            Box::new(DeclaredOutput::new(decoder, len))
        } else {
            Box::new(decoder)
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::unsized_coders_memory_kb;

    fn data(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 + i / 300) as u8).collect()
    }

    /// Bytes through a stage that only copies come out as they went in.
    #[test]
    fn a_copying_stage_passes_its_input_through() {
        let input = data(10 << 20 | 12345);
        let mut pipeline = Pipeline::default();
        let leaf = Stage::Leaf(Box::new(io::Cursor::new(input.clone())), input.len() as u64);
        let stage_input = pipeline.there(leaf).unwrap();
        let stage = pipeline.spawn(stage_input).unwrap();
        let second = pipeline.there(stage).unwrap();
        let stage = pipeline.spawn(second).unwrap();
        let mut out = Vec::new();
        let mut reader = pipeline.here(stage);
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out.len(), input.len());
        assert!(out == input);
        // The end stays the end: the last piece is not read a second time.
        let mut more = [0u8; 64];
        assert_eq!(reader.read(&mut more).unwrap(), 0);
        assert_eq!(reader.read(&mut more).unwrap(), 0);
    }

    /// A reader that hands out `good` bytes and then fails.
    struct FailsAfter {
        good: usize,
    }

    impl Read for FailsAfter {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.good == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "broken coder"));
            }
            let n = out.len().min(self.good).min(1000);
            out[..n].fill(7);
            self.good -= n;
            Ok(n)
        }
    }

    #[test]
    fn recycled_storage_never_exposes_bytes_beyond_a_short_fill() {
        let mut state = PipeState {
            chunks: VecDeque::from([vec![1; PIPE_CHUNK]]),
            spare: Vec::new(),
            end: End::Open,
        };
        let mut consumed = vec![0xaa; PIPE_CHUNK];
        assert!(state.take(&mut consumed).unwrap().unwrap());
        let mut reused = state.spare();
        assert_eq!(reused.len(), PIPE_CHUNK);
        assert!(reused.iter().all(|&byte| byte == 0xaa));
        let error = fill(&mut FailsAfter { good: 17 }, &mut reused).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(reused, [7; 17]);
    }

    /// What a stage produced before it failed arrives first, and then its
    /// error, unchanged, in the reader above it.
    #[test]
    fn a_failing_stage_delivers_what_it_made_and_then_its_error() {
        let good = 3 * PIPE_CHUNK + 777;
        let mut pipeline = Pipeline::default();
        let stage = pipeline.spawn(Box::new(FailsAfter { good })).unwrap();
        let second = pipeline.there(stage).unwrap();
        let stage = pipeline.spawn(second).unwrap();
        let mut reader = pipeline.here(stage);
        let mut out = Vec::new();
        let error = reader.read_to_end(&mut out).unwrap_err();
        assert_eq!(out.len(), good);
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "broken coder");
        // Reading on after the error is still an error, never a clean end.
        assert!(reader.read(&mut [0u8; 8]).is_err());
    }

    /// A reader dropped half way stops its stages, whatever they were doing.
    #[test]
    fn a_reader_dropped_half_way_stops_its_stages() {
        let input = data(8 << 20);
        let mut pipeline = Pipeline::default();
        let leaf = Stage::Leaf(Box::new(io::Cursor::new(input)), 8 << 20);
        let stage_input = pipeline.there(leaf).unwrap();
        let stage = pipeline.spawn(stage_input).unwrap();
        let mut reader = pipeline.here(stage);
        let mut some = vec![0u8; 1000];
        reader.read_exact(&mut some).unwrap();
        // Joins the stage, which is waiting for room in a full pipe.
        drop(reader);
        drop(pipeline);
    }

    fn coder(method: &[u8], inputs: u64) -> crate::block::Coder {
        let mut coder = crate::block::Coder::single_stream();
        coder.set_id_size(u8::try_from(method.len()).expect("test method ID fits a byte"));
        coder.set_stream_counts(inputs, 1);
        coder.decompression_method_id_mut().copy_from_slice(method);
        coder
    }

    fn bind(in_index: u64, out_index: u64) -> crate::block::BindPair {
        crate::block::BindPair {
            in_index,
            out_index,
        }
    }

    /// AES (coder 1) under LZMA2 (coder 0), as 7-Zip writes it, with the
    /// LZMA2 coder of `lzma2` bytes over `aes` bytes of ciphertext.
    fn aes_under(method: &[u8], unpacked: u64, packed: u64) -> Block {
        let mut block = Block::with_coders(vec![
            coder(method, 1),
            coder(EncoderMethod::ID_AES256_SHA256, 1),
        ]);
        block.set_streams(
            2,
            2,
            vec![bind(0, 1)].into(),
            vec![1].into(),
            vec![unpacked, packed].into(),
        );
        block
    }

    /// A BCJ2 graph as 7-Zip writes it: BCJ2 (coder 0) over a main-stream
    /// coder (1) and two LZMA coders for the call and jump streams (2, 3),
    /// with the range-coder stream straight off the pack streams.
    fn bcj2(main: &[u8], main_len: u64, side_len: u64) -> Block {
        let mut block = Block::with_coders(vec![
            coder(EncoderMethod::ID_BCJ2, 4),
            coder(main, 1),
            coder(EncoderMethod::ID_LZMA, 1),
            coder(EncoderMethod::ID_LZMA, 1),
        ]);
        block.set_streams(
            7,
            4,
            vec![bind(0, 1), bind(1, 2), bind(2, 3)].into(),
            vec![4, 5, 6, 3].into(),
            vec![main_len + 2 * side_len, main_len, side_len, side_len].into(),
        );
        block
    }

    /// A chain of LZMA2 coders, the first on top and each reading the next,
    /// over AES when `aes` gives its length.
    fn lzma2_chain(sizes: &[u64], aes: Option<u64>) -> Block {
        let mut coders: Vec<_> = sizes
            .iter()
            .map(|_| coder(EncoderMethod::ID_LZMA2, 1))
            .collect();
        let mut unpack_sizes = sizes.to_vec();
        if let Some(len) = aes {
            coders.push(coder(EncoderMethod::ID_AES256_SHA256, 1));
            unpack_sizes.push(len);
        }
        let count = coders.len() as u64;
        let mut block = Block::with_coders(coders);
        block.set_streams(
            count as usize,
            count as usize,
            (1..count).map(|index| bind(index - 1, index)).collect(),
            vec![count - 1].into(),
            unpack_sizes.into(),
        );
        block
    }

    /// One LZMA2 coder of a chain decodes in parallel: the one with the most
    /// to decode. Each used to be planned for by itself, and counted as
    /// parallel here whether or not it was the one.
    #[test]
    fn a_chain_has_one_parallel_lzma2_coder() {
        const MIB: u64 = 1 << 20;
        let lzma = aes_under(EncoderMethod::ID_LZMA, 64 * MIB, 32 * MIB);
        assert_eq!(parallel_lzma2_coder(&lzma), None);
        let one = aes_under(EncoderMethod::ID_LZMA2, 64 * MIB, 32 * MIB);
        assert_eq!(parallel_lzma2_coder(&one), Some(0));
        let main = bcj2(EncoderMethod::ID_LZMA2, 64 * MIB, 2 * MIB);
        assert_eq!(parallel_lzma2_coder(&main), Some(1));

        // Of two, the larger, wherever it sits; of two the same, the first.
        let top = lzma2_chain(&[64 * MIB, 60 * MIB], None);
        assert_eq!(parallel_lzma2_coder(&top), Some(0));
        let under = lzma2_chain(&[60 * MIB, 64 * MIB], None);
        assert_eq!(parallel_lzma2_coder(&under), Some(1));
        let same = lzma2_chain(&[64 * MIB, 64 * MIB], None);
        assert_eq!(parallel_lzma2_coder(&same), Some(0));

        // The other one decodes on one thread, so it is a coder that costs
        // real CPU on whichever thread it is given: alone with the caller's
        // thread it stays there, and beside a cipher both get a thread.
        assert_eq!(offload_plan(&top, 8), 0);
        assert_eq!(offload_plan(&under, 8), 0);
        let over_aes = lzma2_chain(&[64 * MIB, 60 * MIB], Some(60 * MIB));
        assert_eq!(parallel_lzma2_coder(&over_aes), Some(0));
        assert_eq!(offload_plan(&over_aes, 8), 0b110);
    }

    /// A filter over one decompressor on the caller's thread: the
    /// decompressor gets the thread. Over a parallel LZMA2 coder there is
    /// nothing to move, unless that coder is proven to be one run.
    #[test]
    fn a_filter_overlaps_the_one_coder_below_it() {
        const MIB: u64 = 1 << 20;
        let under = |filter: &[u8], method: &[u8], size: u64| {
            let mut block = aes_under(filter, size, size);
            block.coders[1] = coder(method, 1);
            block
        };
        for filter in [
            EncoderMethod::ID_BCJ_X86,
            EncoderMethod::ID_BCJ_ARM64,
            EncoderMethod::ID_DELTA,
        ] {
            let lzma = under(filter, EncoderMethod::ID_LZMA, 64 * MIB);
            assert_eq!(offload_plan(&lzma, 1), 0);
            assert_eq!(offload_plan(&lzma, 2), 0b10);
            assert_eq!(offload_plan(&lzma, 8), 0b10);
            let small = under(filter, EncoderMethod::ID_LZMA, MIB - 1);
            assert_eq!(offload_plan(&small, 8), 0);
            let lzma2 = under(filter, EncoderMethod::ID_LZMA2, 64 * MIB);
            assert_eq!(offload_plan(&lzma2, 8), 0);
            assert_eq!(offload_plan_with(&lzma2, 1, Some(1), None), 0);
            assert_eq!(offload_plan_with(&lzma2, 2, Some(1), None), 0b10);
        }
        // Copy costs nothing to run, and no thread is worth it.
        let copy = under(EncoderMethod::ID_BCJ_X86, EncoderMethod::ID_COPY, 64 * MIB);
        assert_eq!(offload_plan(&copy, 8), 0);
    }

    #[test]
    fn proven_single_run_coders_share_the_graph_thread_budget() {
        const MIB: u64 = 1 << 20;
        let main = bcj2(EncoderMethod::ID_LZMA2, 64 * MIB, 2 * MIB);
        assert_eq!(offload_plan_with(&main, 1, Some(1), None), 0);
        assert_eq!(offload_plan_with(&main, 2, Some(1), None), 0b0010);
        assert_eq!(offload_plan_with(&main, 8, Some(1), None), 0b1110);
        assert_eq!(offload_plan_with(&main, 8, None, None), 0b1100);
    }

    /// A BZip2 coder below filters alone has every thread as a worker, and no
    /// stage; where the limit has no room for two workers it is a stage, and
    /// where it has none for the pipes either, a coder on the caller's thread.
    #[cfg(feature = "bzip2")]
    #[test]
    fn a_bzip2_coder_under_filters_decodes_on_workers() {
        const MIB: u64 = 1 << 20;
        let under = |over: &[u8], size: u64| {
            let mut block = aes_under(over, size, size);
            block.coders[1] = coder(EncoderMethod::ID_BZIP2, 1);
            block
        };
        let unsized_kb = usize::try_from(crate::container::BZIP2_BYTES / 1024).unwrap();
        let plan = |block: &Block, threads: u32, limit: u64| {
            let limits = crate::ArchiveLimits::memory(limit);
            let mut opts = DecodeOptions::header(&limits);
            opts.threads = threads;
            opts.unsized_kb = unsized_kb;
            let chain = Chain::new(block, &mut opts);
            (chain.offload, chain.parallel_bzip2, opts.reserved_kb)
        };
        for filter in [EncoderMethod::ID_BCJ_X86, EncoderMethod::ID_DELTA] {
            let block = under(filter, 64 * MIB);
            assert_eq!(plan(&block, 1, u64::MAX), (0, None, 0));
            for threads in [2, 3, 8] {
                assert_eq!(plan(&block, threads, u64::MAX), (0, Some((1, threads)), 0));
            }
            assert_eq!(plan(&under(filter, MIB - 1), 8, u64::MAX), (0, None, 0));

            let limit = |kb: usize| (unsized_kb + kb) as u64 * 1024;
            let two_kb =
                usize::try_from(crate::container::bzip2_worker_bytes(2).div_ceil(1024)).unwrap();
            let pipes_kb = plan_pipes(&block, 0b10) * PIPE_BYTES / 1024;
            assert!(pipes_kb < two_kb);
            assert_eq!(plan(&block, 8, limit(two_kb)), (0, Some((1, 2)), two_kb));
            assert_eq!(plan(&block, 8, limit(two_kb - 1)), (0b10, None, pipes_kb));
            assert_eq!(plan(&block, 8, limit(pipes_kb - 1)), (0, None, 0));
        }
        // Under a coder that is no filter, nothing changes.
        let lz4 = under(EncoderMethod::ID_LZ4, 64 * MIB);
        assert_eq!(parallel_bzip2_coder(&lz4), None);
        assert_eq!(plan(&lz4, 8, u64::MAX).1, None);
    }

    #[cfg(feature = "bzip2")]
    #[test]
    fn bzip2_reconstruction_workers_use_only_the_remaining_thread_budget() {
        let limits = crate::ArchiveLimits::default();
        let mut block = aes_under(EncoderMethod::ID_BZIP2, 64 << 20, 32 << 20);
        // A cipher keeps ahead from the caller's thread: every thread works.
        for threads in [1, 2, 3, 4, 8] {
            let mut opts = DecodeOptions::header(&limits);
            opts.threads = threads;
            let chain = Chain::new(&block, &mut opts);
            assert_eq!(chain.offload, 0);
            let workers = (threads > 1).then_some((0, threads));
            assert_eq!(chain.parallel_bzip2, workers);
        }
        // A decompressor below takes one of them.
        block.coders[1] = coder(EncoderMethod::ID_LZMA, 1);
        for threads in [1, 2, 3, 4, 8] {
            let mut opts = DecodeOptions::header(&limits);
            opts.threads = threads;
            let chain = Chain::new(&block, &mut opts);
            let stages = chain.offload.count_ones();
            match chain.parallel_bzip2 {
                // The coder's thread and every one left, and no more.
                Some((_, workers)) => assert_eq!(stages + workers, threads),
                None => assert!(threads < 3),
            }
            assert_eq!(chain.parallel_bzip2.is_some(), threads >= 3);
        }
        block.coders[1] = coder(EncoderMethod::ID_BZIP2, 1);
        let mut opts = DecodeOptions::header(&limits);
        opts.threads = 8;
        let chain = Chain::new(&block, &mut opts);
        assert_eq!(
            chain.parallel_bzip2,
            Some((0, 8 - chain.offload.count_ones()))
        );
        block.coders[1] = coder(EncoderMethod::ID_LZMA2, 1);
        let chain = Chain::new(&block, &mut opts);
        assert!(chain.parallel_bzip2.is_none());
    }

    /// A finite limit keeps as many workers as their memory allows: each
    /// costs the chain its share of the decoder's bound beyond the
    /// single-threaded figure the model already counts, a tighter limit takes
    /// fewer, and only where two do not fit does the coder fall back to one
    /// thread.
    #[cfg(feature = "bzip2")]
    #[test]
    fn a_finite_limit_keeps_the_bzip2_worker_where_its_memory_fits() {
        let mut block = aes_under(EncoderMethod::ID_BZIP2, 64 << 20, 32 << 20);
        block.coders[1] = coder(EncoderMethod::ID_LZMA, 1);
        let unsized_kb = usize::try_from(crate::container::BZIP2_BYTES / 1024).unwrap();
        let extra_kb = |workers: u32| {
            usize::try_from(crate::container::bzip2_worker_bytes(workers).div_ceil(1024)).unwrap()
        };
        assert!(extra_kb(2) > 0);
        assert!(extra_kb(3) > extra_kb(2));
        let plan = |limit: u64| {
            let limits = crate::ArchiveLimits::memory(limit);
            let mut opts = DecodeOptions::header(&limits);
            opts.threads = 8;
            opts.unsized_kb = unsized_kb;
            let chain = Chain::new(&block, &mut opts);
            (chain.offload, chain.parallel_bzip2, opts.reserved_kb)
        };
        // The pipes alone, as an unlimited plan charges them.
        let (offload, worker, pipes_kb) = plan(u64::MAX);
        assert_ne!(offload, 0);
        let budget = 8 - offload.count_ones();
        assert_eq!(worker, Some((0, budget)));
        let need =
            |workers: u32| u64::try_from(pipes_kb + unsized_kb + extra_kb(workers)).unwrap() * 1024;
        for limit in [need(budget), 4 << 30] {
            let (o, worker, reserved_kb) = plan(limit);
            assert_eq!(o, offload, "limit {limit}");
            assert_eq!(worker, Some((0, budget)), "limit {limit}");
            assert_eq!(reserved_kb, pipes_kb + extra_kb(budget), "limit {limit}");
        }
        // One kilobyte short of every worker: one fewer.
        let (o, worker, reserved_kb) = plan(need(budget) - 1024);
        assert_eq!(o, offload);
        assert_eq!(worker, Some((0, budget - 1)));
        assert_eq!(reserved_kb, pipes_kb + extra_kb(budget - 1));
        let (o, worker, reserved_kb) = plan(need(2));
        assert_eq!(o, offload);
        assert_eq!(worker, Some((0, 2)));
        assert_eq!(reserved_kb, pipes_kb + extra_kb(2));
        let (o, worker, reserved_kb) = plan(need(2) - 1024);
        assert_eq!(o, offload);
        assert_eq!(worker, None);
        assert_eq!(reserved_kb, pipes_kb);
    }

    /// The decisions, for the chains 7-Zip writes.
    #[test]
    fn the_plan_gives_threads_only_to_coders_sharing_the_callers_thread() {
        const MIB: u64 = 1 << 20;
        // One thread: always the sequential chain.
        assert_eq!(
            offload_plan(&aes_under(EncoderMethod::ID_LZMA, 64 * MIB, 32 * MIB), 1),
            0
        );
        // AES under LZMA: the cipher gets a thread, LZMA stays on top.
        assert_eq!(
            offload_plan(&aes_under(EncoderMethod::ID_LZMA, 64 * MIB, 32 * MIB), 2),
            0b10
        );
        // AES under an LZMA2 coder that decodes in parallel: the cipher is
        // alone on the caller's thread, and stays there.
        assert_eq!(
            offload_plan(&aes_under(EncoderMethod::ID_LZMA2, 64 * MIB, 32 * MIB), 8),
            0
        );
        // An LZMA2 coder of one run decodes on the caller's thread, so the
        // cipher under it is worth a thread.
        assert_eq!(
            offload_plan(&aes_under(EncoderMethod::ID_LZMA2, MIB, MIB), 2),
            0b10
        );
        // Too little ciphertext to be worth a thread.
        assert_eq!(
            offload_plan(&aes_under(EncoderMethod::ID_LZMA, 64 * MIB, MIB / 2), 4),
            0
        );

        // BCJ2 over parallel LZMA2: the call and jump coders get threads,
        // the main stream's coder has its own workers already.
        assert_eq!(
            offload_plan(&bcj2(EncoderMethod::ID_LZMA2, 64 * MIB, 2 * MIB), 8),
            0b1100
        );
        // One of the two at two threads: the caller's is the other.
        let two = offload_plan(&bcj2(EncoderMethod::ID_LZMA2, 64 * MIB, 2 * MIB), 2);
        assert_eq!((two & 0b1100, two.count_ones()), (two, 1));
        // BCJ2 over an LZMA2 coder of one run, which decodes on the caller's
        // thread: all three coders, as over LZMA.
        assert_eq!(
            offload_plan(&bcj2(EncoderMethod::ID_LZMA2, MIB, 2 * MIB), 8),
            0b1110
        );
        // BCJ2 over LZMA: all three, as the threads allow, largest first.
        assert_eq!(
            offload_plan(&bcj2(EncoderMethod::ID_LZMA, 64 * MIB, 2 * MIB), 8),
            0b1110
        );
        assert_eq!(
            offload_plan(&bcj2(EncoderMethod::ID_LZMA, 64 * MIB, 2 * MIB), 2),
            0b0010
        );
        assert_eq!(
            offload_plan(&bcj2(EncoderMethod::ID_LZMA, 64 * MIB, 2 * MIB), 3).count_ones(),
            2
        );
        // Call and jump streams too small for a thread: only the main coder
        // is given one.
        assert_eq!(
            offload_plan(&bcj2(EncoderMethod::ID_LZMA, 64 * MIB, MIB / 4), 8),
            0b0010
        );
        // The same under parallel LZMA2 leaves the main coder alone on the
        // caller's thread with BCJ2, which is a filter: nothing to do.
        assert_eq!(
            offload_plan(&bcj2(EncoderMethod::ID_LZMA2, 64 * MIB, MIB / 4), 8),
            0
        );
    }

    /// A source that counts the bytes read from it and the reads made.
    struct Counting<R> {
        inner: R,
        bytes: Arc<std::sync::atomic::AtomicUsize>,
        reads: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl<R> Counting<R> {
        fn new(inner: R) -> Self {
            Self {
                inner,
                bytes: Arc::default(),
                reads: Arc::default(),
            }
        }
    }

    impl<R: Read> Read for Counting<R> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            use std::sync::atomic::Ordering;
            self.reads.fetch_add(1, Ordering::SeqCst);
            let n = self.inner.read(out)?;
            self.bytes.fetch_add(n, Ordering::SeqCst);
            Ok(n)
        }
    }

    /// Reads a two-coder chain over `packed`, the lower coder on a thread of
    /// its own if `offload`.
    fn read_chain(
        block: &Block,
        packed: Box<dyn Read>,
        offload: bool,
        limits: &crate::ArchiveLimits,
    ) -> (Vec<u8>, io::Result<()>) {
        let opts = DecodeOptions::header(limits);
        let mut chain = Chain {
            pipeline: Pipeline::default(),
            offload: if offload { 0b10 } else { 0 },
            parallel_lzma2: None,
            parallel_bzip2: None,
        };
        let password = Password::empty();
        let mut out = Vec::new();
        let build = || {
            let lower = chain.add(block, Stage::Leaf(packed, u64::MAX), 1, &password, &opts)?;
            let top = chain.add(block, lower, 0, &password, &opts)?;
            Ok::<_, Error>(chain.pipeline.top(top))
        };
        let read = match build() {
            Ok(mut top) => top.read_to_end(&mut out).map(|_| ()),
            Err(error) => Err(error.into_io()),
        };
        (out, read)
    }

    /// `data` as an LZMA2 stream of stored chunks.
    fn stored_lzma2(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, chunk) in data.chunks(1 << 16).enumerate() {
            out.push(if i == 0 { 1 } else { 2 });
            out.extend_from_slice(&u16::try_from(chunk.len() - 1).unwrap().to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out.push(0);
        out
    }

    /// LZMA2 (coder 1) declaring `middle` bytes, under `top` (coder 0)
    /// declaring `len`.
    fn over_lzma2(top: &[u8], len: u64, middle: u64) -> Block {
        let mut block = aes_under(top, len, middle);
        let mut lzma2 = coder(EncoderMethod::ID_LZMA2, 1);
        lzma2.set_properties(vec![16].into());
        block.coders[1] = lzma2;
        block
    }

    /// An LZMA2 coder whose output runs past its declared size fails the
    /// coder above it at once, instead of decoding on into a zstd frame that
    /// is skipped and never seen.
    #[cfg(any(feature = "zstd", feature = "mzstd"))]
    #[test]
    fn a_coder_may_not_make_more_than_it_declares_for_the_next() {
        use std::sync::atomic::Ordering;
        let skipped = 8usize << 20;
        let mut middle = 0x184D_2A50u32.to_le_bytes().to_vec();
        middle.extend_from_slice(&u32::try_from(skipped).unwrap().to_le_bytes());
        middle.resize(middle.len() + skipped, 0);
        // One raw block of two bytes.
        middle.extend_from_slice(&[
            0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x02, 0x11, 0x00, 0x00, 0x01, 0x00,
        ]);
        let packed = stored_lzma2(&middle);
        for limits in [
            crate::ArchiveLimits::default(),
            crate::ArchiveLimits::memory(1 << 30),
        ] {
            for offload in [false, true] {
                let honest = over_lzma2(EncoderMethod::ID_ZSTD, 2, middle.len() as u64);
                let source = Box::new(io::Cursor::new(packed.clone()));
                let (out, read) = read_chain(&honest, source, offload, &limits);
                read.unwrap();
                assert_eq!(out, [1, 0]);

                let hostile = over_lzma2(EncoderMethod::ID_ZSTD, 2, 1);
                let source = Counting::new(io::Cursor::new(packed.clone()));
                let taken = Arc::clone(&source.bytes);
                let (out, read) = read_chain(&hostile, Box::new(source), offload, &limits);
                let error = read.unwrap_err();
                assert!(out.is_empty());
                assert!(
                    format!("{error:?}").contains("past its declared size"),
                    "{error:?}"
                );
                // What the pipes and buffers read ahead, and no more.
                assert!(taken.load(Ordering::SeqCst) <= 2 * PIPE_BYTES);
            }
        }
    }

    /// The same under a COPY coder, which a finite limit passes its input
    /// straight through.
    #[test]
    fn a_coder_under_copy_is_held_to_its_declared_size() {
        let plain = data(100_000);
        let packed = stored_lzma2(&plain);
        for limits in [
            crate::ArchiveLimits::default(),
            crate::ArchiveLimits::memory(1 << 30),
        ] {
            for offload in [false, true] {
                for (middle, whole) in [(plain.len(), true), (plain.len() - 1, false)] {
                    let block =
                        over_lzma2(EncoderMethod::ID_COPY, plain.len() as u64, middle as u64);
                    let source = Box::new(io::Cursor::new(packed.clone()));
                    let (out, read) = read_chain(&block, source, offload, &limits);
                    assert!(out == plain[..middle]);
                    assert_eq!(read.is_ok(), whole, "{read:?}");
                }
            }
        }
    }

    /// Building a coder reads none of its input, whatever the coder: the
    /// thread that builds it may be the one that has to feed it.
    #[test]
    fn no_coder_reads_its_input_while_it_is_built() {
        use std::sync::atomic::Ordering;
        let limits = crate::ArchiveLimits::default();
        let coders: Vec<(&[u8], Vec<u8>)> = vec![
            (EncoderMethod::ID_COPY, vec![]),
            (EncoderMethod::ID_LZMA, vec![0x5d, 0, 0, 0x10, 0]),
            (EncoderMethod::ID_LZMA2, vec![16]),
            (EncoderMethod::ID_DELTA, vec![3]),
            (EncoderMethod::ID_BCJ_X86, vec![]),
            (EncoderMethod::ID_BCJ_ARM64, vec![]),
            #[cfg(feature = "ppmd")]
            (EncoderMethod::ID_PPMD, vec![6, 0, 0, 0x10, 0]),
            #[cfg(any(feature = "brotli", feature = "mbrotli"))]
            (EncoderMethod::ID_BROTLI, vec![]),
            #[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
            (EncoderMethod::ID_BZIP2, vec![]),
            #[cfg(feature = "deflate")]
            (EncoderMethod::ID_DEFLATE, vec![]),
            #[cfg(feature = "lz4")]
            (EncoderMethod::ID_LZ4, vec![]),
            #[cfg(any(feature = "zstd", feature = "mzstd"))]
            (EncoderMethod::ID_ZSTD, vec![]),
            #[cfg(feature = "aes256")]
            (EncoderMethod::ID_AES256_SHA256, vec![0x41, 0x00, 0xaa]),
        ];
        for threads in [1, 2] {
            for (method, properties) in &coders {
                let mut opts = DecodeOptions::header(&limits);
                opts.threads = threads;
                let mut coder = coder(method, 1);
                coder.set_properties(properties.clone().into());
                let source = Counting::new(io::Cursor::new(data(1 << 16)));
                let reads = Arc::clone(&source.reads);
                let built = add_decoder(source, 1 << 20, &coder, &"pw".into(), &opts);
                assert!(built.is_ok(), "{method:02x?}: {:?}", built.err());
                assert_eq!(reads.load(Ordering::SeqCst), 0, "{method:02x?}");
            }
        }
    }

    /// A stage's input read on the thread that has to feed it fails; it does
    /// not wait for a piece nobody can send.
    #[test]
    fn a_stage_read_while_it_is_built_fails_and_does_not_hang() {
        let mut pipeline = Pipeline::default();
        let leaf = Stage::Leaf(Box::new(io::Cursor::new(data(100))), 100);
        let mut input = pipeline.there(leaf).unwrap();
        let error = input.read(&mut [0u8; 8]).unwrap_err();
        assert!(format!("{error:?}").contains("Internal"), "{error:?}");
    }

    /// Brotli and LZ4, whose decoders open with a frame header, on a thread
    /// of their own under a filter: they decode, and refuse what they refuse
    /// on the caller's thread. A constructor reading its input would fail
    /// here, by [`StageInput`]'s own check, and not hang.
    #[cfg(feature = "compress")]
    #[test]
    fn coders_with_a_frame_header_decode_on_threads_of_their_own() {
        #[allow(unused_mut)]
        let mut streams: Vec<(&[u8], Vec<u8>)> = Vec::new();
        // A Delta filter's input whose every byte repeats the last decodes
        // to running sums; what matters is that both ways agree.
        let plain = data(700 << 10);
        #[cfg(feature = "lz4")]
        for frame_size in [0, 1 << 17] {
            use std::io::Write;
            let mut encoder = crate::codec::lz4::Lz4Encoder::new(Vec::new(), frame_size).unwrap();
            encoder.write_all(&plain).unwrap();
            streams.push((EncoderMethod::ID_LZ4, encoder.finish().unwrap()));
        }
        #[cfg(any(feature = "brotli", feature = "mbrotli"))]
        for frame_size in [0, 1 << 17] {
            use std::io::Write;
            let mut encoder =
                crate::codec::brotli::BrotliEncoder::new(Vec::new(), 1, 18, frame_size).unwrap();
            encoder.write_all(&plain).unwrap();
            streams.push((EncoderMethod::ID_BROTLI, encoder.finish().unwrap()));
        }
        let limits = crate::ArchiveLimits::default();
        for (method, stream) in &streams {
            let mut block = aes_under(
                EncoderMethod::ID_DELTA,
                plain.len() as u64,
                plain.len() as u64,
            );
            block.coders[1] = coder(method, 1);
            let read = |bytes: &[u8], offload: bool| {
                let source = Box::new(io::Cursor::new(bytes.to_vec()));
                let (out, read) = read_chain(&block, source, offload, &limits);
                (out, read.map_err(|error| format!("{error:?}")))
            };
            let (out, ok) = read(stream, false);
            ok.unwrap();
            assert_eq!(out.len(), plain.len());
            assert!(read(stream, true) == (out.clone(), Ok(())));
            // No thread to be had: built on the caller's.
            assert!(with_stage_threads(0, || read(stream, true)) == (out, Ok(())));

            // A skippable frame of a size neither codec writes, and a stream
            // that ends inside its first header.
            let mut wrong = 0x184D_2A50u32.to_le_bytes().to_vec();
            wrong.extend_from_slice(&9u32.to_le_bytes());
            wrong.extend_from_slice(&[0; 16]);
            for bad in [wrong.as_slice(), &stream[..2]] {
                let (_, refused) = read(bad, false);
                let error = refused.clone().unwrap_err();
                assert!(!error.contains("Internal"), "{error}");
                assert_eq!(read(bad, true).1, refused);
            }
            let (_, refused) = read(&wrong, true);
            assert!(refused.unwrap_err().contains("skippable frame size"));
        }
    }

    /// The pipes of a plan are charged to the memory limit with the coders,
    /// every one of them, and a plan they do not fit beside is given up for
    /// the caller's thread.
    #[test]
    fn a_plan_whose_pipes_do_not_fit_the_memory_limit_is_given_up() {
        const MIB: u64 = 1 << 20;
        let pipe_kb = PIPE_BYTES / 1024;
        // What the chain's sized coders were already granted.
        let coders_kb = 4096;
        // What the memory model holds for the cipher, and for BCJ2.
        let aes_kb = 1024;
        let bcj2_kb = 16 * 1024;
        let plan = |block: &Block, threads: u32, limit_kb: Option<usize>| {
            let limits = crate::ArchiveLimits {
                memory_limit_bytes: limit_kb.map_or(u64::MAX, |kb| kb as u64 * 1024),
                ..crate::ArchiveLimits::default()
            };
            let mut opts = DecodeOptions::header(&limits);
            opts.threads = threads;
            opts.reserved_kb = coders_kb;
            // As the reader sets it: the model's figures for the chain's
            // unsized coders.
            opts.unsized_kb = unsized_coders_memory_kb(
                block
                    .coders
                    .iter()
                    .enumerate()
                    .map(|(index, coder)| (coder, block.get_unpack_size_at_index(index))),
            );
            let chain = Chain::new(block, &mut opts);
            (chain.offload, opts.reserved_kb)
        };

        // AES under LZMA at two threads: the cipher's own pipe, and the pack
        // stream's that the caller's thread fills for it.
        let aes = aes_under(EncoderMethod::ID_LZMA, 64 * MIB, 32 * MIB);
        assert_eq!(plan_pipes(&aes, 0b10), 2);
        assert_eq!(
            plan(&aes, 2, Some(coders_kb + aes_kb + 2 * pipe_kb)),
            (0b10, coders_kb + 2 * pipe_kb)
        );
        assert_eq!(
            plan(&aes, 2, Some(coders_kb + aes_kb + 2 * pipe_kb - 1)),
            (0, coders_kb)
        );
        // Room for the sized coder and the pipes, and none for the cipher.
        assert_eq!(plan(&aes, 2, Some(coders_kb + 2 * pipe_kb)), (0, coders_kb));
        // Without a limit the plan stands, and what it holds is still said.
        assert_eq!(plan(&aes, 2, None), (0b10, coders_kb + 2 * pipe_kb));
        // One thread plans nothing and reserves nothing.
        assert_eq!(plan(&aes, 1, Some(coders_kb)), (0, coders_kb));

        // BCJ2 over LZMA at eight threads: three coders, each off a pack
        // stream of its own.
        let graph = bcj2(EncoderMethod::ID_LZMA, 64 * MIB, 2 * MIB);
        assert_eq!(plan_pipes(&graph, 0b1110), 6);
        assert_eq!(
            plan(&graph, 8, Some(coders_kb + bcj2_kb + 6 * pipe_kb)),
            (0b1110, coders_kb + 6 * pipe_kb)
        );
        assert_eq!(
            plan(&graph, 8, Some(coders_kb + bcj2_kb + 6 * pipe_kb - 1)),
            (0, coders_kb)
        );
        assert_eq!(
            plan(&graph, 8, Some(coders_kb + 6 * pipe_kb)),
            (0, coders_kb)
        );
    }

    /// What the plan counts beside the sized coders: the model's figure for
    /// each coder the chain check leaves out, and nothing twice.
    #[test]
    fn every_coder_the_chain_check_leaves_out_is_counted_for_the_pipes() {
        const MIB: u64 = 1 << 20;
        let kb = |coders: &[crate::block::Coder]| {
            unsized_coders_memory_kb(coders.iter().map(|coder| (coder, 64 * MIB)))
        };
        let with_properties = |method: &[u8], properties: &[u8]| {
            let mut coder = coder(method, 1);
            coder.set_properties(properties.to_vec().into());
            coder
        };
        // Sized coders are the chain check's: an LZMA coder of a 1 MiB
        // dictionary, an LZMA2 coder of the same, a PPMd coder of 16 MiB.
        let lzma = with_properties(EncoderMethod::ID_LZMA, &[0x5D, 0, 0, 0x10, 0]);
        let lzma2 = with_properties(EncoderMethod::ID_LZMA2, &[16]);
        assert_eq!(kb(&[lzma.clone(), lzma2.clone()]), 0);
        #[cfg(feature = "ppmd")]
        assert_eq!(
            kb(&[with_properties(EncoderMethod::ID_PPMD, &[6, 0, 0, 0, 1])]),
            0
        );
        // The rest at the model's figures, which add up along the chain.
        let aes = coder(EncoderMethod::ID_AES256_SHA256, 1);
        let bcj = coder(EncoderMethod::ID_BCJ_X86, 1);
        let bcj2 = coder(EncoderMethod::ID_BCJ2, 4);
        assert_eq!(kb(std::slice::from_ref(&aes)), 1024);
        assert_eq!(kb(std::slice::from_ref(&bcj2)), 16 * 1024);
        assert_eq!(kb(&[lzma2, bcj, aes]), 2 * 1024);
        assert_eq!(kb(&[bcj2, lzma.clone(), lzma.clone(), lzma]), 16 * 1024);
        assert_eq!(kb(&[coder(EncoderMethod::ID_COPY, 1)]), 0);
        assert_eq!(kb(&[coder(EncoderMethod::ID_ZSTD, 1)]), 160 * 1024);
        // No model, no figure: building the coder is what refuses it.
        assert_eq!(kb(&[coder(&[0x7F, 0x7F], 1)]), 0);
    }

    /// Every entry of an archive, in order, read at `threads`.
    fn decode_all(archive: &[u8], password: &str, threads: u32) -> Vec<(String, Vec<u8>)> {
        decode_all_with_source(archive, password, threads, false)
    }

    fn decode_all_with_source(
        archive: &[u8],
        password: &str,
        threads: u32,
        complete: bool,
    ) -> Vec<(String, Vec<u8>)> {
        let mut reader =
            crate::ArchiveReader::new(io::Cursor::new(archive), password.into()).unwrap();
        if complete {
            reader.set_positional_source(archive.to_vec());
            reader.set_input_complete(true);
        }
        reader.set_threads(threads);
        let mut out = Vec::new();
        reader
            .for_each_entries(|entry, data| {
                let mut bytes = Vec::new();
                data.read_to_end(&mut bytes)?;
                out.push((entry.name().to_string(), bytes));
                Ok(true)
            })
            .unwrap();
        out
    }

    /// Whether any block of the archive runs a coder on a thread of its own
    /// at `threads`.
    fn pipelined(archive: &[u8], password: &str, threads: u32) -> bool {
        let archive =
            crate::Archive::read(&mut io::Cursor::new(archive), &password.into()).unwrap();
        archive
            .blocks
            .iter()
            .any(|block| offload_plan(block, threads) != 0)
    }

    fn fixtures() -> Vec<(&'static str, &'static [u8], &'static str)> {
        // Only the codec features below add to the list, so with none of them
        // it is never changed.
        #[allow(unused_mut)]
        let mut fixtures: Vec<(&'static str, &'static [u8], &'static str)> = vec![
            (
                "lzma2_bcj2",
                include_bytes!("../tests/resources/7za433_7zip_lzma2_bcj2.7z"),
                "",
            ),
            (
                "delta_bcj2",
                include_bytes!("../tests/resources/delta_bcj2.7z"),
                "",
            ),
            (
                "lzma2_bcj_x86",
                include_bytes!("../tests/resources/decompress_example_lzma2_bcj_x86.7z"),
                "",
            ),
            (
                "bcj_arm64",
                include_bytes!("../tests/resources/decompress_example_bcj_arm64.7z"),
                "",
            ),
            ("delta", include_bytes!("../tests/resources/delta.7z"), ""),
            ("solid", include_bytes!("../tests/resources/solid.7z"), ""),
            (
                "non_solid",
                include_bytes!("../tests/resources/non_solid.7z"),
                "",
            ),
        ];
        #[cfg(feature = "aes256")]
        fixtures.extend([
            (
                "aes",
                include_bytes!("../tests/resources/encrypted.7z").as_slice(),
                "sevenz-rust",
            ),
            (
                "aes_small",
                include_bytes!("../tests/resources/aes_small_test.7z").as_slice(),
                "iBlm8NTigvru0Jr0",
            ),
        ]);
        #[cfg(feature = "ppmd")]
        fixtures.push(("ppmd", include_bytes!("../tests/resources/ppmd.7z"), ""));
        #[cfg(feature = "bzip2")]
        fixtures.push((
            "bzip2",
            include_bytes!("../tests/resources/bzip2_file.7z"),
            "",
        ));
        #[cfg(all(
            any(feature = "zstd", feature = "mzstd"),
            any(feature = "brotli", feature = "mbrotli")
        ))]
        fixtures.push((
            "zstd_brotli",
            include_bytes!("../tests/resources/zstdmt-brotli.7z"),
            "",
        ));
        #[cfg(all(any(feature = "zstd", feature = "mzstd"), feature = "lz4"))]
        fixtures.push((
            "zstd_lz4",
            include_bytes!("../tests/resources/zstdmt-lz4.7z"),
            "",
        ));
        fixtures
    }

    /// Every chain the fixtures carry decodes to the same bytes with its
    /// coders on threads of their own as on the caller's thread alone.
    #[test]
    fn every_fixture_chain_decodes_the_same_as_a_pipeline() {
        for (name, archive, password) in fixtures() {
            let alone = decode_all(archive, password, 1);
            for threads in [2, 3, 4, 8] {
                let piped = with_any_stage_size(|| decode_all(archive, password, threads));
                assert!(piped == alone, "{name} at {threads} threads");
            }
        }
    }

    #[test]
    fn complete_positional_graphs_match_with_full_or_refused_workers() {
        for (name, archive, password) in fixtures() {
            let alone = decode_all(archive, password, 1);
            for threads in [2, 4, 8] {
                for allowed in [0, 1, 8] {
                    let direct = with_stage_threads(allowed, || {
                        with_any_stage_size(|| {
                            decode_all_with_source(archive, password, threads, true)
                        })
                    });
                    assert!(
                        direct == alone,
                        "{name}, threads={threads}, allowed={allowed}"
                    );
                }
            }
        }
    }

    #[test]
    fn owned_pack_input_runs_on_the_worker_and_keeps_error_order() {
        struct WorkerSource(FailsAfter);
        impl Read for WorkerSource {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                assert_eq!(std::thread::current().name(), Some("sevenz-coder"));
                self.0.read(out)
            }
        }
        let good = 3 * PIPE_CHUNK + 777;
        let mut pipeline = Pipeline::default();
        let input = pipeline
            .there(Stage::OwnedLeaf(
                Box::new(WorkerSource(FailsAfter { good })),
                u64::MAX,
            ))
            .unwrap();
        assert!(
            pipeline.inner.is_none(),
            "direct input must not open a feed pipe"
        );
        let stage = pipeline.spawn(input).unwrap();
        let mut reader = pipeline.here(stage);
        let mut out = Vec::new();
        let error = reader.read_to_end(&mut out).unwrap_err();
        assert_eq!(out, vec![7; good]);
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "broken coder");
    }

    #[test]
    fn positional_graph_input_requires_complete_nonadaptive_permission() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ShortSource {
            bytes: Vec<u8>,
            reads: AtomicUsize,
        }
        impl crate::ReadAt for ShortSource {
            fn read_at(&self, out: &mut [u8], offset: u64) -> io::Result<usize> {
                // Exercise Interrupted and short reads without changing
                // the packed cursor or consuming bytes on the error.
                if self.reads.fetch_add(1, Ordering::Relaxed) == 0 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let want = out.len().min(31);
                crate::ReadAt::read_at(&self.bytes, &mut out[..want], offset)
            }
            fn size(&self) -> io::Result<u64> {
                Ok(self.bytes.len() as u64)
            }
        }
        let (_, archive, password) = fixtures()
            .into_iter()
            .find(|(name, _, _)| *name == "lzma2_bcj2")
            .unwrap();
        for (complete, adaptive) in [(false, false), (true, true), (true, false)] {
            let source = Arc::new(ShortSource {
                bytes: archive.to_vec(),
                reads: AtomicUsize::new(0),
            });
            let mut reader =
                crate::ArchiveReader::new(io::Cursor::new(archive), password.into()).unwrap();
            let block_index = reader
                .archive()
                .blocks
                .iter()
                .position(|block| {
                    block
                        .coders
                        .iter()
                        .any(|coder| coder.encoder_method_id() == EncoderMethod::ID_BCJ2)
                })
                .unwrap();
            // The corpus archive has two folders. Exercise just the BCJ2
            // graph: folder parallelism legitimately uses ReadAt even when
            // this graph's complete-input permission is false.
            let mut expected = Vec::new();
            reader
                .block_decoder(block_index)
                .unwrap()
                .for_each_entries(&mut |entry, data| {
                    let mut bytes = Vec::new();
                    data.read_to_end(&mut bytes)?;
                    expected.push((entry.name().to_string(), bytes));
                    Ok(true)
                })
                .unwrap();
            reader.set_positional_source(Arc::clone(&source));
            reader.set_input_complete(complete);
            reader.set_adaptive_lzma2(adaptive);
            reader.set_threads(4);
            let mut actual = Vec::new();
            with_any_stage_size(|| {
                reader
                    .block_decoder(block_index)
                    .unwrap()
                    .for_each_entries(&mut |entry, data| {
                        let mut bytes = Vec::new();
                        data.read_to_end(&mut bytes)?;
                        actual.push((entry.name().to_string(), bytes));
                        Ok(true)
                    })
            })
            .unwrap();
            assert!(actual == expected);
            assert_eq!(
                source.reads.load(Ordering::Relaxed) > 0,
                complete && !adaptive
            );
        }
    }

    #[test]
    fn dropping_an_owned_pack_pipeline_joins_its_worker() {
        let mut pipeline = Pipeline::default();
        let input = pipeline
            .there(Stage::OwnedLeaf(
                Box::new(io::Cursor::new(data(8 << 20))),
                8 << 20,
            ))
            .unwrap();
        let stage = pipeline.spawn(input).unwrap();
        let mut reader = pipeline.here(stage);
        reader.read_exact(&mut [0; 1000]).unwrap();
        drop(reader);
        drop(pipeline);
    }

    #[test]
    fn chunk_delivery_transfers_allocation_and_preserves_mixed_read_cursor() {
        let first = data(PIPE_CHUNK);
        let first_ptr = first.as_ptr();
        let tail = data(37);
        let mut pipeline = Pipeline::default();
        let pipe = pipeline.new_pipe();
        {
            let mut state = pipeline.inner().shared.lock();
            state.pipes[pipe].send(first, Ok(true));
            state.pipes[pipe].send(tail.clone(), Ok(false));
        }
        let mut reader = pipeline.top(Stage::There(pipe));
        let mut spare = vec![0; PIPE_CHUNK];
        assert!(reader.take_chunk(PIPE_CHUNK - 1, &mut spare).is_none());
        assert_eq!(
            reader.take_chunk(PIPE_CHUNK, &mut spare).unwrap().unwrap(),
            PIPE_CHUNK
        );
        assert_eq!(spare.as_ptr(), first_ptr);
        assert_eq!(spare, data(PIPE_CHUNK));
        let mut prefix = [0; 13];
        reader.read_exact(&mut prefix).unwrap();
        assert_eq!(prefix, tail[..13]);
        assert!(reader.take_chunk(PIPE_CHUNK, &mut spare).is_none());
        assert_eq!(spare.as_ptr(), first_ptr);
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, tail[13..]);
        for _ in 0..2 {
            assert_eq!(
                reader.take_chunk(PIPE_CHUNK, &mut spare).unwrap().unwrap(),
                0
            );
            assert!(spare.is_empty());
        }
    }

    #[test]
    fn chunk_delivery_preserves_a_workers_prefix_before_its_error() {
        let good = 3 * PIPE_CHUNK + 777;
        let mut pipeline = Pipeline::default();
        let stage = pipeline.spawn(Box::new(FailsAfter { good })).unwrap();
        let mut reader = pipeline.top(stage);
        let mut buffer = vec![0; PIPE_CHUNK];
        let mut output = Vec::new();
        let error = loop {
            match reader.take_chunk(PIPE_CHUNK, &mut buffer).unwrap() {
                Ok(n) => {
                    assert!(n > 0 && n <= PIPE_CHUNK);
                    assert_eq!(n, buffer.len());
                    output.extend_from_slice(&buffer);
                }
                Err(error) => break error,
            }
        };
        assert_eq!(output, vec![7; good]);
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "broken coder");
    }

    /// A stage thread the system refuses is not an error. The coder it was
    /// for and those after it are built on the caller's thread, beside the
    /// stages that did start, and the bytes are the same however many
    /// threads were to be had.
    #[test]
    fn a_chain_refused_its_threads_decodes_on_the_callers() {
        for (name, archive, password) in fixtures() {
            let alone = decode_all(archive, password, 1);
            for allowed in 0..3 {
                let short = with_stage_threads(allowed, || {
                    with_any_stage_size(|| decode_all(archive, password, 8))
                });
                assert!(short == alone, "{name} with {allowed} stage threads");
            }
        }
    }

    /// The refusal is the system's own error, and it comes before the coder
    /// is built: the pack stream is still the chain's to read.
    #[test]
    fn a_refused_stage_thread_is_reported_before_the_coder_is_built() {
        let mut pipeline = Pipeline::default();
        let refused = with_stage_threads(0, || pipeline.reserve());
        assert!(refused.is_err());
        // A thread reserved and never given a coder ends on its own, and the
        // pipeline it belonged to still joins it.
        let unused = pipeline.reserve().unwrap();
        drop(unused);
        drop(pipeline);
    }

    /// The chains with two coders that cost CPU are the ones that run as a
    /// pipeline, so the test above covers the pipeline and not just the
    /// sequential path.
    #[test]
    fn the_chains_with_two_heavy_coders_or_a_filter_over_one_are_pipelined() {
        for (name, archive, password) in fixtures() {
            let heavy_pair = matches!(name, "lzma2_bcj2" | "aes" | "aes_small");
            let filtered = matches!(name, "lzma2_bcj_x86" | "delta");
            assert_eq!(
                with_any_stage_size(|| pipelined(archive, password, 4)),
                heavy_pair || filtered,
                "{name}"
            );
            // One thread is always the sequential chain.
            assert!(
                !with_any_stage_size(|| pipelined(archive, password, 1)),
                "{name}"
            );
        }
    }
    /// A checksum mismatch in a block whose coders ran as a pipeline is the
    /// same located error as without one, naming the block it was in.
    #[cfg(all(feature = "compress", feature = "aes256"))]
    #[test]
    fn a_pipelined_block_reports_its_own_checksum_mismatch() {
        use crate::encoder_options::AesEncoderOptions;
        use crate::{ArchiveEntry, ArchiveWriter, BlockDecoder};

        let files: Vec<Vec<u8>> = (0..3).map(|i| data((300 << 10) + i * 4099)).collect();
        let mut writer = ArchiveWriter::new(io::Cursor::new(Vec::new())).unwrap();
        writer.set_content_methods(vec![
            AesEncoderOptions::new("pw".into()).into(),
            EncoderMethod::LZMA.into(),
        ]);
        for (i, file) in files.iter().enumerate() {
            writer
                .push_archive_entry(
                    ArchiveEntry::new_file(&format!("f{i}")),
                    Some(io::Cursor::new(file.as_slice())),
                )
                .unwrap();
        }
        let bytes = writer.finish().unwrap().into_inner();
        let password: Password = "pw".into();
        let mut source = io::Cursor::new(bytes);
        let mut archive = crate::Archive::read(&mut source, &password).unwrap();
        assert_eq!(archive.blocks.len(), 3);
        archive.files[1].crc ^= 1;

        let mut decode = |block_index: usize, threads: u32| {
            BlockDecoder::new(threads, block_index, &archive, &password, &mut source)
                .for_each_entries(&mut |_, reader| {
                    let mut sink = Vec::new();
                    reader.read_to_end(&mut sink)?;
                    Ok(true)
                })
                .map(|_| ())
        };
        for block_index in 0..3 {
            assert_ne!(
                with_any_stage_size(|| offload_plan(&archive.blocks[block_index], 4)),
                0
            );
            let piped = with_any_stage_size(|| decode(block_index, 4));
            let alone = decode(block_index, 1);
            if block_index != 1 {
                piped.unwrap();
                alone.unwrap();
                continue;
            }
            // Under AES a mismatch may be the wrong password, and says so;
            // either way it is block 1's, and the same with or without the
            // pipeline.
            let piped = piped.unwrap_err();
            assert!(
                matches!(piped, Error::BlockDecode { block_index: 1, .. }),
                "{piped:?}"
            );
            assert!(format!("{piped:?}").contains("ChecksumVerificationFailed"));
            assert_eq!(format!("{piped:?}"), format!("{:?}", alone.unwrap_err()));
        }
    }

    /// An LZMA2 coder of one run under a filter gets a stage of its own, and
    /// the block still ends in the same bytes, or the same error, as on one
    /// thread: also where the limit cannot hold the pipes, and where there is
    /// no thread to be had.
    #[cfg(feature = "compress")]
    #[test]
    fn one_run_under_a_filter_reads_the_same_as_on_one_thread() {
        use crate::EncoderConfiguration;
        use crate::encoder_options::{DeltaOptions, Lzma2Options};
        use crate::{ArchiveEntry, ArchiveLimits, ArchiveReader, ArchiveWriter};

        let plain = data(3 << 20);
        let lzma2 = || Lzma2Options::from_level(1).into();
        for (packer, filter) in [
            (lzma2(), EncoderMethod::BCJ_ARM64_FILTER.into()),
            (lzma2(), DeltaOptions::from_distance(4).into()),
            #[cfg(feature = "bzip2")]
            (
                EncoderMethod::BZIP2.into(),
                EncoderMethod::BCJ_X86_FILTER.into(),
            ),
        ] {
            let packer: EncoderConfiguration = packer;
            let single_run = packer.method == EncoderMethod::LZMA2;
            let mut writer = ArchiveWriter::new(io::Cursor::new(Vec::new())).unwrap();
            writer.set_content_methods(vec![packer, filter]);
            writer
                .push_archive_entry(
                    ArchiveEntry::new_file("one"),
                    Some(io::Cursor::new(plain.as_slice())),
                )
                .unwrap();
            let bytes = writer.finish().unwrap().into_inner();
            let archive =
                crate::Archive::read(&mut io::Cursor::new(&bytes), &Password::empty()).unwrap();
            assert!(
                !single_run
                    || crate::codec::lzma_turbo::is_single_run(
                        &mut io::Cursor::new(&bytes),
                        32,
                        archive.pack_sizes[0],
                        plain.len() as u64,
                    )
            );
            let mut damaged = bytes.clone();
            let middle = 32 + usize::try_from(archive.pack_sizes[0]).unwrap() / 2;
            damaged[middle] ^= 0x55;

            let read = |bytes: &[u8], threads: u32, positional: bool, limit: u64| {
                let mut reader = ArchiveReader::with_limits(
                    io::Cursor::new(bytes.to_vec()),
                    Password::empty(),
                    ArchiveLimits::memory(limit),
                )
                .unwrap();
                reader.set_input_complete(true);
                if positional {
                    reader.set_positional_source(bytes.to_vec());
                }
                reader.set_threads(threads);
                let mut out = Vec::new();
                let result = reader.for_each_entries_direct(|_, input| {
                    input.write_rest(&mut out)?;
                    Ok(true)
                });
                (result.map_err(|error| error.to_string()), out)
            };
            let roomy = u64::MAX;
            let tight = crate::container::block_coders_resident(
                &archive.blocks[0],
                &ArchiveLimits::default(),
            )
            .unwrap()
                + (PIPE_BYTES as u64) / 2;
            for input in [&bytes, &damaged] {
                let alone = read(input, 1, false, roomy);
                assert_eq!(alone.0.is_ok(), std::ptr::eq(input, &bytes));
                assert!(alone.0.is_err() || alone.1 == plain);
                for threads in [2, 8] {
                    for positional in [false, true] {
                        for limit in [roomy, tight] {
                            for allowed in [0, 1] {
                                let piped = with_stage_threads(allowed, || {
                                    read(input, threads, positional, limit)
                                });
                                assert_eq!(piped.0, alone.0);
                                // Up to the error, the same bytes; how many
                                // were delivered before it depends on the
                                // pieces they came in.
                                let common = piped.1.len().min(alone.1.len());
                                assert!(piped.1[..common] == alone.1[..common]);
                                assert!(alone.0.is_err() || piped.1.len() == alone.1.len());
                            }
                        }
                    }
                }
            }
        }
    }

    /// A coder that hands out `good` bytes and then panics.
    struct PanicsAfter {
        good: usize,
    }

    impl Read for PanicsAfter {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.good == 0 {
                panic!("coder stage test panic");
            }
            let n = out.len().min(self.good).min(4093);
            out[..n].fill(9);
            self.good -= n;
            Ok(n)
        }
    }

    /// A coder that never ends.
    struct Endless(u8);

    impl Read for Endless {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let n = out.len().min(5003);
            out[..n].fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(n)
        }
    }

    /// A stage whose coder panics hands on the pieces it sent and then an
    /// error, and the stage above it hands that error on in turn: the panic
    /// stays on its thread, and nobody is left waiting on its pipe.
    #[test]
    fn a_panicking_stage_delivers_what_it_made_and_then_an_error() {
        for good in [0, 1, PIPE_CHUNK - 1, 2 * PIPE_CHUNK + 333] {
            for depth in 1..=2 {
                let mut pipeline = Pipeline::default();
                let mut stage = pipeline.spawn(Box::new(PanicsAfter { good })).unwrap();
                for _ in 1..depth {
                    let input = pipeline.there(stage).unwrap();
                    stage = pipeline.spawn(input).unwrap();
                }
                let mut reader = pipeline.here(stage);
                let mut out = Vec::new();
                let error = reader.read_to_end(&mut out).unwrap_err();
                // The piece being filled when the coder panicked goes with
                // the unwind; every piece sent before it arrives.
                let sent = good / PIPE_CHUNK * PIPE_CHUNK;
                assert_eq!(out, vec![9; sent], "{good} bytes, {depth} stages");
                assert_eq!(error.to_string(), "internal error: a coder stage panicked");
                assert!(reader.read(&mut [0u8; 8]).is_err());
                drop(reader);
                drop(pipeline);
            }
        }
    }

    /// Dropping a chain whose stages are all still running joins every one
    /// of them, wherever its reader stopped: before its first byte, inside a
    /// piece, or at a piece's edge.
    #[test]
    fn dropping_a_chain_while_every_stage_runs_joins_them_all() {
        for read in [0, 1, PIPE_CHUNK, 3 * PIPE_CHUNK + 17] {
            for depth in 1..=3 {
                let mut pipeline = Pipeline::default();
                let mut stage = pipeline.spawn(Box::new(Endless(depth as u8))).unwrap();
                for _ in 1..depth {
                    let input = pipeline.there(stage).unwrap();
                    stage = pipeline.spawn(input).unwrap();
                }
                let mut reader = pipeline.here(stage);
                let mut some = vec![0u8; read];
                reader.read_exact(&mut some).unwrap();
                drop(reader);
                drop(pipeline);
            }
        }
    }

    /// A caller-fed pack stream under running stages, dropped part way: the
    /// feed and the stages over it are let go together.
    #[test]
    fn dropping_a_fed_chain_part_way_joins_its_stages() {
        for read in [1, PIPE_CHUNK + 5] {
            let mut pipeline = Pipeline::default();
            let leaf = Stage::Leaf(Box::new(Endless(7)), u64::MAX);
            let input = pipeline.there(leaf).unwrap();
            let stage = pipeline.spawn(input).unwrap();
            let input = pipeline.there(stage).unwrap();
            let stage = pipeline.spawn(input).unwrap();
            let mut reader = pipeline.top(stage);
            let mut some = vec![0u8; read];
            reader.read_exact(&mut some).unwrap();
            drop(reader);
            drop(pipeline);
        }
    }
}
