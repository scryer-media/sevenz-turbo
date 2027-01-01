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
mod tests;
