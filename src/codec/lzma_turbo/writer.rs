//! `Write` adapters over `lzma-turbo`'s LZMA and LZMA2 encoders, for the
//! coder chain `crate::encoder` builds.
//!
//! `lzma-turbo`'s encoders are pull-driven, as the SDK's are: the match finder
//! reads its window from a `SeqInStream` whenever it runs low, and an empty
//! read is the end of the input. The archive writer pushes. The bridge is a
//! thread: the encoder runs on it, pulling from a bounded queue the writer
//! feeds, and its output comes back over a second bounded queue that the
//! writer drains into the inner sink on every write, and while it waits for
//! room in the first. Memory is bounded by the input queue's depth times the
//! chunk size (or by the buffers a caller lends instead: see
//! [`LzmaTurboWriter::lend`]) and by the output queue's cap (or one finished
//! block), plus whatever the encoder itself holds (its dictionary, and for
//! block-parallel LZMA2 one block per thread).
//!
//! Where a thread cannot be started - `wasm32-unknown-unknown` has none - the
//! adapter drives `lzma-turbo`'s push encoders on the caller's thread instead:
//! each write is queued and the encoder's block loop runs as far as the queue
//! allows, so what is held is the encoder's window plus about one LZMA2 chunk,
//! whatever the folder's size. That path is always one solid stream, which is
//! what the threaded path writes at one thread, byte for byte unless LZMA2
//! skips incompressible chunks: a chunk is skipped only if the queue holds all
//! of it when it is judged, so the two can skip different ones.
//!
//! Building with `--cfg sevenz_turbo_unthreaded` makes every writer take that
//! path, so that it can be tested and measured on a host with threads.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use lzma_turbo::{
    BLOCK_SIZE_SOLID, Error as LzmaError, Lzma2Encoder, Lzma2PushEncoder, LzmaEncProps,
    LzmaEncoder, LzmaPushEncoder, SeqInStream, SeqOutStream,
};

/// Bytes per message on the input channel. A caller's large write is cut into
/// these so that what sits in flight is bounded whatever it hands over.
const CHUNK: usize = 256 << 10;

/// Messages the input channel holds before a write blocks. Small on purpose:
/// the encoder consumes at most this much ahead of the writer.
const INPUT_DEPTH: usize = 2;

/// Compressed bytes the encoder may queue for the writer before it waits for
/// the writer to take them. A finished block of a block-parallel coder is
/// larger and waits alone, so what is queued is at most one block or this.
const OUTPUT_CAP: usize = 4 << 20;

/// Which coder the writer fronts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coder {
    /// A raw LZMA stream: no header, no end marker. The five property bytes
    /// live in the folder's coder record.
    Lzma,
    /// A raw LZMA2 stream. `block_size` and `threads` are the block-parallel
    /// settings; one thread is the solid, single-threaded stream.
    /// `memory_limit` bounds the block threads, and never to fewer than one:
    /// see `Lzma2Options::set_memory_limit`.
    Lzma2 {
        block_size: u64,
        threads: usize,
        memory_limit: u64,
    },
}

/// The fixed settings of a single-threaded LZMA side coder, such as BCJ2's
/// call and jump coders: the level's match finder with an explicit
/// dictionary, fast bytes and literal/position bits.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SideCoder {
    pub(crate) level: u32,
    pub(crate) dict_size: u32,
    pub(crate) fast_bytes: u32,
    pub(crate) lc: u8,
    pub(crate) lp: u8,
    pub(crate) pb: u8,
}

impl SideCoder {
    /// A raw LZMA writer (no header, no end marker) with these settings.
    ///
    /// # Errors
    ///
    /// As [`LzmaTurboWriter::new`].
    pub(crate) fn writer<W: Write>(&self, inner: W) -> io::Result<LzmaTurboWriter<W>> {
        LzmaTurboWriter::new(inner, &self.props(), Coder::Lzma)
    }

    /// The same writer with its encoder on the thread that writes to it: the
    /// same stream, and no thread started for it.
    ///
    /// # Errors
    ///
    /// As [`LzmaTurboWriter::new`].
    pub(crate) fn inline_writer<W: Write>(&self, inner: W) -> io::Result<LzmaTurboWriter<W>> {
        LzmaTurboWriter::inline(inner, &self.props(), Coder::Lzma)
    }

    fn props(&self) -> LzmaEncProps {
        LzmaEncProps::new()
            .with_level(self.level)
            .with_dict_size(self.dict_size)
            .with_fast_bytes(self.fast_bytes)
            .with_lclppb(self.lc, self.lp, self.pb)
            .with_num_threads(1)
    }
}

/// The encoder, built up front so that a bad setting is refused where the
/// coder is added and not later on a thread.
enum Encoder {
    Lzma(LzmaEncoder),
    Lzma2(Box<Lzma2Encoder>),
}

impl Encoder {
    fn new(props: &LzmaEncProps, coder: Coder) -> Result<Self, LzmaError> {
        match coder {
            Coder::Lzma => Ok(Encoder::Lzma(LzmaEncoder::new(
                &props.with_end_mark(false),
            )?)),
            Coder::Lzma2 {
                block_size,
                threads,
                memory_limit,
            } => {
                let mut enc = Lzma2Encoder::new(props)?;
                enc.set_block_size(block_size);
                enc.set_threads(threads);
                enc.set_mem_limit(memory_limit);
                Ok(Encoder::Lzma2(Box::new(enc)))
            }
        }
    }

    fn set_props(&mut self, props: &LzmaEncProps) -> Result<(), LzmaError> {
        match self {
            Encoder::Lzma(enc) => enc.set_props(&props.with_end_mark(false)),
            Encoder::Lzma2(enc) => enc.set_props(props),
        }
    }

    /// The most the next stream supplies, or `u64::MAX`; see
    /// [`PullCoder::set_data_limit`]. lzma-turbo 0.10 offers the promise on
    /// its LZMA2 encoder only, so an LZMA encoder sizes its window from the
    /// dictionary as before.
    fn set_data_limit(&mut self, limit: u64) {
        match self {
            Encoder::Lzma(_) => {}
            Encoder::Lzma2(enc) => enc.set_data_limit(limit),
        }
    }

    /// Runs the whole stream on the calling thread, from an input that may
    /// not be sent anywhere. The same bytes as [`Encoder::run`] for a coder
    /// [`PullCoder::drives`]: with one block thread and the one-thread match
    /// finder, `encode_mt` and `encode_send` are both this loop.
    fn run_here(
        &mut self,
        input: &mut dyn SeqInStream,
        out: &mut dyn SeqOutStream,
    ) -> Result<(), LzmaError> {
        match self {
            Encoder::Lzma(enc) => enc.encode(input, out),
            Encoder::Lzma2(enc) => enc.encode(input, out),
        }
    }

    /// C: the single-block-thread stream path, with the finder reading
    /// on its scoped producer and output remaining on the caller.
    fn run_send(
        &mut self,
        input: &mut (dyn SeqInStream + Send),
        out: &mut dyn SeqOutStream,
    ) -> Result<(), LzmaError> {
        match self {
            Encoder::Lzma(enc) => enc.encode_send(input, out),
            Encoder::Lzma2(enc) => enc.encode_send(input, out),
        }
    }

    /// Runs the whole stream.
    fn run(
        &mut self,
        input: &mut (dyn SeqInStream + Send),
        out: &mut (dyn SeqOutStream + Send),
    ) -> Result<(), LzmaError> {
        match self {
            Encoder::Lzma(enc) => enc.encode_send(input, out),
            Encoder::Lzma2(enc) => enc.encode_mt(input, out),
        }
    }
}

/// The encoder the thread-less path pushes into. LZMA2 is one solid block on
/// one thread, whatever block plan the coder was given: block threads are
/// what that plan is for, and there are none.
enum Pusher {
    Lzma(Box<LzmaPushEncoder>),
    Lzma2(Box<Lzma2PushEncoder>),
}

impl Pusher {
    fn new(props: &LzmaEncProps, coder: Coder) -> Result<Self, LzmaError> {
        match coder {
            Coder::Lzma => Ok(Pusher::Lzma(Box::new(LzmaPushEncoder::new(
                &props.with_end_mark(false),
            )?))),
            Coder::Lzma2 { .. } => Ok(Pusher::Lzma2(Box::new(Lzma2PushEncoder::new(props)?))),
        }
    }

    fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), LzmaError> {
        match self {
            Pusher::Lzma(enc) => enc.push(data, out),
            Pusher::Lzma2(enc) => enc.push(data, out),
        }
    }

    fn finish(&mut self, out: &mut Vec<u8>) -> Result<(), LzmaError> {
        match self {
            Pusher::Lzma(enc) => enc.finish(out),
            Pusher::Lzma2(enc) => enc.finish(out),
        }
    }
}

/// What the writer and the encoder thread hand each other: input chunks one
/// way, compressed output the other, both bounded, behind one lock so that
/// the writer can wait for either. Two channels cannot do that: a writer
/// blocked on a full input channel cannot take output, and an encoder
/// blocked on a full output channel then never reads input again.
struct Bridge {
    queues: Mutex<Queues>,
    /// Signalled on every change to `queues`.
    changed: Condvar,
}

/// Input on its way to the encoder.
struct InputChunk {
    bytes: Vec<u8>,
    /// The caller's own buffer, given to [`LzmaTurboWriter::lend`]: it goes
    /// back through [`Queues::returned`] and not among the writer's chunks.
    lent: bool,
}

struct OutputChunk {
    bytes: Vec<u8>,
    written: usize,
    // Whole blocks return to their SDK slot after delivery, so the bridge
    // never needs another block-sized allocation outside the slot budget.
    return_to: Option<Sender<Vec<u8>>>,
}

#[derive(Default)]
struct Queues {
    /// At most `INPUT_DEPTH` chunks.
    input: VecDeque<InputChunk>,
    /// Buffers lent to the encoder that it has not read to their end.
    lent: usize,
    /// Lent buffers it has read, oldest first, for the caller to fill again.
    /// Here and not in a channel, so that the writer can wait for one and for
    /// output.
    returned: VecDeque<Vec<u8>>,
    /// `finish` has sent the last chunk.
    input_closed: bool,
    /// Held to at most `OUTPUT_CAP` bytes, except that one message larger
    /// than that - a whole block - may wait alone.
    output: VecDeque<OutputChunk>,
    output_bytes: usize,
    /// The encoder thread has returned: no more output, no more reads.
    encoder_gone: bool,
    /// The writer was dropped without `finish`: the encoder's input ends and
    /// its output has nowhere to go.
    writer_gone: bool,
    /// The most output that has waited at once.
    #[cfg(test)]
    output_peak: usize,
}

impl Bridge {
    fn lock(&self) -> MutexGuard<'_, Queues> {
        // Nothing panics while holding the lock, so a poisoned one is still
        // consistent.
        self.queues.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, q: MutexGuard<'a, Queues>) -> MutexGuard<'a, Queues> {
        self.changed.wait(q).unwrap_or_else(PoisonError::into_inner)
    }

    /// The encoder's side: queue `buf` for the writer, waiting while the
    /// output already held is at the cap.
    fn put_output(
        &self,
        buf: Vec<u8>,
        written: usize,
        return_to: Option<Sender<Vec<u8>>>,
    ) -> Result<(), LzmaError> {
        if written > buf.len() {
            return Err(LzmaError::Param);
        }
        let mut q = self.lock();
        while !q.writer_gone && !q.output.is_empty() && q.output_bytes + written > OUTPUT_CAP {
            q = self.wait(q);
        }
        if q.writer_gone {
            // The encoder has nowhere to put bytes and stops.
            return Err(LzmaError::Write);
        }
        q.output_bytes += written;
        q.output.push_back(OutputChunk {
            bytes: buf,
            written,
            return_to,
        });
        #[cfg(test)]
        {
            q.output_peak = q.output_peak.max(q.output_bytes);
        }
        drop(q);
        self.changed.notify_all();
        Ok(())
    }
}

/// Marks the encoder thread's end, however it ends, so that the writer
/// never waits for it after.
struct EncoderEnd(Arc<Bridge>);

impl Drop for EncoderEnd {
    fn drop(&mut self) {
        self.0.lock().encoder_gone = true;
        self.0.changed.notify_all();
    }
}

/// The encoder's view of the input queue.
struct ChannelSource {
    bridge: Arc<Bridge>,
    /// Where a chunk goes once it has been read, for the writer to fill
    /// again.
    spent: Sender<Vec<u8>>,
    pending: Vec<u8>,
    /// Whether `pending` is a lent buffer.
    lent: bool,
    pos: usize,
}

impl SeqInStream for ChannelSource {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, LzmaError> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let left = &self.pending[self.pos..];
            if !left.is_empty() {
                let n = buf.len().min(left.len());
                buf[..n].copy_from_slice(&left[..n]);
                self.pos += n;
                if self.pos == self.pending.len() {
                    // The caller owns the copied bytes now. Return the chunk
                    // before it starts encoding, rather than retaining it
                    // until the next read asks for another chunk.
                    let spent = core::mem::take(&mut self.pending);
                    self.pos = 0;
                    if self.lent {
                        let mut q = self.bridge.lock();
                        q.lent -= 1;
                        q.returned.push_back(spent);
                        drop(q);
                        self.bridge.changed.notify_all();
                    } else {
                        let _ = self.spent.send(spent);
                    }
                }
                return Ok(n);
            }
            let mut q = self.bridge.lock();
            let chunk = loop {
                if let Some(chunk) = q.input.pop_front() {
                    break chunk;
                }
                // The writer having finished, or gone: end of input.
                if q.input_closed || q.writer_gone {
                    return Ok(0);
                }
                q = self.bridge.wait(q);
            };
            drop(q);
            self.bridge.changed.notify_all();
            self.pending = chunk.bytes;
            self.lent = chunk.lent;
            self.pos = 0;
        }
    }
}

/// The encoder's view of the output queue.
struct ChannelSink {
    bridge: Arc<Bridge>,
    /// Buffers the writer has written out, to be filled again.
    spare: Receiver<Vec<u8>>,
}

impl SeqOutStream for ChannelSink {
    fn supports_streamed_blocks(&self) -> bool {
        // The bridge forwards an ordered byte stream, not block boundaries.
        true
    }

    fn write(&mut self, data: &[u8]) -> Result<(), LzmaError> {
        let mut buf = self.spare.try_recv().unwrap_or_default();
        buf.clear();
        buf.extend_from_slice(data);
        self.bridge.put_output(buf, data.len(), None)
    }

    /// A block-parallel coder's finished block goes to the writer as the
    /// buffer it was written into, and the coder gets a written-out buffer
    /// back for its next block, so a block is never held twice.
    fn write_vec(&mut self, data: &mut Vec<u8>) -> Result<(), LzmaError> {
        self.write_buffer(data, data.len())?;
        data.clear();
        Ok(())
    }

    fn write_buffer(&mut self, data: &mut Vec<u8>, written: usize) -> Result<(), LzmaError> {
        // Lzma2Enc_MtCallback_Write retains this slot's buffer until its
        // synchronous write completes. Preserve that ownership across the
        // push bridge instead of allocating a replacement while it is queued.
        let (return_to, returned) = mpsc::channel();
        self.bridge
            .put_output(core::mem::take(data), written, Some(return_to))?;
        *data = returned.recv().map_err(|_| LzmaError::Write)?;
        Ok(())
    }
}

/// The writer's hold on the bridge. Dropping it without `finish` - a writer
/// abandoned mid-stream - lets the encoder thread run out and stop.
struct WriterEnd(Arc<Bridge>);

impl Drop for WriterEnd {
    fn drop(&mut self) {
        let mut queues = self.0.lock();
        queues.writer_gone = true;
        // Release return channels as well: a block writer may be waiting for
        // delivery when the consumer abandons the stream.
        queues.output.clear();
        queues.output_bytes = 0;
        drop(queues);
        self.0.changed.notify_all();
    }
}

enum State {
    Streaming {
        bridge: WriterEnd,
        /// Chunks the encoder has read, to be filled again.
        spent: Receiver<Vec<u8>>,
        /// Where an output buffer goes once it is written out.
        spare: Sender<Vec<u8>>,
        /// Input chunks allocated rather than taken back from `spent`.
        #[cfg(test)]
        input_allocs: usize,
        worker: Option<JoinHandle<Result<(), LzmaError>>>,
    },
    /// No encoder thread: the encoder runs inside `write`.
    Pushed {
        encoder: Pusher,
        /// What the encoder produced during the current call, handed to the
        /// inner writer before the call returns.
        out: Vec<u8>,
    },
}

/// A `Write` that compresses into `inner` with one of `lzma-turbo`'s
/// encoders.
pub(crate) struct LzmaTurboWriter<W: Write> {
    inner: Option<W>,
    state: State,
}

/// The oldest output waiting, if any, taken off the queue.
fn take_output(q: &mut Queues) -> Option<OutputChunk> {
    let chunk = q.output.pop_front()?;
    q.output_bytes -= chunk.written;
    Some(chunk)
}

/// Writes `chunk` to `inner`, then gives it back to the encoder to fill
/// again.
fn write_out<W: Write>(
    inner: &mut W,
    spare: &Sender<Vec<u8>>,
    chunk: OutputChunk,
) -> io::Result<()> {
    inner.write_all(&chunk.bytes[..chunk.written])?;
    // The encoder has gone only once it is done.
    let _ = chunk.return_to.as_ref().unwrap_or(spare).send(chunk.bytes);
    Ok(())
}

impl<W: Write> LzmaTurboWriter<W> {
    /// A writer that will compress everything pushed into it with `props`,
    /// as the coder `coder`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` if `lzma-turbo` refuses a setting, `OutOfMemory` if it
    /// could not allocate the encoder.
    pub(crate) fn new(inner: W, props: &LzmaEncProps, coder: Coder) -> io::Result<Self> {
        let mut encoder = Encoder::new(props, coder).map_err(io::Error::from)?;
        let bridge = Arc::new(Bridge {
            queues: Mutex::new(Queues::default()),
            changed: Condvar::new(),
        });
        let theirs = Arc::clone(&bridge);
        // The way back for both: a chunk the encoder has read returns to the
        // writer, and a buffer the writer has written out returns to the
        // encoder, so a stream allocates its buffers once instead of once a
        // chunk, each on one thread and freed on the other.
        let (spent_tx, spent_rx) = mpsc::channel::<Vec<u8>>();
        let (spare_tx, spare_rx) = mpsc::channel::<Vec<u8>>();
        let spawned = if cfg!(sevenz_turbo_unthreaded) {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        } else {
            std::thread::Builder::new()
                .name("sevenz-turbo lzma encoder".into())
                .spawn(move || {
                    // Dropped last, on any way out of here, a panic's too:
                    // what ends the writer's drain.
                    let _end = EncoderEnd(Arc::clone(&theirs));
                    let mut source = ChannelSource {
                        bridge: Arc::clone(&theirs),
                        spent: spent_tx,
                        pending: Vec::new(),
                        lent: false,
                        pos: 0,
                    };
                    let mut sink = ChannelSink {
                        bridge: theirs,
                        spare: spare_rx,
                    };
                    encoder.run(&mut source, &mut sink)
                })
        };
        let state = match spawned {
            Ok(worker) => State::Streaming {
                bridge: WriterEnd(bridge),
                spent: spent_rx,
                spare: spare_tx,
                #[cfg(test)]
                input_allocs: 0,
                worker: Some(worker),
            },
            Err(_) => {
                // No threads on this target: run the encoder inside `write`.
                // The same settings were accepted a moment ago.
                State::Pushed {
                    encoder: Pusher::new(props, coder).map_err(io::Error::from)?,
                    out: Vec::new(),
                }
            }
        };
        Ok(LzmaTurboWriter {
            inner: Some(inner),
            state,
        })
    }

    /// The writer of [`LzmaTurboWriter::new`] with no encoder thread: the
    /// encoder runs inside `write`, on whichever thread calls it, as it does
    /// where a thread cannot be started.
    ///
    /// # Errors
    ///
    /// As [`LzmaTurboWriter::new`].
    pub(crate) fn inline(inner: W, props: &LzmaEncProps, coder: Coder) -> io::Result<Self> {
        Ok(LzmaTurboWriter {
            inner: Some(inner),
            state: State::Pushed {
                encoder: Pusher::new(props, coder).map_err(io::Error::from)?,
                out: Vec::new(),
            },
        })
    }

    /// Hands what the encoder has produced so far to the inner writer.
    fn drain(&mut self) -> io::Result<()> {
        let State::Streaming { bridge, spare, .. } = &self.state else {
            return Ok(());
        };
        let inner = self.inner.as_mut().expect("open");
        loop {
            let mut q = bridge.0.lock();
            let Some(chunk) = take_output(&mut q) else {
                return Ok(());
            };
            drop(q);
            bridge.0.changed.notify_all();
            write_out(inner, spare, chunk)?;
        }
    }

    /// Whether [`Self::lend`] takes buffers: only an encoder on its own thread
    /// does. One that runs inside `write` has nothing to gain from them.
    pub(crate) fn lends(&self) -> bool {
        matches!(self.state, State::Streaming { .. })
    }

    /// Compresses `bytes` as `write` does, but out of the caller's own buffer
    /// instead of a copy of it. [`Self::take_back`] returns the buffer.
    ///
    /// # Errors
    ///
    /// As `write`.
    pub(crate) fn lend(&mut self, bytes: Vec<u8>) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        if !self.lends() {
            return self.write_all(&bytes);
        }
        self.queue(InputChunk { bytes, lent: true })?;
        self.drain()
    }

    /// Waits until the encoder holds at most `most` lent buffers, writing its
    /// output meanwhile, and returns the first it has read, if there is one.
    /// A buffer comes back with the length it was lent with.
    ///
    /// # Errors
    ///
    /// As `write`.
    pub(crate) fn take_back(&mut self, most: usize) -> io::Result<Option<Vec<u8>>> {
        let State::Streaming {
            bridge,
            spare,
            worker,
            ..
        } = &mut self.state
        else {
            return Ok(None);
        };
        let inner = self.inner.as_mut().expect("open");
        loop {
            let mut q = bridge.0.lock();
            let out = loop {
                if q.lent <= most {
                    return Ok(q.returned.pop_front());
                }
                if q.encoder_gone {
                    drop(q);
                    return Err(Self::worker_error(worker));
                }
                if let Some(out) = take_output(&mut q) {
                    break out;
                }
                q = bridge.0.wait(q);
            };
            drop(q);
            bridge.0.changed.notify_all();
            write_out(inner, spare, out)?;
        }
    }

    /// Queues `chunk` for the encoder thread, writing its output while there
    /// is no room.
    fn queue(&mut self, chunk: InputChunk) -> io::Result<()> {
        let State::Streaming {
            bridge,
            worker,
            spare,
            ..
        } = &mut self.state
        else {
            unreachable!("only a writer with an encoder thread queues")
        };
        let inner = self.inner.as_mut().expect("open");
        let mut waiting = Some(chunk);
        while let Some(chunk) = waiting.take() {
            let mut q = bridge.0.lock();
            let out = loop {
                if q.encoder_gone {
                    drop(q);
                    return Err(Self::worker_error(worker));
                }
                if let Some(out) = take_output(&mut q) {
                    waiting = Some(chunk);
                    break Some(out);
                }
                if q.input.len() < INPUT_DEPTH {
                    // Counted as it is queued, so that a buffer that never
                    // was is not waited for.
                    q.lent += usize::from(chunk.lent);
                    q.input.push_back(chunk);
                    break None;
                }
                q = bridge.0.wait(q);
            };
            drop(q);
            bridge.0.changed.notify_all();
            if let Some(out) = out {
                write_out(inner, spare, out)?;
            }
        }
        Ok(())
    }

    /// The error a worker that has stopped early holds.
    fn worker_error(worker: &mut Option<JoinHandle<Result<(), LzmaError>>>) -> io::Error {
        match worker.take().map(JoinHandle::join) {
            Some(Ok(Err(err))) => io::Error::from(err),
            Some(Err(_)) => crate::Error::internal("the LZMA encoder thread panicked").into_io(),
            // The worker finished cleanly, yet the channel to it is closed:
            // it read an end of input this writer never sent. Not reachable
            // while `input` is held, so report it rather than reason about it.
            Some(Ok(Ok(()))) | None => {
                crate::Error::internal("the LZMA encoder stopped early").into_io()
            }
        }
    }

    /// Compresses whatever is still pending, writes it out, and returns the
    /// wrapped writer.
    pub(crate) fn finish(mut self) -> io::Result<W> {
        let mut inner = self.inner.take().expect("finish once");
        match &mut self.state {
            State::Streaming {
                bridge,
                spare,
                worker,
                ..
            } => {
                // Closing the input is the end-of-stream the encoder waits
                // for; it then writes the rest of its output and returns.
                bridge.0.lock().input_closed = true;
                bridge.0.changed.notify_all();
                loop {
                    let mut q = bridge.0.lock();
                    let chunk = loop {
                        if let Some(chunk) = take_output(&mut q) {
                            break Some(chunk);
                        }
                        if q.encoder_gone {
                            break None;
                        }
                        q = bridge.0.wait(q);
                    };
                    drop(q);
                    let Some(chunk) = chunk else { break };
                    bridge.0.changed.notify_all();
                    write_out(&mut inner, spare, chunk)?;
                }
                match worker.take().expect("joined once").join() {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => return Err(io::Error::from(err)),
                    Err(_) => {
                        return Err(
                            crate::Error::internal("the LZMA encoder thread panicked").into_io()
                        );
                    }
                }
            }
            State::Pushed { encoder, out } => {
                encoder.finish(out).map_err(io::Error::from)?;
                inner.write_all(out)?;
            }
        }
        inner.flush()?;
        Ok(inner)
    }
}

impl<W: Write> Write for LzmaTurboWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.state {
            State::Streaming { .. } => {
                for chunk in buf.chunks(CHUNK) {
                    let State::Streaming {
                        spent,
                        #[cfg(test)]
                        input_allocs,
                        ..
                    } = &mut self.state
                    else {
                        unreachable!()
                    };
                    let mut buf = spent.try_recv().unwrap_or_else(|_| {
                        #[cfg(test)]
                        {
                            *input_allocs += 1;
                        }
                        Vec::new()
                    });
                    buf.clear();
                    buf.extend_from_slice(chunk);
                    // Prepare the next chunk while the encoder is busy, then
                    // queue it, draining output while waiting for input space.
                    self.queue(InputChunk {
                        bytes: buf,
                        lent: false,
                    })?;
                    self.drain()?;
                }
            }
            State::Pushed { encoder, out } => {
                let inner = self.inner.as_mut().expect("open");
                // Cut as the threaded path cuts, so that what one call leaves
                // in `out` is bounded too.
                for chunk in buf.chunks(CHUNK) {
                    encoder.push(chunk, out).map_err(io::Error::from)?;
                    if !out.is_empty() {
                        inner.write_all(out)?;
                        out.clear();
                    }
                }
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.drain()?;
        self.inner.as_mut().expect("open").flush()
    }
}

/// The encoder's view of a reader: what it reads is the stream's input, and
/// an I/O error is kept here, for [`PullCoder::encode`] to return as it was.
struct ReadSource<'a> {
    inner: &'a mut dyn io::Read,
    error: Option<io::Error>,
}

impl SeqInStream for ReadSource<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, LzmaError> {
        loop {
            match self.inner.read(buf) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => {
                    self.error = Some(err);
                    return Err(LzmaError::Read);
                }
            }
        }
    }
}

/// A borrowed source for the scoped hash producer. Keep caller failures
/// until the producers have joined, including the original panic payload.
struct SendReadSource<'a> {
    inner: &'a mut (dyn io::Read + Send),
    error: Option<io::Error>,
    panic: Option<Box<dyn std::any::Any + Send>>,
}

impl SeqInStream for SendReadSource<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, LzmaError> {
        if self.error.is_some() || self.panic.is_some() {
            return Err(LzmaError::Read);
        }
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.inner.read(buf))) {
            Ok(Ok(n)) => Ok(n),
            Ok(Err(err)) => {
                // As the archive's push loop: preserve Interrupted too.
                self.error = Some(err);
                Err(LzmaError::Read)
            }
            Err(payload) => {
                self.panic = Some(payload);
                Err(LzmaError::Read)
            }
        }
    }
}

/// The encoder's view of a writer, keeping an I/O error as [`ReadSource`]
/// does.
struct WriteSink<'a> {
    inner: &'a mut dyn Write,
    error: Option<io::Error>,
}

impl SeqOutStream for WriteSink<'_> {
    fn supports_streamed_blocks(&self) -> bool {
        true
    }

    fn write(&mut self, data: &[u8]) -> Result<(), LzmaError> {
        self.inner.write_all(data).map_err(|err| {
            self.error = Some(err);
            LzmaError::Write
        })
    }
}

/// [`WriteSink`] for an encoder that may write from any of its threads.
struct SendWriteSink<'a> {
    inner: &'a mut (dyn Write + Send),
    error: Option<io::Error>,
}

impl SeqOutStream for SendWriteSink<'_> {
    fn supports_streamed_blocks(&self) -> bool {
        true
    }

    fn write(&mut self, data: &[u8]) -> Result<(), LzmaError> {
        self.inner.write_all(data).map_err(|err| {
            self.error = Some(err);
            LzmaError::Write
        })
    }
}

/// This crate's positional source as `lzma-turbo`'s.
struct AtSource<'a>(&'a dyn crate::ReadAt);

impl lzma_turbo::ReadAt for AtSource<'_> {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        self.0.read_at(buf, offset)
    }
}

/// Why [`encode_at`] stopped: the source's own error, the output's, or the
/// encoder's.
pub(crate) enum AtError {
    Read(io::Error),
    Write(io::Error),
    Codec(io::Error),
}

/// Whether a block thread of `coder` is estimated to take more memory reading
/// its block by position, as [`encode_at`] has it, than copying the block out
/// of a stream: the match finder's window on a block is then larger than the
/// block. Never on one thread, which copies nothing either way.
///
/// # Errors
///
/// As the encoder refuses the settings.
pub(crate) fn at_takes_more(props: &LzmaEncProps, coder: Coder) -> Result<bool, LzmaError> {
    let threaded = matches!(coder, Coder::Lzma2 { threads, .. } if threads > 1);
    if !threaded || cfg!(any(sevenz_turbo_unthreaded, target_family = "wasm")) {
        return Ok(false);
    }
    let Encoder::Lzma2(mut encoder) = Encoder::new(props, PullCoder::as_written(coder))? else {
        return Err(LzmaError::Param);
    };
    Ok(encoder.mem_usage_per_thread_at() > encoder.mem_usage_per_thread())
}

/// Codes the first `len` bytes of `source` as one LZMA2 stream into `out`.
/// Each block thread reads its own block as it compresses it, each byte once
/// and a block's in order, and the memory limit of `coder` is held against
/// what a thread takes that way. Without threads it is one stream on this
/// thread.
///
/// # Errors
///
/// See [`AtError`]. `coder` must be LZMA2.
pub(crate) fn encode_at(
    props: &LzmaEncProps,
    coder: Coder,
    source: &dyn crate::ReadAt,
    len: u64,
    out: &mut (dyn Write + Send),
) -> Result<(), AtError> {
    let codec = |err: LzmaError| AtError::Codec(io::Error::from(err));
    let unthreaded = cfg!(any(sevenz_turbo_unthreaded, target_family = "wasm"));
    let props = if unthreaded {
        props.with_num_threads(1)
    } else {
        *props
    };
    let Encoder::Lzma2(mut encoder) =
        Encoder::new(&props, PullCoder::as_written(coder)).map_err(codec)?
    else {
        return Err(codec(LzmaError::Param));
    };
    if unthreaded {
        encoder.set_threads(1);
    }
    let mut sink = SendWriteSink {
        inner: out,
        error: None,
    };
    let result = encoder.encode_at(&AtSource(source), 0, len, &mut sink);
    result.map_err(|err| {
        if let Some(read) = encoder.take_read_error() {
            AtError::Read(read)
        } else if let Some(write) = sink.error.take() {
            AtError::Write(write)
        } else {
            codec(err)
        }
    })
}

/// C: `Lzma2Enc_Encode2` / `MtCoder_Code` pull directly into each worker's
/// input window. Only output crosses the archive bridge: its actual writer
/// and subsequent coders need not be Send. `start` permits the same fallback
/// as a refused controller spawn to be exercised without exhausting threads.
fn run_send_blocks(
    encoder: &mut Encoder,
    source: &mut SendReadSource<'_>,
    sink: &mut WriteSink<'_>,
    start: bool,
) -> Result<bool, LzmaError> {
    let result = std::thread::scope(|scope| {
        if !start {
            return None;
        }
        let bridge = Arc::new(Bridge {
            queues: Mutex::new(Queues::default()),
            changed: Condvar::new(),
        });
        // This guard must drop before the scope joins, including during an
        // output unwind: a coder may be waiting for its exact Vec to return.
        let end = WriterEnd(Arc::clone(&bridge));
        let theirs = Arc::clone(&bridge);
        let (spare, returned) = mpsc::channel();
        let encoder = &mut *encoder;
        let source = &mut *source;
        let worker = std::thread::Builder::new()
            .name("sevenz-turbo lzma controller".into())
            .spawn_scoped(scope, move || {
                let _end = EncoderEnd(Arc::clone(&theirs));
                let mut output = ChannelSink {
                    bridge: theirs,
                    spare: returned,
                };
                encoder.run(source, &mut output)
            });
        let Ok(worker) = worker else {
            return None;
        };
        let delivered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            loop {
                let mut queues = bridge.lock();
                let chunk = loop {
                    if let Some(chunk) = take_output(&mut queues) {
                        break Some(chunk);
                    }
                    if queues.encoder_gone {
                        break None;
                    }
                    queues = bridge.wait(queues);
                };
                drop(queues);
                let Some(chunk) = chunk else { return Ok(()) };
                bridge.changed.notify_all();
                if let Err(error) = write_out(&mut sink.inner, &spare, chunk) {
                    sink.error = Some(error);
                    return Err(LzmaError::Write);
                }
            }
        }));
        drop(end);
        let encoded = worker.join();
        // Keep a caller output panic intact, after all borrowed workers have
        // stopped. A controller panic likewise retains its original payload.
        let delivered = match delivered {
            Ok(result) => result,
            Err(payload) => std::panic::resume_unwind(payload),
        };
        let encoded = match encoded {
            Ok(result) => result,
            Err(payload) => std::panic::resume_unwind(payload),
        };
        Some(delivered.and(encoded))
    });
    if let Some(result) = result {
        return result.map(|()| true);
    }
    Ok(false)
}

/// As LzmaTurboWriter's refused-spawn path: one solid push stream, not
/// encode_mt with a different block plan. The unused encoder has already
/// been dropped, so retained block coders cannot overlap this allocation.
fn run_send_fallback(
    source: &mut SendReadSource<'_>,
    sink: &mut WriteSink<'_>,
    props: &LzmaEncProps,
    coder: Coder,
) -> Result<(), LzmaError> {
    let mut encoder = Pusher::new(props, coder)?;
    let mut input = vec![0; CHUNK];
    let mut output = Vec::new();
    loop {
        let n = source.read(&mut input)?;
        if n == 0 {
            break;
        }
        encoder.push(&input[..n], &mut output)?;
        sink.write(&output)?;
        output.clear();
    }
    encoder.finish(&mut output)?;
    sink.write(&output)?;
    Ok(())
}

/// An encoder kept between streams, with what it was built for.
struct Kept {
    props: LzmaEncProps,
    coder: Coder,
    encoder: Encoder,
}

/// An LZMA or LZMA2 coder that pulls each stream's input directly from its
/// reader and keeps its encoder from one stream to the next.
///
/// [`LzmaTurboWriter`] is pushed bytes, so it puts the encoder on a thread of
/// its own (or behind a queue where there are none) and builds it for one
/// stream. A caller that has input as a reader needs no input queue: the
/// encoder reads it straight into its window here. And a caller that codes
/// many streams with the same settings - one folder after another - builds
/// the encoder, its window and its tables once. Each stream re-initialises
/// the encoder as `LzmaEnc_Prepare` does (lzma-turbo documents its encoders
/// as reusable on that footing), so a stream's bytes are the ones a fresh
/// encoder writes; the tests below hold this to it.
///
/// Local readers use the one-thread finder (see [`PullCoder::drives`]).
/// A Send reader can instead be borrowed by the scoped finder or block
/// workers through [`PullCoder::encode_send`]. Output remains on the caller;
/// block workers transfer their output allocation and wait for its return.
#[derive(Default)]
pub(crate) struct PullCoder {
    kept: Option<Kept>,
    data_limit: Option<u64>,
}

impl PullCoder {
    /// Whether a coder of `props` and `coder` runs on one thread, and so can
    /// be driven here, byte for byte as [`LzmaTurboWriter`] would code it.
    pub(crate) fn drives(props: &LzmaEncProps, coder: Coder) -> bool {
        let one_block_thread = match coder {
            Coder::Lzma => true,
            Coder::Lzma2 { threads, .. } => threads <= 1,
        };
        // A wasm target may or may not start the writer's thread, and the
        // writer cuts LZMA2 blocks only when it does (see
        // [`PullCoder::as_written`]): only a solid stream is the same both ways.
        let same_either_way = !cfg!(target_family = "wasm")
            || !matches!(coder, Coder::Lzma2 { block_size, .. } if block_size != BLOCK_SIZE_SOLID);
        one_block_thread && same_either_way && props.normalized().num_threads <= 1
    }

    /// The coder [`LzmaTurboWriter::new`] actually runs for `coder`. Built
    /// with `--cfg sevenz_turbo_unthreaded` the writer never has a thread and
    /// pushes into one solid LZMA2 stream, whatever block plan it was given,
    /// so a block plan that would cut the stream is dropped here as well.
    fn as_written(coder: Coder) -> Coder {
        match coder {
            Coder::Lzma2 {
                threads,
                memory_limit,
                ..
            } if cfg!(sevenz_turbo_unthreaded) => Coder::Lzma2 {
                block_size: BLOCK_SIZE_SOLID,
                threads,
                memory_limit,
            },
            coder => coder,
        }
    }

    /// Codes everything `input` yields as one stream into `out`, with the
    /// encoder kept from the last stream for the same `coder`, reconfigured
    /// for this stream's `props`, and a new one when the coder changes.
    ///
    /// # Errors
    ///
    /// What `input` or `out` returned, as they returned it; otherwise
    /// `InvalidInput` for a setting `lzma-turbo` refuses and `OutOfMemory`
    /// for an encoder it could not allocate. After an error the encoder is
    /// dropped rather than kept.
    pub(crate) fn encode(
        &mut self,
        props: &LzmaEncProps,
        coder: Coder,
        input: &mut dyn io::Read,
        out: &mut dyn Write,
    ) -> io::Result<()> {
        debug_assert!(Self::drives(props, coder));
        let mut kept = self.take_encoder(props, coder)?;
        let mut source = ReadSource {
            inner: input,
            error: None,
        };
        let mut sink = WriteSink {
            inner: out,
            error: None,
        };
        match kept.encoder.run_here(&mut source, &mut sink) {
            Ok(()) => {
                self.kept = Some(kept);
                Ok(())
            }
            Err(err) => Err(source
                .error
                .or(sink.error)
                .unwrap_or_else(|| io::Error::from(err))),
        }
    }

    /// The same block plan with a Send source; no output value leaves this
    /// thread. Multiple block coders use only the output half of the bridge.
    pub(crate) fn drives_send(props: &LzmaEncProps, coder: Coder) -> bool {
        if cfg!(any(sevenz_turbo_unthreaded, target_family = "wasm")) {
            return false;
        }
        Self::drives(props, coder) || matches!(coder, Coder::Lzma2 { .. })
    }

    pub(crate) fn encode_send(
        &mut self,
        props: &LzmaEncProps,
        coder: Coder,
        input: &mut (dyn io::Read + Send),
        out: &mut dyn Write,
    ) -> io::Result<()> {
        self.encode_send_with_start(props, coder, input, out, true)
    }

    fn encode_send_with_start(
        &mut self,
        props: &LzmaEncProps,
        coder: Coder,
        input: &mut (dyn io::Read + Send),
        out: &mut dyn Write,
        start: bool,
    ) -> io::Result<()> {
        debug_assert!(Self::drives_send(props, coder));
        let mut kept = self.take_encoder(props, coder)?;
        let mut source = SendReadSource {
            inner: input,
            error: None,
            panic: None,
        };
        let mut sink = WriteSink {
            inner: out,
            error: None,
        };
        let result = if matches!(coder, Coder::Lzma2 { threads, .. } if threads > 1) {
            run_send_blocks(&mut kept.encoder, &mut source, &mut sink, start)
        } else {
            kept.encoder.run_send(&mut source, &mut sink).map(|()| true)
        };
        let kept = if matches!(result, Ok(false)) {
            // A failed spawn drops its closure before returning. Match the
            // owned-thread fallback: free even a populated reused encoder
            // before allocating the push coder.
            drop(kept);
            None
        } else {
            Some(kept)
        };
        let result = if kept.is_none() {
            run_send_fallback(&mut source, &mut sink, props, coder)
        } else {
            result.map(|_| ())
        };
        // Both routes have stopped and joined the producers before returning.
        // Kept is local, so both an output panic and this resumed input
        // panic discard the partially encoded stream.
        if let Some(payload) = source.panic {
            std::panic::resume_unwind(payload);
        }
        match result {
            Ok(()) => {
                self.kept = kept;
                Ok(())
            }
            Err(err) => Err(source
                .error
                .or(sink.error)
                .unwrap_or_else(|| io::Error::from(err))),
        }
    }

    /// Promises that the next stream supplies at most `limit` bytes, so that
    /// the encoder's window need be no longer than that. The output is the
    /// same bytes either way; a stream that supplies more fails. The promise
    /// covers that one stream: a stream with no promise of its own is coded
    /// with none, whatever the kept encoder was last told.
    pub(crate) fn set_data_limit(&mut self, limit: u64) {
        self.data_limit = Some(limit);
    }

    fn take_encoder(&mut self, props: &LzmaEncProps, coder: Coder) -> io::Result<Kept> {
        let limit = self.data_limit.take().unwrap_or(u64::MAX);
        let coder = Self::as_written(coder);
        let reuse = self.kept.as_ref().is_some_and(|kept| kept.coder == coder);
        if !reuse {
            // Free the last encoder before building the next, so the two are
            // never held at once.
            self.kept = None;
            self.kept = Some(Kept {
                props: *props,
                coder,
                encoder: Encoder::new(props, coder).map_err(io::Error::from)?,
            });
        } else if let Some(kept) = self.kept.as_mut()
            && kept.props != *props
        {
            // C: LzmaEnc_SetProps / Lzma2Enc_SetProps keep the window and
            // tables across folders, including size-derived dictionary changes.
            if let Err(err) = kept.encoder.set_props(props) {
                self.kept = None;
                return Err(io::Error::from(err));
            }
            kept.props = *props;
        }
        let mut kept = self.kept.take().expect("built above");
        kept.encoder.set_data_limit(limit);
        Ok(kept)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read, Write};

    use lzma_turbo::{BLOCK_SIZE_SOLID, Lzma2Reader, LzmaEncProps, LzmaProps, LzmaReader};

    use super::{CHUNK, Coder, LzmaTurboWriter, PullCoder, SideCoder, State};
    #[cfg(not(any(sevenz_turbo_unthreaded, target_family = "wasm")))]
    use super::{INPUT_DEPTH, OUTPUT_CAP};

    #[cfg(not(any(sevenz_turbo_unthreaded, target_family = "wasm")))]
    #[test]
    fn a_block_keeps_its_allocation_and_unblocks_on_failed_or_abandoned_delivery() {
        use super::{Bridge, ChannelSink, Queues, SeqOutStream, WriterEnd, take_output, write_out};
        use std::sync::{Arc, Condvar, Mutex, mpsc};

        struct Refuse;
        impl Write for Refuse {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("sink refused block"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        for outcome in 0..3 {
            let bridge = Arc::new(Bridge {
                queues: Mutex::new(Queues::default()),
                changed: Condvar::new(),
            });
            let end = WriterEnd(Arc::clone(&bridge));
            let (spare, returned) = mpsc::channel();
            let mut sink = ChannelSink {
                bridge: Arc::clone(&bridge),
                spare: returned,
            };
            std::thread::scope(|scope| {
                let worker = scope.spawn(move || {
                    let mut block = vec![0x5a; 1 << 20];
                    let address = block.as_ptr() as usize;
                    let result = sink.write_buffer(&mut block, 17);
                    if outcome == 0 {
                        result.unwrap();
                        assert_eq!(block, vec![0x5a; 1 << 20]);
                        assert_eq!(block.as_ptr() as usize, address);
                    } else {
                        assert_eq!(result, Err(lzma_turbo::Error::Write));
                    }
                });
                let mut queues = bridge.lock();
                while queues.output.is_empty() {
                    queues = bridge.wait(queues);
                }
                if outcome == 2 {
                    drop(queues);
                    drop(end);
                } else {
                    let chunk = take_output(&mut queues).unwrap();
                    drop(queues);
                    bridge.changed.notify_all();
                    if outcome == 0 {
                        let mut bytes = Vec::new();
                        write_out(&mut bytes, &spare, chunk).unwrap();
                        assert_eq!(bytes, vec![0x5a; 17]);
                    } else {
                        assert!(write_out(&mut Refuse, &spare, chunk).is_err());
                    }
                }
                worker.join().unwrap();
            });
        }
    }

    fn sample(len: usize) -> Vec<u8> {
        // Compressible but not trivial: a short period with a slow drift.
        (0..len)
            .map(|i| ((i % 251) as u8).wrapping_add((i / 4096) as u8))
            .collect()
    }

    fn props() -> LzmaEncProps {
        LzmaEncProps::new().with_level(1).with_dict_size(1 << 16)
    }

    /// The LZMA2 property byte for the 64 KiB dictionary `props` sets.
    const DICT_PROP: u8 = 8;

    fn decode_lzma2(packed: &[u8], unpacked: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(unpacked);
        Lzma2Reader::new(Cursor::new(packed), DICT_PROP)
            .expect("reader")
            .read_to_end(&mut out)
            .expect("decode");
        out
    }

    fn decode_lzma(packed: &[u8], unpacked: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(unpacked);
        let mut raw = [0x5Du8; 5];
        raw[1..].copy_from_slice(&(1u32 << 16).to_le_bytes());
        let props = LzmaProps::parse(&raw).expect("props");
        LzmaReader::with_props(Cursor::new(packed), props, Some(unpacked as u64))
            .expect("reader")
            .read_to_end(&mut out)
            .expect("decode");
        out
    }

    /// The writer with the thread bridge, written in pieces of every size
    /// around the chunk cut.
    #[test]
    fn streams_lzma2_in_uneven_pieces() {
        let data = sample(3 * CHUNK + 12345);
        let mut w = LzmaTurboWriter::new(
            Vec::new(),
            &props(),
            Coder::Lzma2 {
                block_size: BLOCK_SIZE_SOLID,
                threads: 1,
                memory_limit: u64::MAX,
            },
        )
        .expect("writer");
        #[cfg(not(any(sevenz_turbo_unthreaded, target_family = "wasm")))]
        assert!(matches!(w.state, State::Streaming { .. }));
        let mut pos = 0;
        for piece in [1, 7, CHUNK - 1, CHUNK, CHUNK + 1, 1000] {
            let end = (pos + piece).min(data.len());
            w.write_all(&data[pos..end]).expect("write");
            pos = end;
        }
        w.write_all(&data[pos..]).expect("write");
        let packed = w.finish().expect("finish");
        assert_eq!(decode_lzma2(&packed, data.len()), data);
    }

    #[test]
    fn streams_lzma_without_header_or_end_mark() {
        let data = sample(CHUNK + 999);
        let mut w = LzmaTurboWriter::new(Vec::new(), &props(), Coder::Lzma).expect("writer");
        w.write_all(&data).expect("write");
        let packed = w.finish().expect("finish");
        assert_eq!(decode_lzma(&packed, data.len()), data);
    }

    #[test]
    fn block_threads_produce_one_decodable_stream() {
        let data = sample(5 * CHUNK);
        let mut w = LzmaTurboWriter::new(
            Vec::new(),
            &props(),
            Coder::Lzma2 {
                block_size: CHUNK as u64,
                threads: 3,
                memory_limit: u64::MAX,
            },
        )
        .expect("writer");
        w.write_all(&data).expect("write");
        let packed = w.finish().expect("finish");
        assert_eq!(decode_lzma2(&packed, data.len()), data);
    }

    /// A stream of many chunks allocates its input chunks a few times, not
    /// once a chunk: the encoder hands each one back once it has read it.
    /// Storage is bounded by the channel's `INPUT_DEPTH`, the chunk the
    /// encoder is reading, and the next chunk the writer has prepared.
    /// Consumed chunks return immediately. The bytes are the unthreaded path's.
    #[cfg(not(any(sevenz_turbo_unthreaded, target_family = "wasm")))]
    #[test]
    fn a_long_stream_reuses_its_input_chunks() {
        let chunks = 48;
        let data = sample(chunks * CHUNK + 777);
        let coder = Coder::Lzma2 {
            block_size: BLOCK_SIZE_SOLID,
            threads: 1,
            memory_limit: u64::MAX,
        };
        let mut w = LzmaTurboWriter::new(Vec::new(), &props(), coder).expect("writer");
        for piece in data.chunks(CHUNK / 2 + 3) {
            w.write_all(piece).expect("write");
        }
        let State::Streaming { input_allocs, .. } = &w.state else {
            panic!("not streaming");
        };
        let allocs = *input_allocs;
        assert!(
            allocs <= INPUT_DEPTH + 2,
            "{allocs} input chunks allocated for {chunks} chunks of input"
        );
        let packed = w.finish().expect("finish");
        let mut inline = unthreaded(coder);
        inline.write_all(&data).expect("write");
        assert_eq!(inline.finish().expect("finish"), packed);
    }

    /// Two buffers, lent in turn, carry a whole stream: the encoder reads
    /// them where they are and gives the same two back, and the bytes are
    /// those of a stream written into it.
    #[cfg(not(any(sevenz_turbo_unthreaded, target_family = "wasm")))]
    #[test]
    fn lent_buffers_come_back_and_code_the_same_stream() {
        let len = 1 << 20;
        let data = sample(9 * len + 777);
        let coder = Coder::Lzma2 {
            block_size: 2 << 20,
            threads: 3,
            memory_limit: u64::MAX,
        };
        let mut w = LzmaTurboWriter::new(Vec::new(), &props(), coder).expect("writer");
        assert!(w.lends());
        let mut seen = Vec::new();
        let mut buf = vec![0; len];
        for piece in data.chunks(len) {
            if !seen.contains(&buf.as_ptr()) {
                seen.push(buf.as_ptr());
            }
            buf[..piece.len()].copy_from_slice(piece);
            buf.truncate(piece.len());
            w.lend(std::mem::take(&mut buf)).expect("lend");
            buf = match w.take_back(1).expect("take back") {
                Some(buf) => buf,
                None => {
                    assert_eq!(seen.len(), 1, "a third buffer was needed");
                    vec![0; len]
                }
            };
        }
        drop(buf);
        drop(w.take_back(0).expect("all back"));
        let packed = w.finish().expect("finish");

        let mut written = LzmaTurboWriter::new(Vec::new(), &props(), coder).expect("writer");
        written.write_all(&data).expect("write");
        assert_eq!(written.finish().expect("finish"), packed);
        assert_eq!(decode_lzma2(&packed, data.len()), data);
    }

    /// A buffer that output failed before it was queued is not lent: the
    /// writer does not wait for it to come back.
    #[cfg(not(any(sevenz_turbo_unthreaded, target_family = "wasm")))]
    #[test]
    fn a_buffer_that_was_never_queued_is_not_waited_for() {
        use std::{cell::Cell, io, rc::Rc};

        use super::InputChunk;

        struct FailsOnce(Rc<Cell<bool>>);
        impl Write for FailsOnce {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.0.take() {
                    return Err(io::ErrorKind::StorageFull.into());
                }
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let fail = Rc::new(Cell::new(false));
        let block = 1 << 18;
        let coder = Coder::Lzma2 {
            block_size: block as u64,
            threads: 2,
            memory_limit: u64::MAX,
        };
        let mut w =
            LzmaTurboWriter::new(FailsOnce(Rc::clone(&fail)), &props(), coder).expect("writer");
        // One block, which the encoder reads to its end before it codes any of
        // it: the buffer is back before there is output to fail. An encoder
        // whose output was lost stops, and returns none it still reads.
        //
        // Not `lend`, which would write out what is waited for below.
        w.queue(InputChunk {
            bytes: sample(block),
            lent: true,
        })
        .expect("queue");
        let State::Streaming { bridge, .. } = &w.state else {
            panic!("no encoder thread");
        };
        let mut q = bridge.0.lock();
        while q.output.is_empty() {
            assert!(!q.encoder_gone);
            q = bridge.0.wait(q);
        }
        assert_eq!(q.lent, 0);
        drop(q);

        fail.set(true);
        let error = w.lend(sample(1 << 20)).expect_err("the output failed");
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        let back = w.take_back(0).expect("take back").expect("the first");
        assert_eq!(back.len(), block);
        assert!(w.take_back(0).expect("nothing is lent").is_none());
    }

    #[test]
    fn a_consumed_input_chunk_returns_before_the_next_read() {
        use std::sync::{Arc, Condvar, Mutex, mpsc};

        use lzma_turbo::SeqInStream;

        use super::{Bridge, ChannelSource, Queues};

        let bridge = Arc::new(Bridge {
            queues: Mutex::new(Queues::default()),
            changed: Condvar::new(),
        });
        let (spent, returned) = mpsc::channel();
        let mut source = ChannelSource {
            bridge,
            spent,
            pending: vec![1, 2, 3, 4],
            lent: false,
            pos: 0,
        };
        let mut first = [0; 1];
        assert_eq!(source.read(&mut first).unwrap(), 1);
        assert_eq!(first, [1]);
        assert!(returned.try_recv().is_err());
        let mut rest = [0; 8];
        assert_eq!(source.read(&mut rest).unwrap(), 3);
        assert_eq!(&rest[..3], &[2, 3, 4]);
        assert_eq!(returned.try_recv().unwrap(), [1, 2, 3, 4]);
        assert!(source.pending.is_empty());
    }

    /// Output the encoder cannot compress, so that what it queues is as large
    /// as what it reads.
    #[cfg(not(any(sevenz_turbo_unthreaded, target_family = "wasm")))]
    fn noise(len: usize) -> Vec<u8> {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// The compressed output waiting for the writer is capped: a block-
    /// parallel coder whose output outruns the cap many times over waits for
    /// the writer instead, and the writer, handed the whole input in one call,
    /// takes output while it waits to queue input, so neither stalls the
    /// other. A block larger than the cap waits alone. The bound holds on any
    /// schedule, and the bytes are the ones the stream decodes to.
    #[cfg(not(any(sevenz_turbo_unthreaded, target_family = "wasm")))]
    #[test]
    fn the_output_waiting_for_the_writer_is_capped() {
        for (len, block) in [
            (6 * OUTPUT_CAP, 1 << 20),
            (3 * OUTPUT_CAP, 3 * OUTPUT_CAP / 2),
        ] {
            let data = noise(len);
            let mut w = LzmaTurboWriter::new(
                Vec::new(),
                &props(),
                Coder::Lzma2 {
                    block_size: block as u64,
                    threads: 3,
                    memory_limit: u64::MAX,
                },
            )
            .expect("writer");
            w.write_all(&data).expect("write");
            let State::Streaming { bridge, .. } = &w.state else {
                panic!("not streaming");
            };
            let bridge = std::sync::Arc::clone(&bridge.0);
            let packed = w.finish().expect("finish");
            assert!(packed.len() > 2 * OUTPUT_CAP, "the output outruns the cap");
            // A block of incompressible input is stored: a little longer
            // than the block, by a few header bytes per 64 KiB chunk.
            let largest = block + block / 1024;
            let peak = bridge.lock().output_peak;
            assert!(
                peak <= OUTPUT_CAP.max(largest),
                "{peak} bytes of output waited at once for {block}-byte blocks"
            );
            assert_eq!(decode_lzma2(&packed, data.len()), data);
        }
    }

    /// The writer a target without threads gets, and the one a caller asks
    /// for to keep the encoder on its own thread.
    fn unthreaded(coder: Coder) -> LzmaTurboWriter<Vec<u8>> {
        let w = LzmaTurboWriter::inline(Vec::new(), &props(), coder).expect("encoder");
        assert!(matches!(w.state, State::Pushed { .. }));
        w
    }

    fn streamed(coder: Coder, data: &[u8]) -> Vec<u8> {
        let mut w = LzmaTurboWriter::new(Vec::new(), &props(), coder).expect("writer");
        w.write_all(data).expect("write");
        w.finish().expect("finish")
    }

    /// The path a target without threads takes, and its bytes are the
    /// streamed path's, in pieces of every size around the chunk cut.
    #[test]
    fn the_unthreaded_path_matches_the_stream() {
        let data = sample(5 * CHUNK + 4321);
        for coder in [
            Coder::Lzma2 {
                block_size: BLOCK_SIZE_SOLID,
                threads: 1,
                memory_limit: u64::MAX,
            },
            Coder::Lzma,
        ] {
            let want = streamed(coder, &data);
            let mut w = unthreaded(coder);
            let mut pos = 0;
            for piece in [1, 7, CHUNK - 1, CHUNK, CHUNK + 1, 1000, 3 * CHUNK] {
                let end = (pos + piece).min(data.len());
                w.write_all(&data[pos..end]).expect("write");
                pos = end;
            }
            w.write_all(&data[pos..]).expect("write");
            assert_eq!(w.finish().expect("finish"), want, "{coder:?}");
        }
        let packed = streamed(
            Coder::Lzma2 {
                block_size: BLOCK_SIZE_SOLID,
                threads: 1,
                memory_limit: u64::MAX,
            },
            &data,
        );
        assert_eq!(decode_lzma2(&packed, data.len()), data);
    }

    /// A side coder asked to run inline starts no thread, and writes the
    /// stream its threaded writer writes.
    #[test]
    fn an_inline_side_coder_writes_the_threaded_coders_stream() {
        let coder = SideCoder {
            level: 5,
            dict_size: 1 << 20,
            fast_bytes: 128,
            lc: 0,
            lp: 2,
            pb: 2,
        };
        for len in [0, 1, CHUNK - 1, 3 * CHUNK + 77] {
            let data = sample(len);
            let mut threaded = coder.writer(Vec::new()).expect("writer");
            threaded.write_all(&data).expect("write");
            let want = threaded.finish().expect("finish");

            let mut inline = coder.inline_writer(Vec::new()).expect("writer");
            assert!(matches!(inline.state, State::Pushed { .. }));
            for piece in data.chunks(1000) {
                inline.write_all(piece).expect("write");
            }
            assert_eq!(inline.finish().expect("finish"), want, "{len} bytes");
        }
    }

    /// Block threads cannot run without threads: the unthreaded path writes
    /// the solid stream the one-thread plan writes.
    #[test]
    fn the_unthreaded_path_ignores_the_block_plan() {
        let data = sample(3 * CHUNK);
        let want = streamed(
            Coder::Lzma2 {
                block_size: BLOCK_SIZE_SOLID,
                threads: 1,
                memory_limit: u64::MAX,
            },
            &data,
        );
        let mut w = unthreaded(Coder::Lzma2 {
            block_size: CHUNK as u64,
            threads: 3,
            memory_limit: u64::MAX,
        });
        w.write_all(&data).expect("write");
        assert_eq!(w.finish().expect("finish"), want);
    }

    /// The unthreaded path writes as it goes rather than holding the folder:
    /// compressed bytes reach the inner writer before `finish`, and what is
    /// still queued is under one LZMA2 chunk and a margin.
    #[test]
    fn the_unthreaded_path_streams() {
        let data = sample(16 * CHUNK);
        let mut w = unthreaded(Coder::Lzma2 {
            block_size: BLOCK_SIZE_SOLID,
            threads: 1,
            memory_limit: u64::MAX,
        });
        let mut written_before_finish = 0;
        for piece in data.chunks(CHUNK) {
            w.write_all(piece).expect("write");
            written_before_finish = w.inner.as_ref().expect("open").len();
            let State::Pushed { out, .. } = &w.state else {
                unreachable!()
            };
            assert!(out.is_empty(), "every write hands its output on");
        }
        assert!(written_before_finish > 0);
        let packed = w.finish().expect("finish");
        assert!(packed.len() > written_before_finish);
        assert_eq!(decode_lzma2(&packed, data.len()), data);
    }

    #[test]
    fn the_unthreaded_path_handles_empty_input() {
        for coder in [
            Coder::Lzma2 {
                block_size: BLOCK_SIZE_SOLID,
                threads: 1,
                memory_limit: u64::MAX,
            },
            Coder::Lzma,
        ] {
            assert_eq!(
                unthreaded(coder).finish().expect("finish"),
                streamed(coder, &[]),
                "{coder:?}"
            );
        }
    }

    fn pulled(pull: &mut PullCoder, props: &LzmaEncProps, coder: Coder, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        pull.encode(props, coder, &mut &data[..], &mut out)
            .expect("pull");
        out
    }

    /// One coder kept across streams of every length, both coders and a
    /// change of settings in between, writes each stream exactly as the
    /// writer with a fresh encoder on its own thread does.
    #[test]
    fn a_kept_pull_coder_writes_each_stream_as_a_fresh_writer() {
        let solid = Coder::Lzma2 {
            block_size: BLOCK_SIZE_SOLID,
            threads: 1,
            memory_limit: u64::MAX,
        };
        let one_block = Coder::Lzma2 {
            block_size: CHUNK as u64,
            threads: 1,
            memory_limit: u64::MAX,
        };
        let level5 = LzmaEncProps::new().with_level(5).with_dict_size(1 << 16);
        let mut pull = PullCoder::default();
        let streams = [
            (props(), solid, 2000),
            (props(), solid, 0),
            (props(), solid, 3 * CHUNK + 77),
            (props(), solid, 1),
            (level5, solid, 70_000),
            (level5, solid, 5000),
            (level5.with_reduce_size(4096), solid, 4000),
            (level5.with_reduce_size(50_000), solid, 50_000),
            (level5.with_level(1).with_reduce_size(9000), solid, 9000),
            (level5.with_lclppb(0, 2, 0), solid, 70_000),
            (props(), Coder::Lzma, CHUNK + 999),
            (props(), Coder::Lzma, 300),
            (level5.with_reduce_size(4096), Coder::Lzma, 4000),
            (level5.with_end_mark(true), Coder::Lzma, 70_000),
            (level5, one_block, CHUNK - 3),
            (props(), solid, 2000),
        ];
        for (i, (p, coder, len)) in streams.into_iter().enumerate() {
            assert!(PullCoder::drives(&p, coder));
            let data = sample(len + i);
            let mut fresh = LzmaTurboWriter::new(Vec::new(), &p, coder).expect("writer");
            fresh.write_all(&data).expect("write");
            let want = fresh.finish().expect("finish");
            assert_eq!(pulled(&mut pull, &p, coder, &data), want, "stream {i}");
        }
        let decoded = sample(5);
        let packed = pulled(&mut pull, &props(), solid, &decoded);
        assert_eq!(decode_lzma2(&packed, decoded.len()), decoded);
    }

    /// A stream promised to be no longer than it is writes the same bytes as
    /// one with no promise: the limit shortens the window, not the matches.
    #[test]
    fn a_data_limit_leaves_the_bytes_unchanged() {
        let solid = Coder::Lzma2 {
            block_size: BLOCK_SIZE_SOLID,
            threads: 1,
            memory_limit: u64::MAX,
        };
        let level5 = LzmaEncProps::new().with_level(5).with_dict_size(1 << 16);
        for len in [0, 1, 2048, 3 * CHUNK + 77] {
            let data = sample(len);
            let want = pulled(&mut PullCoder::default(), &level5, solid, &data);
            let mut pull = PullCoder::default();
            pull.set_data_limit(len as u64);
            assert_eq!(pulled(&mut pull, &level5, solid, &data), want, "{len}");
        }
    }

    /// A kept coder told a small folder's length after coding a large one,
    /// then given a large folder with no promise, codes all three as fresh
    /// encoders do: the promise is one stream's, never the next one's.
    #[test]
    fn a_kept_coder_takes_each_streams_limit_and_no_other() {
        let solid = Coder::Lzma2 {
            block_size: BLOCK_SIZE_SOLID,
            threads: 1,
            memory_limit: u64::MAX,
        };
        let level5 = LzmaEncProps::new().with_level(5).with_dict_size(1 << 16);
        let mut pull = PullCoder::default();
        for (len, limit) in [
            (3 * CHUNK + 77, None),
            (2048, Some(2048)),
            (3 * CHUNK + 1, None),
            (100, Some(100)),
            (2 * CHUNK, Some(2 * CHUNK as u64)),
        ] {
            let data = sample(len);
            let want = pulled(&mut PullCoder::default(), &level5, solid, &data);
            if let Some(limit) = limit {
                pull.set_data_limit(limit);
            }
            let packed = pulled(&mut pull, &level5, solid, &data);
            assert_eq!(packed, want, "{len}");
            assert_eq!(decode_lzma2(&packed, len), data, "{len}");
        }
    }

    /// Block threads and the threaded match finder need threads of their own,
    /// so such a coder is not driven here.
    #[test]
    fn a_coder_on_more_than_one_thread_is_not_pulled() {
        assert!(!PullCoder::drives(
            &props(),
            Coder::Lzma2 {
                block_size: CHUNK as u64,
                threads: 2,
                memory_limit: u64::MAX,
            }
        ));
        assert!(!PullCoder::drives(
            &LzmaEncProps::new().with_level(5).with_num_threads(2),
            Coder::Lzma
        ));
    }

    /// A reader's error comes back as it was, and the coder that saw it is
    /// not kept for the next stream.
    #[test]
    fn a_pull_coders_read_error_is_returned_and_the_coder_dropped() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "no",
                ))
            }
        }
        let coder = Coder::Lzma2 {
            block_size: BLOCK_SIZE_SOLID,
            threads: 1,
            memory_limit: u64::MAX,
        };
        let mut pull = PullCoder::default();
        let err = pull
            .encode(&props(), coder, &mut Failing, &mut Vec::new())
            .expect_err("the read fails");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(pull.kept.is_none());
        let data = sample(4000);
        assert_eq!(
            pulled(&mut pull, &props(), coder, &data),
            streamed(coder, &data)
        );
    }

    #[test]
    fn a_refused_pull_reconfiguration_drops_the_coder_and_recovers() {
        let coder = Coder::Lzma2 {
            block_size: BLOCK_SIZE_SOLID,
            threads: 1,
            memory_limit: u64::MAX,
        };
        let mut pull = PullCoder::default();
        let data = sample(4000);
        let expected = pulled(&mut pull, &props(), coder, &data);
        let mut output = Vec::new();
        let err = pull
            .encode(
                &props().with_lclppb(4, 1, 2),
                coder,
                &mut data.as_slice(),
                &mut output,
            )
            .expect_err("invalid replacement settings are refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(output.is_empty());
        assert!(pull.kept.is_none());
        assert_eq!(pulled(&mut pull, &props(), coder, &data), expected);
    }

    #[test]
    fn a_bad_setting_is_refused_up_front() {
        let props = LzmaEncProps::new().with_lclppb(4, 4, 2);
        let err = LzmaTurboWriter::new(
            Vec::new(),
            &props,
            Coder::Lzma2 {
                block_size: BLOCK_SIZE_SOLID,
                threads: 1,
                memory_limit: u64::MAX,
            },
        )
        .err()
        .expect("lc + lp above 4 is refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[cfg(all(test, not(any(sevenz_turbo_unthreaded, target_family = "wasm"))))]
mod send_tests {
    use super::*;
    use std::{
        cell::RefCell,
        io::Read,
        rc::Rc,
        sync::{Arc, Mutex},
    };

    fn settings() -> (LzmaEncProps, Coder) {
        (
            LzmaEncProps::new()
                .with_level(5)
                .with_dict_size(1 << 16)
                .with_num_threads(2),
            Coder::Lzma2 {
                block_size: 1 << 18,
                threads: 1,
                memory_limit: u64::MAX,
            },
        )
    }

    struct Source<'a> {
        data: &'a [u8],
        threads: Arc<Mutex<Vec<std::thread::ThreadId>>>,
    }
    impl Read for Source<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.threads
                .lock()
                .unwrap()
                .push(std::thread::current().id());
            let n = out.len().min(self.data.len()).min(997);
            out[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    struct LocalSink {
        bytes: Rc<RefCell<Vec<u8>>>,
        caller: std::thread::ThreadId,
    }
    impl Write for LocalSink {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            assert_eq!(std::thread::current().id(), self.caller);
            self.bytes.borrow_mut().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn reference(props: &LzmaEncProps, coder: Coder, data: &[u8]) -> Vec<u8> {
        let mut writer = LzmaTurboWriter::new(Vec::new(), props, coder).unwrap();
        writer.write_all(data).unwrap();
        writer.finish().unwrap()
    }

    #[test]
    fn send_pull_borrows_only_the_source_and_matches_the_push_stream() {
        let (props, coder) = settings();
        let mut pull = PullCoder::default();
        for len in [0, 1, 90001, (1 << 19) + 31] {
            let data: Vec<_> = (0..len).map(|i| (i % 251) as u8).collect();
            let threads = Arc::new(Mutex::new(Vec::new()));
            let mut source = Source {
                data: &data,
                threads: Arc::clone(&threads),
            };
            let bytes = Rc::new(RefCell::new(Vec::new()));
            let caller = std::thread::current().id();
            let mut sink = LocalSink {
                bytes: Rc::clone(&bytes),
                caller,
            };
            pull.encode_send(&props, coder, &mut source, &mut sink)
                .unwrap();
            assert_eq!(*bytes.borrow(), reference(&props, coder, &data));
            let readers = threads.lock().unwrap();
            assert!(!readers.is_empty());
            assert!(readers.iter().all(|id| *id != caller));
            assert!(pull.kept.is_some());
        }
        assert!(PullCoder::drives_send(
            &props,
            Coder::Lzma2 {
                block_size: 1 << 18,
                threads: 2,
                memory_limit: u64::MAX,
            }
        ));
    }

    #[test]
    fn send_pull_returns_source_errors_and_panics_then_rebuilds() {
        struct Broken(u8);
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                match self.0 {
                    0 => Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "source interrupted",
                    )),
                    1 => Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "source refused",
                    )),
                    _ => std::panic::panic_any(731usize),
                }
            }
        }
        let (props, coder) = settings();
        let mut pull = PullCoder::default();
        for fault in 0..3 {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                pull.encode_send(&props, coder, &mut Broken(fault), &mut Vec::new())
            }));
            match fault {
                0 => assert_eq!(
                    result.unwrap().unwrap_err().kind(),
                    io::ErrorKind::Interrupted
                ),
                1 => assert_eq!(
                    result.unwrap().unwrap_err().kind(),
                    io::ErrorKind::PermissionDenied
                ),
                _ => assert_eq!(*result.unwrap_err().downcast::<usize>().unwrap(), 731),
            }
            assert!(pull.kept.is_none());
            let mut out = Vec::new();
            pull.encode_send(&props, coder, &mut &b"recovered"[..], &mut out)
                .unwrap();
            assert_eq!(out, reference(&props, coder, b"recovered"));
        }
    }

    #[test]
    fn send_pull_discards_a_partly_coded_stream_after_a_reader_panic() {
        struct PartialPanic {
            read: usize,
        }
        impl Read for PartialPanic {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                const BEFORE_PANIC: usize = (2 << 20) + 31;
                if out.is_empty() {
                    return Ok(0);
                }
                if self.read == BEFORE_PANIC {
                    std::panic::panic_any(953usize);
                }
                let n = out.len().min(997).min(BEFORE_PANIC - self.read);
                for (i, byte) in out[..n].iter_mut().enumerate() {
                    *byte = ((self.read + i) % 251) as u8;
                }
                self.read += n;
                Ok(n)
            }
        }
        let (props, coder) = settings();
        let mut pull = PullCoder::default();
        let mut source = PartialPanic { read: 0 };
        let mut output = Vec::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pull.encode_send(&props, coder, &mut source, &mut output)
        }));
        assert_eq!(*result.unwrap_err().downcast::<usize>().unwrap(), 953);
        assert_eq!(source.read, (2 << 20) + 31);
        assert!(
            !output.is_empty(),
            "earlier blocks reached the caller before failure"
        );
        assert!(pull.kept.is_none());
        let data = vec![83; (1 << 18) + 17];
        let mut recovered = Vec::new();
        pull.encode_send(&props, coder, &mut data.as_slice(), &mut recovered)
            .unwrap();
        assert_eq!(recovered, reference(&props, coder, &data));
        assert!(pull.kept.is_some());
    }

    #[test]
    fn send_pull_stops_producers_on_output_failure_or_unwind() {
        struct Broken(bool);
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                if self.0 {
                    std::panic::panic_any(947usize);
                }
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "sink refused",
                ))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (props, coder) = settings();
        let data = vec![17; (1 << 19) + 31];
        let mut pull = PullCoder::default();
        for panic in [false, true] {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                pull.encode_send(&props, coder, &mut data.as_slice(), &mut Broken(panic))
            }));
            if panic {
                assert_eq!(*result.unwrap_err().downcast::<usize>().unwrap(), 947);
            } else {
                assert_eq!(
                    result.unwrap().unwrap_err().kind(),
                    io::ErrorKind::PermissionDenied
                );
            }
            assert!(pull.kept.is_none());
            let mut out = Vec::new();
            pull.encode_send(&props, coder, &mut data.as_slice(), &mut out)
                .unwrap();
            assert_eq!(out, reference(&props, coder, &data));
        }
    }

    fn block_settings(fast: bool) -> (LzmaEncProps, Coder) {
        (
            LzmaEncProps::new()
                .with_level(if fast { 1 } else { 5 })
                .with_dict_size(1 << 16)
                .with_num_threads(if fast { 1 } else { 2 }),
            Coder::Lzma2 {
                block_size: 1 << 17,
                threads: if fast { 4 } else { 2 },
                memory_limit: u64::MAX,
            },
        )
    }

    /// A memory limit takes block threads away and changes nothing else while
    /// two are left. Below what one needs the stream is coded on one.
    #[test]
    fn a_memory_limit_takes_block_threads_and_not_bytes() {
        for fast in [false, true] {
            let (props, coder) = block_settings(fast);
            let Coder::Lzma2 { block_size, .. } = coder else {
                unreachable!("block settings are LZMA2's");
            };
            let limited = |memory_limit| Coder::Lzma2 {
                block_size,
                threads: 4,
                memory_limit,
            };
            let mut encoder = lzma_turbo::Lzma2Encoder::new(&props).unwrap();
            encoder.set_block_size(block_size);
            encoder.set_threads(4);
            let each = encoder.mem_usage_per_thread();
            let data: Vec<u8> = (0..(1usize << 20) + 53)
                .map(|i| ((i % 251) as u8).wrapping_add((i / 4096) as u8))
                .collect();
            let want = reference(&props, limited(u64::MAX), &data);
            let mut pull = PullCoder::default();
            for (limit, threads) in [(4 * each, 4), (3 * each, 3), (2 * each, 2), (1, 1)] {
                encoder.set_mem_limit(limit);
                assert_eq!(encoder.threads_reduced(), threads);
                let coder = limited(limit);
                let pushed = reference(&props, coder, &data);
                let mut pulled = Vec::new();
                pull.encode_send(&props, coder, &mut data.as_slice(), &mut pulled)
                    .unwrap();
                assert!(pulled == pushed, "fast {fast}, {threads} threads");
                if threads > 1 {
                    assert!(pushed == want, "fast {fast}, {threads} threads");
                }
                // Property byte 8 is the 64 KiB dictionary of `props`.
                let mut decoded = Vec::new();
                io::copy(
                    &mut lzma_turbo::Lzma2Reader::new(pushed.as_slice(), 8).unwrap(),
                    &mut decoded,
                )
                .unwrap();
                assert!(decoded == data, "fast {fast}, {threads} threads");
            }
        }
    }

    /// Notes which threads read it.
    struct AtRead<'a> {
        data: &'a [u8],
        threads: Mutex<std::collections::HashSet<std::thread::ThreadId>>,
    }

    impl crate::ReadAt for AtRead<'_> {
        fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
            let id = std::thread::current().id();
            self.threads.lock().unwrap().insert(id);
            self.data.read_at(buf, offset)
        }

        fn size(&self) -> io::Result<u64> {
            self.data.size()
        }
    }

    /// A memory limit is held against what a block thread takes that reads by
    /// position, and the packed bytes are the same whatever is left.
    #[test]
    fn a_memory_limit_counts_block_threads_that_read_by_position() {
        for fast in [false, true] {
            let (props, coder) = block_settings(fast);
            let Coder::Lzma2 { block_size, .. } = coder else {
                unreachable!("block settings are LZMA2's");
            };
            let mut encoder = lzma_turbo::Lzma2Encoder::new(&props).unwrap();
            encoder.set_block_size(block_size);
            encoder.set_threads(4);
            let each = encoder.mem_usage_per_thread_at();
            let data: Vec<u8> = (0..(1usize << 20) + 53)
                .map(|i| ((i % 251) as u8).wrapping_add((i / 4096) as u8))
                .collect();
            let mut want = None;
            for (limit, most) in [(u64::MAX, 4), (3 * each, 3), (2 * each, 2), (1, 1)] {
                let coder = Coder::Lzma2 {
                    block_size,
                    threads: 4,
                    memory_limit: limit,
                };
                let source = AtRead {
                    data: &data,
                    threads: Mutex::default(),
                };
                let mut out = Vec::new();
                assert!(encode_at(&props, coder, &source, data.len() as u64, &mut out).is_ok());
                let readers = source.threads.into_inner().unwrap().len();
                // The other finder reads on a thread it starts for each block.
                assert!(
                    readers >= 1 && (!fast || readers <= most),
                    "{readers} of {most}"
                );
                let mut decoded = Vec::new();
                // Property byte 8 is the 64 KiB dictionary of `props`.
                io::copy(
                    &mut lzma_turbo::Lzma2Reader::new(out.as_slice(), 8).unwrap(),
                    &mut decoded,
                )
                .unwrap();
                assert!(decoded == data, "fast {fast}, limit {limit}");
                assert!(
                    *want.get_or_insert_with(|| out.clone()) == out,
                    "limit {limit}"
                );
            }
        }
    }

    #[test]
    fn send_pull_blocks_match_the_bridge_and_reuse_after_partial_writes() {
        struct PartialSink(LocalSink);
        impl Write for PartialSink {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.write(&bytes[..bytes.len().min(23)])
            }
            fn flush(&mut self) -> io::Result<()> {
                self.0.flush()
            }
        }
        let mut pull = PullCoder::default();
        for fast in [false, true, false] {
            let (props, coder) = block_settings(fast);
            for len in [0, 1, 1 << 18, (1 << 20) + 53] {
                let data: Vec<_> = (0..len).map(|i| ((i % 251) ^ (i / 997)) as u8).collect();
                let calls = Arc::new(Mutex::new(Vec::new()));
                let mut source = Source {
                    data: &data,
                    threads: Arc::clone(&calls),
                };
                let bytes = Rc::new(RefCell::new(Vec::new()));
                let caller = std::thread::current().id();
                let mut sink = PartialSink(LocalSink {
                    bytes: Rc::clone(&bytes),
                    caller,
                });
                pull.encode_send(&props, coder, &mut source, &mut sink)
                    .unwrap();
                assert_eq!(*bytes.borrow(), reference(&props, coder, &data));
                assert!(calls.lock().unwrap().iter().all(|id| *id != caller));
                assert!(pull.kept.is_some());
            }
        }
    }

    #[test]
    fn send_pull_blocks_preserve_partial_source_failure_and_panic() {
        struct Fault {
            read: usize,
            panic: bool,
        }
        impl Read for Fault {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                const LIMIT: usize = (2 << 20) + 31;
                if self.read == LIMIT {
                    if self.panic {
                        std::panic::panic_any(982usize);
                    }
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "partial source"));
                }
                let n = out.len().min(997).min(LIMIT - self.read);
                out[..n].fill(83);
                self.read += n;
                Ok(n)
            }
        }
        for fast in [false, true] {
            let (props, coder) = block_settings(fast);
            let mut pull = PullCoder::default();
            for panic in [false, true] {
                let mut source = Fault { read: 0, panic };
                let mut output = Vec::new();
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    pull.encode_send(&props, coder, &mut source, &mut output)
                }));
                if panic {
                    assert_eq!(*result.unwrap_err().downcast::<usize>().unwrap(), 982);
                } else {
                    assert_eq!(
                        result.unwrap().unwrap_err().kind(),
                        io::ErrorKind::Interrupted
                    );
                }
                assert_eq!(source.read, (2 << 20) + 31);
                assert!(!output.is_empty());
                assert!(pull.kept.is_none());
                let data = vec![71; (1 << 18) + 7];
                let mut output = Vec::new();
                pull.encode_send(&props, coder, &mut data.as_slice(), &mut output)
                    .unwrap();
                assert_eq!(output, reference(&props, coder, &data));
            }
        }
    }

    #[test]
    fn send_pull_blocks_cancel_before_join_on_partial_output_error_or_panic() {
        struct Fault {
            written: usize,
            panic: bool,
        }
        impl Write for Fault {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if self.written == 17 {
                    if self.panic {
                        std::panic::panic_any(983usize);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "partial output",
                    ));
                }
                let n = bytes.len().min(17 - self.written);
                self.written += n;
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        for fast in [false, true] {
            let (props, coder) = block_settings(fast);
            let data = vec![17; (1 << 20) + 53];
            let mut pull = PullCoder::default();
            for panic in [false, true] {
                let mut sink = Fault { written: 0, panic };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    pull.encode_send(&props, coder, &mut data.as_slice(), &mut sink)
                }));
                if panic {
                    assert_eq!(*result.unwrap_err().downcast::<usize>().unwrap(), 983);
                } else {
                    assert_eq!(
                        result.unwrap().unwrap_err().kind(),
                        io::ErrorKind::PermissionDenied
                    );
                }
                assert_eq!(sink.written, 17);
                assert!(pull.kept.is_none());
                let mut output = Vec::new();
                pull.encode_send(&props, coder, &mut data.as_slice(), &mut output)
                    .unwrap();
                assert_eq!(output, reference(&props, coder, &data));
            }
        }
    }

    #[test]
    fn send_pull_blocks_refused_controller_matches_the_inline_fallback() {
        for fast in [false, true] {
            let (props, coder) = block_settings(fast);
            let data = vec![37; (1 << 19) + 71];
            let mut expected = LzmaTurboWriter::inline(Vec::new(), &props, coder).unwrap();
            expected.write_all(&data).unwrap();
            let expected = expected.finish().unwrap();
            let mut pull = PullCoder::default();
            let mut populated = Vec::new();
            pull.encode_send(&props, coder, &mut data.as_slice(), &mut populated)
                .unwrap();
            assert_eq!(populated, reference(&props, coder, &data));
            assert!(pull.kept.is_some());
            let mut input = data.as_slice();
            let mut output = Vec::new();
            pull.encode_send_with_start(&props, coder, &mut input, &mut output, false)
                .unwrap();
            assert_eq!(output, expected);
            assert!(input.is_empty());
            assert!(pull.kept.is_none());
            let mut rebuilt = Vec::new();
            pull.encode_send(&props, coder, &mut data.as_slice(), &mut rebuilt)
                .unwrap();
            assert_eq!(rebuilt, populated);
            assert!(pull.kept.is_some());
        }
    }

    #[test]
    fn send_pull_blocks_keep_source_error_and_caller_panic_precedence() {
        use std::time::Duration;
        struct SourceFault {
            left: usize,
            output_started: Receiver<()>,
            source_failed: Sender<()>,
            panic: bool,
        }
        impl Read for SourceFault {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                if self.left != 0 {
                    let n = out.len().min(self.left);
                    out[..n].fill(37);
                    self.left -= n;
                    return Ok(n);
                }
                // Block the second worker's read until the caller is writing
                // block zero. No timing race or filled-slot-queue assumption.
                self.output_started
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
                self.source_failed.send(()).unwrap();
                if self.panic {
                    std::panic::panic_any(984usize);
                }
                Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "source precedence",
                ))
            }
        }
        struct OutputFault {
            output_started: Sender<()>,
            source_failed: Receiver<()>,
            panic: bool,
        }
        impl Write for OutputFault {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.output_started.send(()).unwrap();
                self.source_failed
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
                if self.panic {
                    std::panic::panic_any(985usize);
                }
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "output precedence",
                ))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (props, coder) = block_settings(false);
        for source_panic in [false, true] {
            for output_panic in [false, true] {
                let (output_started, start) = mpsc::channel();
                let (source_failed, failed) = mpsc::channel();
                let mut source = SourceFault {
                    left: 1 << 17,
                    output_started: start,
                    source_failed,
                    panic: source_panic,
                };
                let mut sink = OutputFault {
                    output_started,
                    source_failed: failed,
                    panic: output_panic,
                };
                let mut pull = PullCoder::default();
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    pull.encode_send(&props, coder, &mut source, &mut sink)
                }));
                if output_panic || source_panic {
                    assert_eq!(
                        *result.unwrap_err().downcast::<usize>().unwrap(),
                        if output_panic { 985 } else { 984 }
                    );
                } else {
                    assert_eq!(
                        result.unwrap().unwrap_err().kind(),
                        io::ErrorKind::Interrupted
                    );
                }
                assert!(pull.kept.is_none());
            }
        }
    }
}
