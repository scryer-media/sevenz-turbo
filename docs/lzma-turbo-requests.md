# API requests to `lzma-turbo`

This fork consumes [`lzma-turbo`](https://github.com/scryer-media/lzma-turbo) and
does not modify it. Where a different signature there would let this crate do
something it currently cannot, the request is written here, with the exact
shape that is wanted and what it is for, so the two crates can move
independently. Nothing in this file is a commitment by that crate.

Anything listed here is worked around locally in the meantime, and the
work-around is named per item.

## What has landed

### The parallel LZMA2 decoder — landed, and this fork is on it

The request that mattered. `lzma-turbo` now has two multi-threaded drivers, and
this crate uses the second one:

```rust
pub struct Lzma2MtOptions { pub threads: usize, pub memory_limit: u64 }

// The faithful port of 7-Zip's Lzma2DecMt.c over MtDec.c: pull from a Read,
// own the threads for the whole call.
impl Lzma2ParallelDecoder {
    pub fn new(dict_prop: u8, options: &Lzma2MtOptions) -> Result<Self, Error>;
    pub fn decode<R: Read + Send, W: Write + Send>(self, input: R, out: W) -> io::Result<u64>;
}
pub struct Lzma2ParallelReader<R: Read + Send + 'static>; // its Read adapter

// Fed input, polled output, mode switched mid-stream.
impl Lzma2AdaptiveDecoder {
    pub fn new(dict_prop: u8, options: &Lzma2MtOptions) -> Result<Self, Error>;
    pub fn set_threads(&mut self, threads: usize);
    pub fn feed(&mut self, data: &[u8]) -> Result<usize, Error>;
    pub fn end_of_input(&mut self);
    pub fn drain<F: FnMut(u64, &[u8])>(&mut self, sink: F) -> Result<DrainStatus, Error>;
    pub fn pending_runs(&self) -> usize;
    pub fn backlog(&self) -> impl ExactSizeIterator<Item = &Lzma2Run>;
    pub fn runs_claimed(&self) -> u64;
    pub fn in_flight_bytes(&self) -> u64;
    pub fn spawned_threads(&self) -> usize;
    pub fn cancel(&mut self);
}
```

Every constraint this file used to list is met by it:

| asked for | how it is met |
| --- | --- |
| in-order output | `drain` delivers `(offset, bytes)` in order by default |
| memory limit enforced before allocation | `Lzma2MtOptions::memory_limit`; dispatch and `feed` are both refused rather than exceeding it |
| cancellation | `cancel()` stops the workers and joins them before returning |
| lossless mode switch at run boundaries | `set_threads(n)`, applied at the next boundary; `1` decodes inline |
| a public run index | `Lzma2RunScanner`, and `pending_runs`/`backlog`/`runs_claimed` on the decoder |
| lazy workers | none are spawned until a run is actually dispatched |
| partial-run single-threaded decode | the chase decoder decodes a run whose tail has not arrived |

**Why this crate uses the adaptive driver and not the ring.** The ring's `Read`
adapter spawns it behind a thread and so requires `Read + Send + 'static`; a 7z
coder's input is a bounded view of the caller's archive source, which is
neither. The adaptive decoder borrows nothing — the work it hands to threads is
owned copies of complete runs — and it is the only one of the two that can
change its thread count mid-stream, which is what a consumer chasing a download
needs. Both find runs with the same scanner and decode them with the same
decoder, so the bytes are identical. See `src/codec/lzma_turbo.rs`.

### AES-256-CBC and the 7z key derivation — withdrawn

This file used to ask for an AES *encryptor* and for the 7z key derivation on a
caller-chosen backend. `lzma-turbo` has since removed AES and that derivation
altogether, deliberately: 7z cryptography is this crate's job, and that crate is
LZMA, LZMA2 and the xz container. Both requests are therefore withdrawn, not
outstanding.

What this crate does instead, in `src/crypto_backend.rs`: AES-256-CBC is
written here and follows the same backend feature SHA-256 does —
`aws_lc_rs::cipher::DecryptingKey::cbc` (AWS-LC's unpadded CBC mode) by
default, RustCrypto's `aes`/`cbc` under `native-crypto` (`aes-wasm-turbo` on
`wasm32` with `simd128`) — while SHA-256 comes from `lzma_turbo::crypto::awslc`
or `lzma_turbo::crypto::rustcrypto`. Neither lane needs a streaming CBC API:
each chunk is decrypted with the current IV and its last ciphertext block
becomes the next chunk's. The 7z derivation runs over a local `Sha256Like`
trait, and the cipher over an `Aes256CbcLike` one, which is what makes the
cross-backend differential tests possible.

### Worker-side checksums — landed, and this fork folds them

**The rule this serves:** no CRC-32 is computed in a serialised section of the
multi-threaded path. Checksumming is O(bytes), and the in-order section is the
one place where the core count does not help, so a checksum taken there is a
tax that grows with the archive.

`src/crc.rs` and `src/mt/checksum.rs`, with
the plan wired into the **adaptive** decoder — which is the one a 7z coder can
use:

```rust
pub fn crc32_combine(crc_a: u32, crc_b: u32, len_b: u64) -> u32;
pub fn crc64_xz_combine(crc_a: u64, crc_b: u64, len_b: u64) -> u64;
pub struct CrcFolder<W: Foldable>;            // push (offset, len, crc), ask for a range

pub enum Checksum { None, Crc32, Crc64Xz, Sha256 }
pub struct Segment { pub offset: u64, pub len: u64, pub check: SegmentCheck }
pub struct BlockChecks { pub unpacked_offset: u64, pub len: u64, pub digest: Option<[u8; 32]>, pub segments: Vec<Segment> }
pub struct ChecksumPlan { /* Checksum + split points */ }
impl ChecksumPlan {
    pub fn new(kind: Checksum) -> Self;
    pub fn with_split_points<I: IntoIterator<Item = u64>>(self, points: I) -> Self;
}

impl Lzma2AdaptiveDecoder {
    pub fn set_checksum(&mut self, plan: &ChecksumPlan);
    pub fn take_checks(&mut self) -> Vec<BlockChecks>;
}
```

What this crate does with it, in `BlockDecoder::for_each_entries`: the block's
file boundaries — the cumulative sub-stream sizes — go in as split points, the
segments that come back out of `take_checks` are pushed into a `CrcFolder`
shared through `Lzma2Control`, and each file's CRC-32 is
`CrcFolder::range(offset, len)`. The verifying reader is then not built at all,
neither per file nor per block, so the thread delivering the bytes does no
checksumming. `crc32_combine` and `CrcFolder` are re-exported from this crate
rather than reimplemented.

Two blocks keep the streaming checksum, and both are inherent rather than
pending:

- a block whose LZMA2 output passes through a filter (BCJ, delta, BCJ2) — the
  workers' bytes are not the file's bytes, and the filter itself runs on the
  consuming thread;
- a block decoded single-threaded, where the consuming thread *is* the
  decoding thread and there is no serialised section to keep clear.

### A drain that stops when the caller's buffer is full — landed, and this fork is on it

`Lzma2AdaptiveDecoder::drain_upto(limit, sink)` (lzma-turbo 0.3.0) hands the
sink no more than `limit` bytes and keeps the rest of the block for the next
call. The parallel reader here asks for exactly what the caller's buffer
holds, so a block out of the parallel path — a whole run, 128 MiB for an
archive written by `7zz -mmt=on` — is no longer decoded into a spill buffer
and copied out of it again. On x86 at eight threads that took a gigabyte from
4.82 s to 4.59 s; the spill path stays in the reader as a safety net that is
never taken.

### Input the decoder takes ownership of — landed, and this fork is on it

```rust
impl Lzma2AdaptiveDecoder {
    pub fn feed_owned(&mut self, seg: Vec<u8>) -> Result<Option<Vec<u8>>, Error>;
    pub fn feed_shared(&mut self, seg: &Arc<Vec<u8>>, range: Range<usize>)
        -> Result<Option<Range<usize>>, Error>;
}
```

`feed` copies what it is given into the decoder's own buffer, so a reader that
held the packed stream in one buffer paid for every byte twice: once copying
the unconsumed tail down over itself to make room for the next read, and again
feeding it. The first cost grows with how much is held, so on a stream that is
refused often it grows with the square of it.

Both new entry points take the bytes as they are. The reader keeps its reads as
the pieces they arrived in, queues them in order, and hands a piece over whole
and by value; the decoder holds that allocation until the cursor and every
worker are past it. The only copy left on the input path is the cut that ends a
piece at a run boundary, which happens at most once per read whatever the
stream's length: on a 1.6 GiB incompressible archive at four threads the cuts
went from 76 to 11 and the decode from 5.8 s to 2.9 s, with half the minor
faults.

A whole piece is taken or refused, never split, so that the path that accepts
never copies. **What the reader owes in return** is to treat a refusal as the
budget being spent for now rather than for good: the piece stays at the front
of its queue, the caller drains, and the same piece is the first thing offered
on the way back in. Dropping the read-ahead on a refusal, or waiting for the
room instead of returning, both cost more than the copy did.

### A chase decoder that stands aside while a worker is free — landed, and this fork is on it

`Lzma2AdaptiveDecoder::set_chase(false)` (lzma-turbo 0.3.0) makes the
decoder wait for a worker instead of decoding the run at its cursor on the
calling thread when that run's chunk header has not arrived. That was the
request: for a stream already on disk, chasing happened once per batch of fed
bytes and cost, at two threads, as long as the two workers spent on the other
two runs. The work-around was to hide it rather than to stop it — walk the
chunk headers here (`Lzma2RunScanner`), feed only whole runs, and make the
batch large enough that the one run the chase took was overlapped by several
rounds of worker work. That took a gigabyte of read-ahead, and about two of
peak memory to hold it.

The reader now switches chasing off for that path instead, and reads ahead
about a run per thread. It switches it back on for the three cases where the
front of a run is handed over deliberately and nothing else would decode it: a
stream written as a single run, a run longer than the reader will hold, and a
stream whose headers the reader could not walk.

**What the reader owes in return.** A decoder that is not chasing waits for
input rather than decoding what it has, so everywhere the reader decides it is
far enough ahead it must first have fed up to the end of a run: stopping part
way through one leaves a decoder waiting for a reader that has stopped. That
is `Lzma2MtReader::fed_at_boundary`, and the tests in `src/codec/lzma_turbo.rs`
that decode a stream to its end — one run, many runs, truncated, arriving a
few bytes at a time — are what would catch losing it.

### Somewhere to wait for a worker — landed, and this fork is on it

```rust
impl Lzma2AdaptiveDecoder {
    /// Blocks until a worker hands back a finished run, and takes it in.
    /// Returns false at once when no run is outstanding.
    pub fn wait_for_worker(&mut self) -> bool
}
```

`drain` hands control back as soon as it cannot go on without more input, even
with workers still decoding, so that the caller can feed the next run rather
than wait for the last one. A caller whose read-ahead is already satisfied has
nothing to feed and nothing else to do, and without somewhere to wait it called
drain again, and again, for as long as the workers took: fifteen million drains
over one 828 MiB archive at four threads, which is a core the workers are not
getting. With the wait it is about three thousand, and the decode costs 20-25%
less CPU.

`wait_for_worker` (lzma-turbo 0.5.0) is what the reader waits on when it is
owed bytes, has nothing left to feed and nothing to drain. Where it must *not*
be called is anywhere the reader could instead deliver: waiting is the one
thread that hands output to the caller going to sleep, and a wait on every
refused feed cost a three-gigabyte decode at eight threads seventeen seconds
against forty, with the workers idle for most of the difference. The rule this
reader keeps is that it waits only once it has established there is nothing
else it can do at all.

### A parked allocation the reader can refill into — landed, and this fork refills into it

```rust
impl Lzma2AdaptiveDecoder {
    /// Hands back an owned piece the decode has finished with, cleared and
    /// with its capacity intact, or `None` when it is holding none.
    pub fn reclaim_piece(&mut self) -> Option<Vec<u8>>;
}
```

Feeding by value means the reader gives an allocation away on every read and
asks the allocator for another one. Nothing is copied, which is the point, but
the pieces are large and the decode frees them at the far end, so the process
kept the high-water mark of everything in flight: measured against the same
reader feeding by copy, wall time fell 4-50% and minor faults 25-75% on every
lane, while peak resident memory rose 8-21%. The refill now starts from
whatever piece is handed back, and on an incompressible archive at four threads
that took peak resident memory from 1.75 GB to 1.40 GB for the same wall time.

### What a run's chunks are, by kind — landed, and this fork is on it

`Lzma2Run::chunks` (`Lzma2RunChunks`, lzma-turbo 0.7.0) reports, from the
chunk headers alone, how much of a run's output comes from stored chunks and
how much from LZMA-coded ones. Before it, the reader could only tell an
incompressible stream — a run that is nearly all stored chunks, which a
worker thread decodes as fast as it copies — by its packed-to-unpacked
ratio, which an archive written at `-mx1` over already-compressed media
defeats. `RunShape` in `src/codec/lzma_turbo.rs` now reads the LZMA-coded
share straight off the run and holds a stored run to one thread.

## Outstanding

### Per-run checksum records counted against the limit

`Lzma2AdaptiveDecoder` keeps a `BlockChecks`, with a `Vec<Segment>` of its
own, for every run that has landed since the last `take_checks`. Each is a
hundred-odd bytes, a run can be four packed bytes, and `in_flight_bytes`
counts none of it. What is wanted is either that the records are counted, or
that the checksums of adjacent runs are combined as they land except at the
split points, which `crc32_combine` already allows.

**Work-around until then.** `Lzma2MtReader` hands over at most 4,096 runs a
feed and takes the checks after every drain, then combines them itself
(`FoldedChecks` in `src/codec/lzma_turbo.rs`).

### A limit the decoder holds to, or an account of what it does not — outstanding

A caller limit is enforced against `in_flight_bytes`, and two things sit
outside it:

* a run inside a worker is counted while the worker holds it *and* while the
  input it was copied from is still in the buffer, so every run out costs its
  packed bytes twice until it lands; and
* the streaming path decodes what it is holding whether or not there is room
  for the output, which is up to one run of it.

Neither grows with the archive, so a limit still bounds the decode; but a
caller that says 512 MiB is handed rather more than 512 MiB, and cannot be told
how much more without knowing the stream's run size. What is wanted is either
an `in_flight_bytes` that counts everything held, or a documented bound on what
it leaves out.

**Work-around until then.** `Lzma2MtReader` feeds against the same count, so it
inherits the same gap; the stall tests in `src/codec/lzma_turbo.rs` assert the
bound that does hold, which is the limit plus those two terms.

### Workers that read their own run from a positional source — outstanding

`Lzma2AdaptiveDecoder` is fed a run's packed bytes before it can hand the run
to a worker, and holds them until the worker is done. A thread therefore costs
a run's packed and unpacked bytes together: about 240 MiB on a stream whose
128 MiB runs pack to 112 MiB, and 256 MiB where they barely shrink. Where the
packed stream can be read at an offset, a worker needs only the piece it is
decoding. That is about 130 MiB a thread for either stream, so 512 MiB would
hold three such runs instead of two, and 1 GiB seven instead of four. These
are sums of the buffers, not measurements.

`Lzma2ParallelDecoder::decode_at` already has its workers read their own runs,
but each loads its run whole, the output goes to a `Write` in order, and the
adaptive decoder's thread ceiling, limit and hand-over are not there. What is
wanted is the adaptive decoder over a source instead of over what it is fed:

```rust
impl Lzma2AdaptiveDecoder {
    /// Hands over a run by where it is. A worker reads it from `source` in
    /// pieces of `piece` bytes, two at most held at once, and the limit
    /// counts those and the run's output.
    pub fn feed_run_at(&mut self, source: &Arc<dyn ReadAt + Send + Sync>, offset: u64,
        run: Lzma2Run, piece: usize) -> Result<bool, Error>;
}
```

`false` is a run refused for want of room, as a piece is now. A read that
fails comes back located, like a run that does not decode, with the
`io::Error` kept. This crate finds the runs by reading the chunk headers at
their offsets, and its source decrypts by offset, so an encrypted stream needs
nothing more.

**Work-around until then.** None: `Lzma2MtReader` reads every run into pieces
and the decoder holds them. A limit decides how many runs are out.

### A mapped output block handed over by ownership — outstanding

On macOS arm64 the block-parallel LZMA2 encoder keeps a finished block over
8 MiB in mapped memory when the sink takes streamed blocks, and gives it to
`SeqOutStream::write` in slices of about 64 KiB. This crate's sink is a bridge
to the thread that owns the output, so it copies each slice into a queue
message, and the writer then copies the message into its 256 KiB output buffer:
two copies of every packed byte. On other targets, and for smaller blocks,
`write_buffer` hands over the block's own `Vec` and neither copy is made.

What is wanted is the same hand-over for a mapped block:

```rust
/// A finished block in the encoder's own storage. Dropping it gives the
/// storage back to the slot it came from.
pub struct EncodedBlock { /* private */ }
impl AsRef<[u8]> for EncodedBlock;
// Send, and owning its storage: the sink may drop it on another thread.

pub trait SeqOutStream {
    /// Writes a finished block. The default passes it to `write` in slices,
    /// as now.
    fn write_block(&mut self, block: EncodedBlock) -> Result<(), Error>;
}
```

The slot waits for its storage before it codes another block, as it waits for
`write_buffer` to return, so no more blocks are held than now. The bridge would
queue the block itself, and the writer would pass it to the output in one
write, which goes around the output buffer.

**Work-around until then.** `ChannelSink::write` in
`src/codec/lzma_turbo/writer.rs` copies each slice into a recycled buffer.

### Room to dispatch is the caller's to leave — noted, no change asked for

A run is dispatched only if what is held *plus that run* fits under the limit,
so a reader that feeds right up to a limit leaves no room to hand anybody the
run it has just fed, and with no worker out the decoder takes it back and
streams it on the calling thread. A 512 MiB limit turned a four-thread decode
into a single-threaded one and cost 3.4x before `feed_target` here started
leaving a run's worth of the limit unspent. It is written down because it is
not discoverable from the signatures: a limit is not all of itself to spend.


### Decoder memory handed from one folder's reader to the next — outstanding

An archive of small files that is not solid has a folder per file, and each
folder is a new `Lzma2Reader` (or `LzmaReader`). Building one allocates and
zeroes three buffers, whatever the folder's size: 64 KiB of input buffer, the
28,544 byte probability table LZMA2 sizes for `lc + lp = 4`, and the
dictionary. This crate already lowers the dictionary property to what the
folder unpacks to, so the dictionary is not the declared one; for a 33 KiB
file it is 48 KiB, and the three together are about 140 KiB allocated, zeroed
and freed per file. `Lzma2Decoder::reset` keeps its buffers, but the readers
give no way to reach it, or to take back a decoder or an input buffer. What is
wanted is a value that holds the three and passes between readers:

```rust
#[derive(Default)]
pub struct ReaderMemory { /* dictionary, probability table, input buffer */ }
impl ReaderMemory {
    pub fn capacity_bytes(&self) -> u64;
}

impl<R: Read> Lzma2Reader<R> {
    pub fn with_memory(inner: R, dict_prop: u8, memory_limit: u64, memory: ReaderMemory)
        -> io::Result<Self>;
    pub fn into_memory(self) -> ReaderMemory;
}
// And the same pair on `LzmaReader`, which takes `props` and the length.
```

`memory_limit` has to be held against the capacities kept, not the lengths the
new stream needs: a buffer that would pass it is freed, and one too short is
replaced. The bytes a dictionary held for the stream before must stay out of
reach, as they are for a lent window, whose contents may be anything.

**Work-around until then.** None: every folder builds its decoder afresh. Only
the dictionary is held down, by the property this crate passes.

### A run index over a stream this crate has not started decoding

`Lzma2RunScanner` is public and answers this, but it has to be fed the bytes.
A consumer deciding *whether* to widen before it commits to a decode would
rather ask about a packed range it can seek to:

```rust
pub fn run_boundaries<R: Read + Seek>(source: R, dict_prop: u8) -> io::Result<Vec<Lzma2Run>>;
```

**Work-around until then.** The decoder reports its own backlog as it goes
(`Lzma2Progress::pending_runs`), which is enough for an adaptive caller: it
widens on a backlog it can already see rather than on a prediction.
