# Failed experiments

What has been tried in this crate and did not pay: slower, no gain, more
memory than it saved, or a design that measured worse than the one that
replaced it. Read it before starting performance work, and do not retry an
entry without new evidence: a different workload, a different machine class,
or the change the entry says would have to come first. Each entry names its
source, where the full numbers are; `lzma_turbo.rs` is
`src/codec/lzma_turbo.rs`.

A new failed experiment is added here in the same change that records it.
Failed experiments in the LZMA, LZMA2, filter and checksum code itself are
catalogued in lzma-turbo's own `docs/failed-experiments.md`.

## WebAssembly file metadata

In the [Chrome file-name benchmark](benchmarking.md#webassembly-file-names)
against `36ab007`, restarting vector conversion after every non-ASCII
character increased CJK archive creation time by 42–51% across three
workers. Rechecking every overlapping eight-byte window cost more than
it saved. Widening the ASCII prefix once and handing the rest to the
UTF-16 encoder avoids that repeated work. Counting packed flag bytes with
a separate SIMD population-count loop also gave no consistent benefit
over the portable implementation.

## Parallel LZMA2 reader

The feed rules in `docs/design-rules.md` are what is left of most of these.

### Feeding

- **Feeding part of a run.** The decoder's chase took the partly fed run on
  the calling thread: 1.50x slower than a bare parallel decode at two threads
  (15.9 s against 10.6 s), 1.64x at four. Only whole runs are fed now.
  Commit `d205243`, `docs/benchmarking.md`.
- **A gigabyte of read-ahead to hide the chase.** About 2 GB of peak memory.
  Replaced by switching the chase off with about one run per thread. Commit
  `f84f509`, `docs/lzma-turbo-requests.md`.
- **Arming the chase while the decoder is empty.** 1280 of 1536 MiB decoded on
  the calling thread; two of twelve runs reached a worker. `lzma_turbo.rs`.
- **Reading ahead before the first worker starts.** On 1 MiB runs (`7zz -mx1`)
  about 1,000 runs were read first: 4.6 s for 1 GiB at 18 threads, 1.1 s
  after. Commit `7687b0c`.
- **Cutting reads into ration-sized feeds while chasing the first run.** Moved
  1.3 GiB for nothing on a single-run gigabyte. `lzma_turbo.rs`.
- **Feeding up to the memory limit.** Under a 512 MiB limit a four-thread
  decode ran single-threaded, 3.4x slower; `feed_target` replaced it.
  `docs/lzma-turbo-requests.md`.
- **Copying the feed** (a memmove of the unconsumed tail, then a copy into the
  decoder). 5.8 s and 76 cuts on 1.6 GiB of incompressible data at four
  threads, against 2.9 s and 11 cuts with owned pieces.
  `docs/lzma-turbo-requests.md`.
- **Owned pieces without reclaiming them.** 4-50% faster, 8-21% more peak RSS;
  `reclaim_piece` took 1.75 GB to 1.40 GB. Read size (1-8 MiB) made no
  difference on compressible lanes, and 4 MiB was best on the incompressible
  one. `docs/lzma-turbo-requests.md`, commits `c8c9492` and `50bca2f`.
- **Read pieces of 4 MiB, then 1 MiB.** At 4 MiB one piece held four 1 MiB runs
  for every run being decoded; at 1 MiB a mebibyte of overrun stayed parked.
  It is 256 KiB. `MT_INPUT_READ_BYTES` in `lzma_turbo.rs`.
- **Input threads on every parallel decode.** Three threads read a positional
  source ahead, which is worth 5-10% on 128 MiB runs, but on 1,024 runs of
  1 MiB at sixteen threads they took cores from the workers: 2% slower on
  x86-64 and 3% on arm64, and one such thread was 6% slower on both. They
  start at a run of 4 MiB, and not for a lone run, where they gained 0.8% for
  4 MiB more memory. `MT_INPUT_THREADS_RUN_BYTES` in `lzma_turbo.rs`.
- **More input threads.** Against three, six were 2% faster on x86-64 and 1-3%
  slower on arm64, and four 1% faster and up to 1% slower.
- **Input threads reading 512 KiB or 1 MiB at a time.** At 1 MiB, 1% faster than
  256 KiB on x86-64 and level to 1% faster on arm64, for 11 MiB more memory at
  four threads. 512 KiB was no better than 1 MiB for the same memory.
- **2 MiB input pieces on huge pages, not zeroed first.** Read on the
  delivering thread, 1.45-1.48x slower at four threads (9.3 s against 6.4 on
  x86-64), as the pair bound allows for pieces of 256 KiB. Read by three
  threads, 3% faster than 256 KiB pieces on x86-64 and 1% slower on arm64, for
  17 MiB more memory at two and four threads. Huge pages or skipping the
  zeroing alone changed nothing.
- **Input held for one to eight runs beyond the threads.** On 1 MiB runs no
  thread count from four to sixteen was faster on either architecture, and
  each run held is its size in memory.
- **Counting what the input threads hold as the next run's input.** It took the
  room of a run pair, so that two threads decoded with one until the first run
  was out: 13.0 s against 10.5 on arm64. It is charged to the budget alone,
  in `room_for_a_run`.
- **Input threads under any memory limit that held their pieces.** A limit of
  just over four run pairs lost the last one to them: 9.97 s against 6.87 at
  four threads on x86-64. A limit must hold a pair of the longest run for
  every thread and 8 MiB beside. `limit_holds_input_threads`.
- **Starting the runs already fed before feeding more.** Draining once at the
  head of each delivery, so that no idle worker waits for the feed or the copy
  out, with and without extra runs held: no difference on 1 MiB runs at eight or
  sixteen threads, on either architecture.

### Refusals and draining

- **Waiting for a worker after a refused feed.** The delivering thread slept
  with the workers idle: 3 GB at eight threads in 40 s against 17 s. It
  returns and drains instead. Commit `7c31253`.
- **Dropping read-ahead on a refusal, or waiting for room.** Both cost more than
  the copy they avoided. `docs/lzma-turbo-requests.md`.
- **Calling drain in a loop instead of waiting.** About 15 million drains over
  828 MiB at four threads; `wait_for_worker` cut CPU by 20-25%.
  `docs/lzma-turbo-requests.md`.
- **Unbounded drain with a spill copy.** 0.7 s of a 4.8 s decode; `drain_upto`
  took it to 4.59 s. `lzma_turbo.rs`, `docs/benchmarking.md`.
- **Leaving a run undeclared after a refused piece.** At four threads on
  128 MiB runs, three of four runs were out, at twice 7-Zip's time. The page
  declare took 2 GiB at four threads from 17.3 s to 9.0 s. Commit `a493534`.
- **Holding a run's input queued until its end was read.** 130 MiB queued at
  peak on 128 MiB runs. `lzma_turbo.rs`.

### Read-ahead and memory budgets

- **Counting read-ahead by the decoder's pending runs.** At eight threads on
  1 MiB runs, 60 runs were held while 4 were counted, and RSS was 3x 7zz's.
  `lzma_turbo.rs`.
- **Counting read-ahead by held bytes instead of waiting runs.** It stops the
  feed while the decode is busy and hands the run to the chase.
  `lzma_turbo.rs` (reasoned, not measured).
- **A read-ahead floor beyond the budget.** At eight threads under 1 GiB, three
  runs fit where six were affordable. `lzma_turbo.rs`.
- **Giving the decoder only the threads a memory limit has run pairs for.** On
  128 MiB runs under 850 MiB to 3 GiB at four to sixteen threads, up to 13%
  less peak memory but no faster on arm64, and 0.6% slower at sixteen threads
  on x86-64.
- **Charging each thread for its read-ahead in `affordable_threads`.** It
  affords fewer threads for more time than the memory saves. `lzma_turbo.rs`
  (reasoned, not measured).
- **A gate charging `held + packed + unpacked`.** It charged a parked 128 MiB
  buffer twice and lost the second thread at two threads. `lzma_turbo.rs`.
- **The first-wave reservation, missing and over-applied.** Without it, 2 GiB
  of 128 MiB runs at four threads lost 3 s of 17 s to late starts; reserved
  again after the first scan, it lost a thread for good. `lzma_turbo.rs`.
- **Small-run read sizes and backlog on large runs.** On 128 MiB runs they cost
  a sixth of the wall time at four threads; they apply to runs of 4 MiB or
  less now. Commit `1e9499d`.
- **A fixed 512 MiB per thread with 128 MiB of read-ahead.** The decoder fills
  whatever ceiling it is given. `lzma_turbo.rs`.
- **Adaptive decode with no limit.** It never widened past two threads: 17.3 s
  with 443 MB, against 4.6 s at nine threads after the fix. `CHANGELOG.md`.
- **Adaptive decode starting inline on the calling thread.** 4.45 s, 2.46 s
  after the fix. `CHANGELOG.md`.

### Where the parallel path loses

- **More than two threads on stored (incompressible) runs.** 1.5 GiB was no
  faster at eight threads than at two and held 3 GB against 0.75 GB. Narrowing
  the threads without also cutting read-ahead still left 3 GB resident.
  Commit `17681d2`.
- **Detecting incompressible streams by a 90% ratio.** It caught media at
  ordinary levels and held them to two threads, five times slower than 7-Zip.
  The test is chunk kinds now, with a 1/64 LZMA share: `-mx5` at 18 threads
  went from 17.0 s to 4.0 s. Commits `17681d2` and `f7f134c`.
- **One 1 MiB run in parallel.** 4.5% slower on x86; parallel decoding first
  wins at the second run. Commit `19cc127`.
- **Blocks under 1 MiB in parallel.** 512 blocks of 16 KiB took 0.24 s and
  27k context switches, against 0.14 s and 1.1k on one thread. `CHANGELOG.md`.
- **Buffering a whole single-run stream (`7zz -mmt=1`) for one worker.**
  897 MiB in 23.3 s and 4.1 GiB, against 21.2 s and 376 MiB. Commit `d205243`.
- **A stream with no run boundaries** (`st.7z`). The parallel path is about 6%
  behind one thread. `docs/benchmarking.md`.

## Stored and AES folders

- **A stage thread when the sink does nothing.** A stored folder is 5-9% slower
  from two threads. Kept on: no thread or size gate can tell that sink from one
  that writes, and with one that writes it is 29% faster. That was one
  reading thread; the span workers that replaced it are faster into both.
  `docs/benchmarking.md`.
- **Stage threads for folders under `FOLDER_STAGE_BYTES` (8 MiB).** The threads
  cost more than the overlap gains. `src/reader.rs`.
- **AES over parallel LZMA2 with the cipher on its own thread.** A wash; it stays
  sequential. Commit `d7b008c`, `src/pipeline.rs`. Over long runs the input
  threads decrypt what they read instead, which is a gain.
- **Reading and decrypting under parallel LZMA2 on the stored folders' span
  workers.** `aes_mx1.7z`, medians of 7. Two workers gained 0.7% at two to
  eight threads on Graviton4 and 0.4%, 0.4% and 1.9% on Xeon 8488C, and lost
  0.8% and 1.5% at sixteen, for 1.1-1.4 MiB more. One worker lost 4% at
  sixteen on both; four were level there, for 2.1-2.4 MiB. The LZMA2 workers
  are the bound: the cipher is under 1% of the CPU time.
- **A bottom coder on its own thread reading the pack stream through its own
  cursor.** The file reads move onto the slowest stage: BZip2 over LZMA was
  0.4% slower at 4 to 16 threads on x86-64, and Deflate under BCJ lost 1% on
  x86-64 and arm64. The calling thread still feeds it. `src/reader.rs`.
- **`Pipeline::reserve`/`start` for AES over COPY.** It would change every AES
  chain at two threads, and a 256 KiB pipe chunk is a quarter of the best span.
  Commit `78f5836` (reasoned, not measured).
- **Reading AES ciphertext in 512 B pieces.** 0.862 s against 0.282 s, and it
  made AWS-LC look slower than RustCrypto. `docs/benchmarking.md`.
- **Sizing stored buffers to the folder, as a speed fix.** No change on 4,096
  small members at one or eight threads; kept as a memory fix only. Commit
  `c4fd4bb`.
- **Waking the span workers for every span handed back.** With eight workers
  and a sink that digests, a stored folder took 0.179 s on Xeon 8488C against
  0.145 s with one reading thread: the wake-ups cost the caller more than the
  bytes. The caller wakes one worker, and only when few buffers are in use.
  `src/reader/store_overlap.rs`.
- **More than eight span workers.** Twelve and sixteen were 5-10% faster into a
  sink that does nothing, for 35-65% more CPU time.
  `src/reader/store_overlap.rs`.
- **Spans of 512 KiB, or 256 KiB above four workers.** No faster beyond spread
  at eight workers, and 2 MiB (256 KiB) to 6 MiB (512 KiB) more memory.
- **A new buffer whenever a span worker's own is not back.** Instead of taking
  any free one: 114 stored AES folders of 9 MiB at eight threads took 0.119 s
  against 0.111 s on Xeon 8488C. A worker takes its own when it is there.
  `src/reader/store_overlap.rs`.
- **Three spans a worker instead of two, at four and eight workers.** At most
  8% faster (AES at four) and mostly level, for 1 MiB more. Two and three
  workers do have more, nine spans: with five, two AES workers on Xeon 8488C
  ran out of buffers and idled, 0.171 s against 0.154 s.
- **One worker reading at a time, the others checksumming or decrypting.** At
  eight threads on Xeon 8488C a stored folder took 0.291 s against 0.025 s with
  each worker reading its own span: the copy out of the page cache is most of
  its time.

## Folder delivery and extraction

- **Handing decoded pieces to the callback to keep**
  (`for_each_entries_unordered_owned`, and `take_rest` on an entry), so that a
  consumer need not copy them. Instructions retired against copying, in the
  same binary, interleaved on a loaded machine. Unordered at 1, 4 and 8
  threads: `tree_nonsolid` and `tree_solid` 1.000x, `store_multi` 1.07x, 0.91x
  and 1.09x, `aes_store_multi` 1.03x, 0.95x and 0.94x. `mt.7z`, unordered and
  by folder: 0.997x at one thread for 1.09-1.12x the peak memory, 1.000x at
  four. `mixed` and `mixed_aes` by folder: 1.000x, for 1.34x the peak memory at
  one thread. The copy is too small a share of the decode, and the folder route
  holds more. Not shipped; the pieces come from `FolderWorker` in
  `src/reader.rs`.
- **Skipping the seek before a BCJ2 pack-stream read when the source is already
  there.** It would save at most about 16 `lseek` calls per MiB, and would
  break a caller that shares the file offset through `&File` or `try_clone`:
  the reader cannot see the offset move. `SharedBoundedReader` in
  `src/reader.rs` (reasoned, not measured).
- **A kernel file-to-file copy for stored members.** `std` specialises
  `io::copy` for it on Linux only, the CRC still needs every byte in user
  space, and the member would be on disk before its checksum is known.
  `src/util/decompress.rs` (reasoned, not measured).
- **Reusing whole 1 MiB pieces across the folders a worker decodes**, instead
  of allocating and zeroing one for each piece. Instructions retired,
  interleaved on a loaded machine, at 4 and 8 threads: `store_multi` unordered
  0.986x and 0.984x, ordered 1.003x and 0.981x; `tree_nonsolid`, `mt.7z` and
  `aes_store_multi` 1.000x on both walks. A reused piece also hands a
  caller's `ReadAt` a buffer holding another member's bytes, where a fresh one
  holds zeros. `FolderWorker::decode` in `src/reader.rs`.
- **Queueing a small folder's messages in one batch on the unordered walk**, so
  a worker takes the queue lock once per folder. Instructions retired at 1, 4
  and 8 threads: `tree_nonsolid` 1.000x, 0.997x and 0.996x, `mixed` 1.000x,
  0.997x and 0.998x, `store_multi` 0.993x, 0.840x and 0.899x. It pays only for
  many small stored folders, and a small folder's `Begin` would reach the
  callback when the folder is done rather than when it starts. `src/ordered.rs`.
- **Filtering a BCJ read in the caller's buffer** when it holds 64 KiB or more,
  in place of the reader's own buffer and a copy. Draining `bcj_x86.7z` and
  `bcj_arm64.7z` through `Read::read` into a 1 MiB buffer, interleaved on a
  loaded machine: 0.997x instructions at one and four threads, and cycles
  within what the unchanged `delta.7z` row moved (0.986x to 1.012x). The walks
  that take the decoder's own output never reached it. `BcjReader::read` in
  `src/codec/filter/bcj.rs`.

## CRC

- **Checksumming on another thread for pipelined chains.** It would cost a pipe
  and a copy, more than the checksum. `src/reader.rs` (reasoned, not measured).

## Encoder and writer

- **The SDK's 273 fast bytes for the header.** Shipped in 0.27.1 and reverted:
  6-7x slower header encode (224 ms against 37 ms at 8,192 members). 64 and 128
  fast bytes, and 273 at depth 8, were also slower. It is 32, at a 0.008-0.13%
  size cost. `src/encoder.rs` (`SetHeaderMethod`), commit `96ad27e`.
- **Coding the BCJ2 call and jump streams inline beside parallel LZMA2.** It
  gave up the measured 1.07-1.11x; their own threads were restored. Commit
  `3397cf9`.
- **A three-chunk input bridge.** It saved memory and cost about 8% wall on Zen 4
  T4 zeros. `docs/input-buffer-perf.md`.
- **Holding the whole input on the thread-less writer path.** 395 MB and
  1382 MB, against 67 MB. `CHANGELOG.md`.
- **A full dictionary or the MT coder for every folder.** 512 folders of 16 KiB
  took 0.70 s and 101 MB, against 0.50 s and 8.5 MB. `CHANGELOG.md`.
- **Leaving non-LZMA compressors uncounted on folder workers.** Up to 12.7 cores
  busy at threads=8. Commit `d278180`.
- **An AES key cache that did not survive clones.** 21.7 s against 450.7 ms for
  2,049 folders. Commit `fb65b2d`.
- **Rounding a small folder's encoder window up, or keeping its read-ahead
  buffer, to stop glibc heap growth.** Non-solid level 5, 8,192 files of up to
  57 KB, output unchanged. Rounding to a power of two, and reusing the buffer,
  each did nothing. A 1 MiB floor plus reuse took peak RSS at 16 threads from
  62.9 to 54.1 MB (arm64) and 64.2 to 57.6 MB (x86-64), but saved nothing at 4
  or 8 threads. Much of the peak is the allocator's: with
  `GLIBC_TUNABLES=glibc.malloc.mmap_threshold=524288` the unchanged writer
  peaks at 44.5 MB instead of 64.4 (arm64) and 47.6 instead of 65.1 (x86-64),
  in the same time. `src/writer.rs`.

## I/O sizes

Byte-at-a-time and tiny-block paths, all fixed; do not bring them back. PPMd
byte reads (12.5 s, 5.8 s after), PPMd byte writes (37.3 s, 5.1 s after), the
AES encoder at 16 B blocks (5.4 s, 4.5 s after), and BCJ at 4 KiB reads (1,033
reads, 69 after). `CHANGELOG.md`.

- **A 32 KiB or 128 KiB buffer in the BCJ reader.** Neither changed the user
  cycles of a one-thread decode of the x86 and arm64 filter fixtures against
  64 KiB, on x86-64. `FILTER_BUF_SIZE` in `src/codec/filter/bcj.rs`.

## Bench harness and measurement

- **Byte-at-a-time CRC-32 in the sink.** A quarter of the measured time; it made
  the fork look 30% slower. `tools/decode-bench/src/main.rs`, commit `0ec0680`.
- **A single-accumulator digest.** About 0.2 s per GiB; four lanes are used.
  `tools/decode-bench/src/main.rs`.
- **Driving sevenz-rust2 through a bare `File`, then a 1 MiB `BufReader`.** A
  system call per compressed byte, then `BufReader::seek` dropping its buffer
  (bcj2 at one thread went from 2.3 s to 58.6 s). A windowed cache replaced
  both. Commits `5cdcbea` and `b1b5678`.
- **RSS from cgroup `memory.peak` or Linux `ru_maxrss`.** The first counts page
  cache and needs a delegated cgroup; the second is floored at the harness's
  own high-water mark. VmHWM through ptrace is used. Commits `91e2b94` and
  `16423b8`.
- **Untimed checks between measured variants.** They biased the runs. Commit
  `b9b8314`.
- **Memory-budget rows at thread counts weaver never uses.** They read
  0.22-0.43x by construction; matched pairs replaced them. Commit `e809ddc`.
- **`rsync -a` of the source.** It kept the mtimes, Cargo skipped the rebuild,
  and the "after" run measured the old binary. `docs/benchmarking.md`.
- **A 7zz reference with a different dictionary** (32 MiB). Not acceptance
  evidence. `docs/input-buffer-perf.md`.
- **Optimising the crate, or its native dependencies, in test builds.** The
  crate saved 17 s of test time for 52 s of compile; the dependency overrides
  saved nothing beyond noise. Commit `36cebc8`.
