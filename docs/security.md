# Reading a hostile archive

This crate is pointed at archives that arrive from strangers. A 7z header is a
sequence of attacker-chosen numbers, and a reader that believes them will
allocate what they say, walk what they say, and read where they say. This
document is the model that says it does not: what is assumed, what is bounded,
by what, and what happens when a bound is hit.

## Threat model

**The attacker controls the whole file.** Every byte, every count, every size,
every offset, every name, and the relationships between them. They may be
mutually inconsistent, and the file may stop anywhere.

**What they are trying to do**, in the order the code meets them:

1. **Exhaust memory** by declaring a large number where an allocation is sized
   by one — a count of files, a dictionary size, an unpacked header size.
2. **Exhaust CPU** by declaring work: a key-derivation factor of 2^62, a coder
   graph that is walked quadratically, a decode that never terminates.
3. **Panic the process** by making an index, a slice, or an arithmetic
   operation go out of range — a denial of service in any consumer that is not
   catching unwinds, and in a `panic=abort` build, the whole process.
4. **Read outside the file**, by pointing a pack stream at an offset that is
   not in it.
5. **Write outside the extraction directory**, by naming an entry `../..`, an
   absolute path, a drive, or a symlink target.
6. **Bomb the consumer's disk**, by packing a terabyte of zeroes into a
   kilobyte.

**What is out of scope.** Cryptographic attacks on AES-256 or on 7z's key
derivation; a consumer that extracts to a directory it should not have; the
correctness of a `lzma-turbo` decode, which is that crate's contract; and
side-channels. A password is assumed to be the caller's to give.

**The invariant.** *No allocation and no unit of work is sized by a
header-declared number without a bound checked first.* The bound is one of two
things, and usually both:

- **the bytes actually present.** Everything a header describes costs at least
  one byte to describe, so no count can exceed the header's own length. This
  bound needs no caller and is always in force.
- **an [`ArchiveLimits`] field.** The byte bound alone is not enough, because
  it amplifies: one byte of count can reserve a hundred bytes of `Vec`, so a
  64 MiB header could still ask for gigabytes.

## The limits

Every field of `ArchiveLimits` is listed here with its default, the attack it
closes, and what a caller sees when an archive trips it. **No default rejects
an archive a mainstream 7-Zip writes**; the structural defaults are one to two
orders of magnitude above the largest legitimate values observed.

Passing no limits (`ArchiveReader::new`) uses `ArchiveLimits::default()`, so
every structural bound below is in force by default. The two affordability
bounds — decoder memory and end-header size — are `u64::MAX` unless a caller
sets them, because only the caller knows what it can afford.

| Field | Default | The attack it closes | When it is hit |
| --- | --- | --- | --- |
| `memory_limit_bytes` | unlimited | Parsing separately charges the buffered and decoded headers, entry and stream tables, coders, properties, names (up to three UTF-8 bytes per UTF-16 unit) and stream map against one budget. Logical sizes exclude allocator slack, parser scratch (with the scan of at most 1 MiB for a lost end header) and the lazy name index. Decoder costs are checked separately. A block declaring a 4 GiB dictionary. A header or block chaining several coders that each fit it alone. Bounds `Archive::decoder_memory_estimate`, and, for every decode including the encoded header's, the sum of the whole chain before any coder of it is built, filters, the cipher and the fixed-size codecs (BZip2, deflate, Brotli, LZ4) included at the estimate's figures. Both charge each LZMA, LZMA2 and PPMd coder one figure, rounded to the same whole KiB: its window as the decoder allocates it (clamped to the coder's output, rounded up as `lzma-turbo` rounds it), unless lent, and its state, an LZMA coder's probability table at its `lc + lp` (about 6 MiB at `lc = 8, lp = 4`) when that is over the 1 MiB margin, so a limit the estimate fits is never refused mid-decode; admits a zstd coder at 1 MiB and caps its window at its share, among the chain's zstd coders, of what that sum leaves. | `Error::MemoryLimited` (from the estimate) / `Error::MaxMemLimited` (a chain or coder at decode time, carrying the chain's total) before the decoder exists. A parallel LZMA2 decode that cannot fit its in-flight runs in the budget degrades to single-threaded instead of failing. |
| `window_allocator` | none | Not a bound: the caller's own memory for LZMA and LZMA2 dictionaries and PPMd model arenas over `max_in_ram_window_bytes` (for example a memory-mapped scratch file). The rule is per buffer: a lent buffer counts nothing against `memory_limit_bytes`, one at or under `max_in_ram_window_bytes` is RAM and counted, and the coder's other state is always counted. Every LZMA2 decoder takes the allocator, so a threaded decode lends each worker buffer over the limit whether or not its dictionary is, each at most `lzma-turbo`'s worker bound for the dictionary (four dictionaries held to 1 MiB..=256 MiB, or the dictionary if larger) and at most `max_lent_window_bytes`, on the caller's thread count; a positional LZMA2 run (`PositionalLzma2Folder`) lends its ring, asked once per run. On `wasm32-unknown-unknown` the field is skipped by `wasm-bindgen`: Rust callers set it as anywhere else, JavaScript callers cannot and decode every window in RAM. An encoded header takes the same decision, its window clamped to `max_header_unpacked_bytes`. Every other coder stays in RAM and counted: zstd's window (at most 128 MiB, sized by `window_log_max`), brotli, BZip2, deflate, LZ4, the filters and the pipeline's pipes, none of which sizes a buffer from a header past the bounds in the codec table below. `Archive::decoder_memory(&limits, threads)` reports, apart, the bytes one folder holds in RAM and the most windows and bytes a decode on `threads` threads can have lent at once, threaded LZMA2 workers, folders side by side and positional runs included, so a caller can reserve scratch space first. | The allocator is asked only after the ceiling below passes. A refusal is `Error::WindowAllocatorFailed { bytes, error }` carrying the allocator's own error, and so is a panic in the allocator, caught in a build that unwinds (with `panic = "abort"`, the default on `wasm32-unknown-unknown`, it ends the process), after which the allocator may be called again by other workers of the decode or by a later decode sharing the limits; memory shorter than asked, null, or longer than `isize::MAX` is dropped and reported as `InvalidInput` in the same variant. |
| `max_in_ram_window_bytes` | unlimited | Which windows are lent: one larger than this is asked of `window_allocator`. No effect without an allocator. Each buffer is judged alone, at the size the codec allocates: the LZMA dictionary clamped to the coder's output and rounded as the LZMA SDK rounds it, a threaded LZMA2 worker's run buffer, a positional run's ring (the dictionary clamped to the run's output), or the PPMd model rounded up to 4 bytes. | The decoder, the up-front check and `Archive::decoder_memory` make the one decision on the clamped window, so heap is charged exactly when a buffer is heap. |
| `max_lent_window_bytes` | 4 GiB | A block declaring a window of terabytes, which a lending caller would otherwise be asked for: a 7z LZMA2 dictionary property reaches 4 GiB, an LZMA dictionary 4 GiB, a PPMd model 4 GiB, and a file-backed allocator honours any size. | `Error::LimitExceeded { what: LentWindowBytes }`, from the chain check and again per coder, before the allocator is asked. A ceiling under `lzma-turbo`'s worker bound for a dictionary that fits it does not refuse a threaded decode: a run longer than the ceiling decodes on one thread, into the dictionary, and completes. |
| `max_end_header_bytes` | unlimited | The end-header size is read out of the file's first 32 bytes and that many bytes are buffered to parse it. | `Error::EndHeaderTooLarge`, before the buffer is allocated. |
| `max_header_unpacked_bytes` | 64 MiB | A compressed header is a block like any other: a kilobyte of input can declare that it unpacks to a terabyte, and the result is buffered whole before it can be parsed. | `Error::LimitExceeded { what: HeaderUnpackedBytes }` before a byte is decoded. The buffer is reserved once at the declared size and never grows past it. |
| `max_header_depth` | 2 | A compressed header that decodes to another compressed header: unbounded recursion driven by a few bytes. 2 is one encoded header containing the real one, the only nesting 7-Zip writes. | `Error::LimitExceeded { what: HeaderDepth }`. |
| `max_entries` | 1,000,000 | The amplifying counts: files, blocks, pack streams, sub-streams, bind pairs. An `ArchiveEntry` is a hundred-odd bytes reserved by one byte of count. The largest archives seen in the wild have a few hundred thousand entries. | `Error::LimitExceeded { what: Entries }` before the reservation. |
| `max_name_bytes` | 64 KiB | The names blob carries one length for all of the names in it, so without a per-name bound a single name can be the whole blob — and a name becomes a path in every consumer. Four times the longest path any mainstream filesystem accepts. | `Error::LimitExceeded { what: NameBytes }`. |
| `max_total_name_bytes` | 64 MiB | The names blob itself; a million names of 64 characters. | `Error::LimitExceeded { what: TotalNameBytes }`. |
| `max_coders_per_block` | 8 | A block's coder chain is built recursively and walked per stream. 7-Zip writes at most four (AES over BCJ2 over LZMA2). Whatever this is set to, more than 64 coders is refused as corrupt. | `Error::LimitExceeded { what: CodersPerBlock }` before the coders are read. |
| `max_streams_per_coder` | 8 | `num_in_streams` / `num_out_streams` are unbounded varints, and the graph is searched linearly per stream: one coder claiming a million streams is a million-entry allocation and a quadratic walk. Only BCJ2 takes more than one stream (four in, one out). | `Error::LimitExceeded { what: StreamsPerCoder }`. |
| `max_total_coders` | 1,000,000 | A block is cheap to declare and a coder is not; the per-block bound says nothing about a million blocks. | `Error::LimitExceeded { what: TotalCoders }`. |
| `max_unpack_bytes` | unlimited | The decompression bomb. The sizes are in the header, so an archive whose declared output exceeds what the consumer will store is refused before a byte is decoded. | `Error::LimitExceeded { what: UnpackBytes }` at open. |
| `max_unpack_ratio` | unlimited | The same, expressed as output per packed byte. Off by default: LZMA legitimately reaches ratios in the thousands on repetitive data, so only a caller who knows what it is feeding should set it. | `Error::LimitExceeded { what: UnpackRatio }` at open. |
| `max_aes_cycles_power` | 24 | `2^power` SHA-256 rounds from a header a caller merely opened. The field is six bits, so up to 2^62 rounds is expressible; 63 is the format's raw-key mode, which hashes nothing and is not limited. 24 is what 7-Zip itself will not exceed. A caller can lower it; the crate will not go above 24 whatever is asked, because that also keeps the `1 << power` shift in range. | `Error::LimitExceeded { what: AesCyclesPower }` before the first round. |
| `max_aes_kdf_rounds` | 2^28 | The per-header bound says nothing about how many times a key is derived: an archive with many encrypted blocks, each with its own salt, multiplies the work. This counts the SHA-256 rounds actually run over the reader's password, encoded headers and repeated block decodes included; a cached key costs nothing. | `Error::LimitExceeded { what: AesKdfRounds }` before the derivation that would exceed it, so it can fail during extraction as well as at open. |
| `reject_unsafe_paths` | false | Unsafe extraction names, including device names on Windows and wasm32. Listing can still inspect the original names by default. | `Error::UnsafeEntryName { name, reason }` at open on the first unsafe entry. |

`ArchiveLimits::unlimited()` removes every configurable structural bound, for
a caller reading archives it wrote itself. Nothing in this crate calls it. Some
checks are fixed and survive it. A block with more than 64 coders or more than
64 input streams is refused as corrupt, as 7-Zip refuses it: the decoder nests
one reader per coder, and a longer chain exhausts the stack. A coder must have
exactly one output stream, and a block at least one packed stream.

### Reporting which bound was hit

`Error::LimitExceeded { what, limit, requested }` carries the bound, the limit
in force, and what the archive declared — both in the bound's own unit.
`requested` is what was *declared*, not what was reached: nothing of that size
was ever allocated, decoded or derived. `Limit::field()` gives the
`ArchiveLimits` field name, and `Error::limit_hit()` maps every way a limit is
reported — including the three that predate `LimitExceeded` — onto the one enum.

## Bounds that are not caller-settable

Most of these are not a budget; they are structure, and an archive that violates
them is malformed however generous the caller feels.

- **Pack streams lie inside the file.** They are laid end to end from
  `pack_pos`, so they cannot overlap or run backwards, and the last one is
  checked to end inside the archive. Otherwise a header can aim a decode at an
  arbitrary offset.
- **The coder graph is decodable.** Every bind-pair and packed-stream index is
  in range; no stream is bound or packed twice; exactly one output stream is
  unbound (the block's own output); and the graph has no cycle. A cycle
  otherwise makes the ordered coder walk revisit coders forever, stacking
  decoders until memory is gone.
- **Every count is at most the bytes the header has.** Reported as
  `Limit::ArchiveBytes`, where `limit` is what the archive could support and
  `requested` what it claimed.
- **Spans are consistent.** A block's pack-stream span, sub-stream span and
  file span are each checked against what the archive actually has, and every
  running index is a checked addition.
- **Sub-stream sizes are present.** A block of several sub-streams must give
  the size of each but the last, as 7-Zip requires, and the sizes a block's
  files declare are summed with checked additions.
- **The search for a lost end header has one budget.** See "Recovering a zeroed
  start header" below. Reported as `Limit::RecoveryWork`.
- **A coder makes no more than it declares for the next one.** Each coder that
  feeds another, in a block or in an encoded header, is held to its declared
  unpacked size as it is read. Output past that size is refused as corrupt at
  the first byte of it, so a coder that discards its input cannot hide a
  decode no limit counts. AES output ends at the declared size, as its final
  block is padded.
- **A varint stops.** The 7z NUMBER encoding is at most nine bytes and the
  decoder cannot be made to read further.

## Multi-volume archives

This crate has no volume layer: a split archive (`.7z.001`, `.7z.002`, …) is
presented to it as one reader over the concatenation, which is what the
differential test does and what consumers do. That means the volume count and
the split points are the caller's business, not a header field this crate can
be lied to about — and the pack-range check above is against the length of the
stream the caller actually presented, so an archive that describes more bytes
than the volumes hold is refused at open rather than short-reading mid-decode.

## Work that has to stay linear

An allocation bound is not enough on its own: a bounded number of things can
still be walked a quadratic number of times.

- The coder graph is searched linearly per stream, in this crate's validation,
  in `Block::get_unpack_size` and in the folder reader. `max_coders_per_block`
  and `max_streams_per_coder` are what make those searches constant work: a
  block's graph is at most 64 streams by default.
- A block's sub-stream and file spans are indexed through
  `StreamMap::block_first_sub_stream_index` and `block_first_file_index`,
  computed once, rather than re-summed per block — extracting an archive of
  many non-solid blocks was quadratic before that.
- Packed LZMA2 bytes wait for the decoder in the pieces they were read in. A
  run that ends inside a piece is copied out and the rest stays where it is,
  so what the queue copies is proportional to the input and not to the number
  of runs, which can be four bytes each.
- The checksums an LZMA2 coder computes per run are joined as they arrive,
  except at file boundaries: what is held for verification is a value per
  file and per run decoded ahead of its turn, not one per run.
- Key derivation is the one deliberately expensive loop, and it is bounded by
  `max_aes_cycles_power`.

### Recovering a zeroed start header

The recovery reader searches the final MiB for a plain or encoded end header
and applies `max_end_header_bytes` before parsing it. A plain header can consist
entirely of streamless directories. Long names alone can put its start more
than 512 bytes before EOF. The recovery tests check the directory names and the
size limit at that boundary.

Every candidate runs to the end of the file, so candidates nest, and several
compressed ones can name the same packed stream. Those that turn out to hold no
entries share one budget of 16 MiB: the header bytes parsed, the tables and
buffers they asked for, and, for a compressed header, its packed stream and the
declared output of every coder in its chain. Once they have spent it the search ends
with `Error::LimitExceeded { what: RecoveryWork }`, so its total is that budget
and at most one candidate more. The candidate that is recovered is never
refused for it.

The existing reference comparison also records the current refusals for plain
and encoded data-bearing archives generated by the writer. A future candidate
selection change should recover their original members and preserve the
streamless case and the caller's size limit.

## The codecs

Each coder is reached with a declared output size and a properties blob, both
attacker-chosen. What bounds each:

| Coder | What it allocates | Bound |
| --- | --- | --- |
| LZMA, LZMA2 | The dictionary | **Clamped to the coder's declared unpacked size** before the budget check: a match can never reach further back than the output produced so far, so a 4 GiB dictionary on a 1 KiB stream is memory that is allocated and never read. 7-Zip reduces it the same way. Then `memory_limit_bytes`, summed over the chain; a dictionary lent from `window_allocator` is bounded by `max_lent_window_bytes` instead. |
| LZMA2, parallel | Runs in flight (packed + unpacked at once; from a complete positional source, unpacked and a 256 KiB piece of input for each worker) | The in-flight budget, which is `memory_limit_bytes` minus the decoder's own state. The dictionary of a run decoded on the calling thread is taken out of it before that run is started. Too small, the dictionary set aside, to hold a run means single-threaded, not refused, and input is then read ahead by about 2 MiB rather than up to the budget. Where the queued runs end is charged with them, and one feed hands over at most 4,096 runs. |
| LZMA2, parallel, `extract_to` of a folder of one file | A dictionary window and a 64 KiB input buffer per worker, and a record per run | `memory_limit_bytes`, over all workers and records together: fewer workers run where it does not hold them all. At most 4,096 runs. A dictionary the limit refuses elsewhere is refused here. |
| LZMA2, parallel, `for_each_entries_by_offset` | The same for each folder decoded this way, with three pieces of at most 1 MiB per worker, one more for the callback, and a record per file of the folder | `memory_limit_bytes`, over all of it together, with the same choice of workers and the same 4,096 runs. |
| LZMA2, parallel, `extract_to` of a folder of several files | The same as `for_each_entries_by_offset`, and for each entry of the folder the identity of the file made and a record of the bytes still to come | `memory_limit_bytes`, over all of it together: a folder whose records do not fit is extracted in order. |
| The same three routes, under AES-256 | Nothing for the plaintext: a worker decrypts in its input buffer. 2 KiB per worker for the key schedule and chaining block | `memory_limit_bytes`, with the rest of the worker. The chain with its AES coder must pass the same admission as in order. A pack stream that is not whole blocks, holds less than the coder declares or ends past the source is left to the walk in order, which reports it. The key is derived once per folder within `max_aes_kdf_rounds`. |
| PPMd | `mem_size` bytes of model | The format's own `PPMD7_MIN/MAX_MEM_SIZE` and `MIN/MAX_ORDER`, then `memory_limit_bytes`, summed over the chain; an arena lent from `window_allocator` is bounded by `max_lent_window_bytes` instead. |
| zstd | The back-reference window the frame declares | `window_log_max`, set from an equal share, among the chain's zstd coders, of what the other coders leave of `memory_limit_bytes`, and otherwise the 128 MiB the reference decoder itself refuses to exceed. Always in RAM and counted: the `zstd` crate takes no caller memory, so `window_allocator` never lends it. |
| brotli | The window | Bounded by the format at 16 MiB; the large-window extension is not enabled. Charged 32 MiB against `memory_limit_bytes` before it is built. |
| bzip2 | The BWT block and bounded output queue | At most 900,000 BWT bytes. Expanded runs stream into caller buffers. `bzip2-turbo` bounds its compact single-threaded decoder at 6 MiB (8 MiB on Linux x86-64 and AArch64, where its tables are whole 2 MiB pages) and its multithreaded decoder at a bound that grows linearly with its workers. Finite-memory archive reads take the compact layout: the 8 MiB admission estimate covers the single-threaded decoder, and a coder given decode workers is charged the rest of their bound at decode time, taking as many workers as the limit has room for and decoding on one thread where it has no room for two. Compile-time checks keep both figures at or above the codec's bounds. With `bzip2-permissive`, `libbz2-rs-sys` decodes on one thread in about 3.7 MB, inside the same 8 MiB estimate, and no workers are planned. |
| deflate | The window | Fixed by the format at 32 KiB. Charged 1 MiB. |
| lz4 | The frame block | Bounded by the format at 4 MiB. Charged 16 MiB. |
| BCJ, BCJ2, Delta | Fixed-size buffers | Compile-time constants; no header field reaches them. Each is charged against `memory_limit_bytes` with its chain: 1 MiB, and 16 MiB for BCJ2. The Delta distance is a single byte, widened before its `+1` so `0xFF` is 256 and not zero. |
| AES-256 | Key, salt, IV | Fixed sizes; the declared salt and IV sizes are checked against the properties length before either is copied, and the work factor against `max_aes_cycles_power`. |

A wrong password produces bytes that are not a valid stream, which surfaces as
`Error::MaybeBadPassword` rather than as generic corruption — the decoders
report the difference rather than the consumer having to guess.

## Extraction

The extraction helpers treat both `/` and `\` as separators and reject
parent components, roots and drives in any component. On Windows and wasm32
they also reject device names (including `aux.txt`, `COM0` and `LPT0`), colons
and components ending in a dot or space, except `.` itself. A WebAssembly
callback can hand the name to a Windows host.

- `ArchiveEntry::is_unsafe_path()` and `unsafe_path_reason()` check a single
  stored name and report why it is unsafe.
- Setting `ArchiveLimits::reject_unsafe_paths` rejects the entire archive at
  open if any entry fails that check, even when listing it.
- `ArchiveEntry::is_symlink()` / `unix_mode()` — a symlink is stored as an
  ordinary entry whose *content* is the link target. A consumer that does not
  check writes a small text file where a link was meant; one that does create
  the link **must treat the target as hostile**, because the target is not a
  name this crate can vet — it is decoded bytes, and it can point anywhere.
- On Unix, `ArchiveReader::extract_to` keeps at most 16 directory handles open
  between files, however deep the stored names go: one for each component of
  the last parent directory, and none for a deeper parent.
- A folder of several files whose LZMA2 runs `extract_to` decodes side by side
  has each file created when its first bytes come, and at most 64 files with
  bytes still to come open. On Unix every file made for the folder is known by
  its device and inode. Where an entry would replace one of them, or cannot be
  created, nothing more is written by offset and the folder is extracted again,
  once, in order. The same is done where a file was closed to keep to the 64
  and its path, looked up without following a link, no longer names it. A file
  without owner write permission has it while it is closed so. Elsewhere a
  folder of more than 64 entries is extracted in order.

## How this is checked

- **Crafted archives**, one per bound, in `tests/security_tests.rs`: the
  smallest header that asks for more than the limit allows, asserting the typed
  bound that refused it — and, where the same archive is legitimate at the
  defaults, that it still opens.
- **Fuzzing**, in `fuzz/`: `header` runs arbitrary bytes through the whole
  header parser, `folder_graph` places them where the coder graph goes, and
  `unordered` reads them through `for_each_entries_unordered`, and every
  second folder through `for_each_entries_unordered_in`, over a
  positional source on four threads, so the plan that shares the memory limit
  among side-by-side folders is sized by the fuzzer's numbers. `by_offset` reads them
  through `for_each_entries_by_offset` and its `_in`, with the input said to
  be complete, and checks that each entry's pieces lie inside it and that none
  comes after its end. It then reads the bytes again as the LZMA2 stream inside
  an AES-256 folder whose declared sizes and password they may also spoil, and
  extracts both archives with `extract_to` into a temporary directory. All
  four wrap
  the input in a container whose signature header describes it truthfully, so
  the fuzzer spends its time on structure rather than on guessing a CRC. All
  four run under a counting global allocator that fails the run
  if one archive allocates more than 256 MiB — far above what the limits allow
  the archive, low enough that a count believed without a bound trips it long
  before the machine notices. `writer_state` builds a writer's saved state
  from the bytes and resumes it.

  `.github/scripts/fuzz.sh` runs them, locally and in CI:

  ```
  .github/scripts/fuzz.sh replay
  .github/scripts/fuzz.sh run header 600
  ```

  `replay` runs every target once over its fixed inputs: the files under
  `fuzz/regressions/<target>/` and, for `header` and `unordered`, the header
  of every archive under `tests/resources`. The `fuzz` lane of the `ci`
  workflow builds the targets and replays on every pull request, and is part
  of the required gate. An input that once failed is added to
  `fuzz/regressions/<target>/` in the change that fixes it.

  `run` fuzzes one target for a number of seconds. The `fuzz` workflow does
  that for every target: 120 seconds on a pull request that touches the
  sources, the targets or the fixtures, and 1800 seconds every day on `main`,
  where each target's corpus is then minimised and kept for the next run. A
  failing run there names the target and nothing else, because its log is
  public. Its output and input are uploaded as the artifact
  `fuzz-failure-<target>`, encrypted with `age` to a key whose private half
  the maintainer holds.

- **The differential matrix** (`tests/differential_7zz_tests.rs`) is what says
  the defaults changed nothing: every case is decoded by `7zz` and by this
  crate, across coder chains and thread counts, and the bytes have to match.

## Reporting

See [SECURITY.md](../SECURITY.md). A panic, an unbounded allocation, a hang, or
a path escape on a crafted archive is a security report, not a bug report.
