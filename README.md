# sevenz-turbo

[![ci](https://github.com/scryer-media/sevenz-turbo/actions/workflows/ci.yml/badge.svg)](https://github.com/scryer-media/sevenz-turbo/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/sevenz-turbo.svg)](https://crates.io/crates/sevenz-turbo)
[![docs.rs](https://docs.rs/sevenz-turbo/badge.svg)](https://docs.rs/sevenz-turbo)

Fast 7z archives for Rust: read them, write them, encrypt and decrypt them.
LZMA and LZMA2 go through [`lzma-turbo`](https://github.com/scryer-media/lzma-turbo),
a port of 7-Zip's own code and assembly, so decoding keeps pace with 7-Zip
and can use several threads.

```toml
[dependencies]
sevenz-turbo = "0.31"
```

It needs Rust 1.95 or newer. The default build needs a C compiler, for
AWS-LC; see [Features](#features) for a pure-Rust build or one without LGPL
code.

## Why a fork?

`sevenz-turbo` is a fork of
**[sevenz-rust2](https://github.com/hasenbanck/sevenz-rust2)** by Nils
Hasenbanck (Apache-2.0), taken at upstream `12ed7c8`, just after v0.22.2. It
is a hard fork: it is not rebased onto sevenz-rust2, nothing is sent back, and
the two have diverged for good.

Outreach was made to Hasenbanck to collaborate, but the core ethos of the `-turbo` line of crates was not something he was interested in engaging with. His crates focus more on pure Rust implementations with no unsafe and more readable code where the `-turbo` crates are performance driven.

Given that `sevenz-turbo` uses unsafe Rust and assembly, the CI pipeline is incredibly robust. Every bit of unsafe code is tested with every possible method of ensuring it is safe and secure. This ranges from valgrind to fuzz testing, miri and ASan. All assembly receives provenance checks with its sourced upstream code, which means any later fixes/changes to upstream will be found quickly in CI. Also the repo is checked every morning against upstream CVE reported to `7z` so that those fixes can be ported quickly if they apply to `sevenz-turbo`.

All reasonable methods of creating `7z` archives are also differentially tested against the upstream tooling to ensure interoperability.

`sevenz-turbo` does have pure Rust fallbacks for every algorithm and the crate can be compiled as pure Rust. The performance degrades but is still fantastic. However optimization time and benchmarking efforts go toward the default features rather than pure Rust. 

### Moving from sevenz-rust2

The API started as sevenz-rust2's, so most code moves over by renaming
`sevenz_rust2::` to `sevenz_turbo::`. The differences from the fork point,
such as the default of one decode thread, are listed in
[CHANGELOG.md](CHANGELOG.md) under `## Fork`; changes since then are under
their version headings.

How it compares with 7-Zip and sevenz-rust2, averaged over two machines
(the numbers are under [Speed](#speed)):

[![sevenz-turbo and sevenz-rust2 decode vs 7-Zip, mean of both hosts](docs/images/sevenz-turbo-decode.svg)](docs/images/sevenz-turbo-decode.svg)

[![sevenz-turbo and sevenz-rust2 encode vs 7-Zip, mean of both hosts](docs/images/sevenz-turbo-encode.svg)](docs/images/sevenz-turbo-encode.svg)

## Reading an archive

```rust
sevenz_turbo::decompress_file("data/sample.7z", "data/sample").expect("complete");
```

With a password:

```rust
sevenz_turbo::decompress_file_with_password("path/to/encrypted.7z", "data/sample", "password".into()).expect("complete");
```

### Using several threads

LZMA2 can decode on several threads. It uses one unless asked, because a
library should not take every core on its own:

```rust
let mut reader = ArchiveReader::new(file, Password::empty())?.with_threads(8);
```

Only an archive written in independent pieces can be split, which is what
7-Zip writes when it compresses on several threads. One written on a single
thread (`7zz -mmt=1`) decodes on one thread whatever you ask for, and asking
costs nothing. Each extra thread holds a piece of the archive in memory,
about as much as 7-Zip holds for the same archive. `ArchiveLimits::memory`
caps it.

The thread count can also change while a block is decoding, from any thread:

```rust
let mut reader = ArchiveReader::new(file, Password::empty())?.with_adaptive_lzma2();
let lzma2 = reader.lzma2_handle();
// … on whatever thread is watching the download:
if let Some(progress) = lzma2.progress() {
    // `pending_runs` is how many pieces have arrived and wait to be decoded.
    lzma2.set_threads(if progress.pending_runs > 1 { 8 } else { 1 });
}
```

The change takes effect at the next piece, and the output is the same either
way. `set_threads(1)` decodes on the calling thread and starts no others.

### Archives from strangers

Every number in a 7z header is chosen by whoever wrote the file. This crate
checks each one before it allocates or works on it: counts, names,
dictionaries, nesting, the password's key-derivation cost, the output size.
The default limits apply even when you pass none, and no archive a normal
7-Zip writes reaches them.

```rust
use sevenz_turbo::{ArchiveLimits, ArchiveReader, Password};

let limits = ArchiveLimits::memory(512 << 20)   // what a decode may allocate
    .with_max_unpack_bytes(8 << 30)             // refuse a bomb at open
    .rejecting_unsafe_paths();                  // and a name that would escape
let reader = ArchiveReader::with_limits(file, Password::empty(), limits)?;
```

`Error::LimitExceeded { what, limit, requested }` says which limit stopped
the read, so you can tell "too big for us" from "corrupt". Before anything is
written, `ArchiveEntry::is_unsafe_path()` and `is_symlink()` say what an
entry's name would do.

[docs/security.md](docs/security.md) lists every limit, its default and what
happens when it is hit.

### Reading from a download

A program that streams an archive in, under a memory budget, can ask it what
it needs first:

- `ArchiveReader::with_limits` refuses an archive over its limits before
  allocating for it, and `Archive::decoder_memory_estimate()` says what a
  decode will allocate.
- `Archive::block_pack_streams(block)` gives the byte ranges a block is
  stored in, and `Archive::block_sub_streams(block)` the size and CRC-32 of
  each file in it.
- `ArchiveReader::block_decoder(block)` decodes one block without using up
  the reader, so the header is read once.
- `ArchiveReader::for_each_entries_unordered`, over a positional source
  (`ArchiveReader::from_read_at`) with several threads, decodes the folders
  of a non-solid archive side by side whatever their size, and hands each
  file's bytes over with their offset as they are decoded. Each worker is
  charged its share of `ArchiveLimits::memory`. `ArchiveReader::entry_order`
  is the order `for_each_entries` would hand the same files over in.
  `for_each_entries_unordered_in` does the same for the blocks it is given
  only.
- `ArchiveReader::for_each_entries_by_offset` also decodes the runs inside a
  large LZMA2 folder side by side, and hands one file's bytes over in any
  order, each piece with its offset. It is for a caller that writes at
  offsets, and holds a dictionary window for each thread instead of whole
  runs. It needs `set_input_complete`, and takes any archive: folders it
  cannot split come in order, and an LZMA2 folder under AES-256 is split as a
  plain one is. `for_each_entries_by_offset_in` takes the blocks it is given
  only.
- `set_block_complete_hook` reports each block once it is decoded and
  checked, and `set_sub_stream_complete_hook` each file with its CRC-32, so
  nothing has to be read twice to report integrity.
- `crc32_combine` and `CrcFolder` join the CRC-32s of adjacent pieces, for a
  check that crosses blocks.
- `Error::BlockDecode` names the block and offset of corrupt data, apart from
  I/O errors and unsupported methods.

When an LZMA2 block decodes on several threads, each thread checksums the
part it decoded and the parts are joined, so checking costs the reading
thread nothing. A block decoded on one thread, or passed through a filter, is
checked as it streams.

## Writing an archive

```rust
sevenz_turbo::compress_to_path("examples/data/sample", "examples/data/sample.7z").expect("compress ok");
```

With a password:

```rust
sevenz_turbo::compress_to_path_encrypted("examples/data/sample", "examples/data/sample.7z", "password".into()).expect("compress ok");
```

LZMA and LZMA2 are compressed by `lzma-turbo`'s port of 7-Zip's encoder.
LZMA2 levels follow the 7-Zip SDK: level 0 uses a 64 KiB dictionary and
level 9 a 256 MiB one on 64-bit targets (64 MiB on 32-bit targets).
`Lzma2Options::from_xz_level` keeps the xz-style presets.

LZMA2 stores input that does not compress without trying every chunk of it,
which 7-Zip does not do: such input is written several times faster, and its
packed bytes differ from 7-Zip's. `Lzma2Options::set_skip_incompressible(false)`
turns that off, and `set_min_chunk_saving` also stores chunks that compress
only a little. `set_store_incompressible`, off by default, stores a whole file
when its first 1 MiB looks incompressible, where the file is a folder of its own.

A multi-threaded LZMA2 encode needs memory for every block thread.
`Lzma2Options::set_memory_limit` runs fewer of them so that they fit a limit
together, but always at least one, which may then need more than the limit. The
default is no limit.

`stream_block_at` codes an LZMA2 block from sources that are read at an offset,
such as files. Its block threads read their own parts of the input, so none
first gathers a whole LZMA2 block in memory as `stream_block` must.

### Solid archives

A solid archive compresses better, but reading one file means decompressing
everything stored before it.

```rust
use sevenz_turbo::*;

let mut writer = ArchiveWriter::create("dest.7z").expect("create writer ok");
writer.push_source_path("path/to/compress", |_| true).expect("pack ok");
writer.finish().expect("compress ok");
```

### Choosing the methods

```rust
use sevenz_turbo::*;

let mut writer = ArchiveWriter::create("dest.7z").expect("create writer ok");
writer.set_content_methods(vec![
    encoder_options::AesEncoderOptions::new("password".into()).into(),
    encoder_options::Lzma2Options::from_level(9).into(),
]);
writer.push_source_path("path/to/compress", |_| true).expect("pack ok");
writer.finish().expect("compress ok");
```

## Codecs and filters

| Codec       | Decompression | Compression | Implemented by |
|-------------|---------------|-------------|----------------|
| COPY        | ✓            | ✓          | this crate |
| LZMA        | ✓            | ✓          | `lzma-turbo` |
| LZMA2       | ✓            | ✓          | `lzma-turbo`, on one thread or several |
| BROTLI (*)  | ✓            | ✓          | `brotli` crate |
| BZIP2       | ✓            | ✓          | `bzip2-turbo` crate, on one thread or several; or the `bzip2` crate ([Features](#features)) |
| DEFLATE (*) | ✓            | ✓          | `flate2` crate (`zlib-rs`) |
| PPMD        | ✓            | ✓          | `ppmd-turbo` crate |
| LZ4 (*)     | ✓            | ✓          | `lz4_flex` crate |
| ZSTD (*)    | ✓            | ✓          | `zstd` crate, which builds C code |

(*) Off by default; turn on its feature.

| Filter        | Decompression | Compression |
|---------------|---------------|-------------|
| BCJ X86       | ✓            | ✓          |
| BCJ ARM       | ✓            | ✓          |
| BCJ ARM64     | ✓            | ✓          |
| BCJ ARM_THUMB | ✓            | ✓          |
| BCJ RISC_V    | ✓            | ✓          |
| BCJ PPC       | ✓            | ✓          |
| BCJ SPARC     | ✓            | ✓          |
| BCJ IA64      | ✓            | ✓          |
| BCJ2          | ✓            | ✓          |
| DELTA         | ✓            | ✓          |

The filters are `lzma-turbo`'s; this crate wraps them as readers and
writers. The 7z container's CRC-32 is `crc-turbo`'s, through `lzma-turbo`.
BZip2 checks its own streams.

## Speed

Measured with sevenz-turbo 0.29.2 against 7-Zip 26.04 and sevenz-rust2
0.22.2 on two idle machines, 2026-10-21. Each number is the reference's
time or memory divided by sevenz-turbo's, averaged (geometric mean) over the
tests, so above 1.00 means sevenz-turbo was faster or used less memory.
Decoding covers one thread to all of them, solid and non-solid, encrypted
and filtered archives; encoding covers levels 1 to 9.

| CPU | threads | vs 7-Zip: decode | encode | peak memory | vs sevenz-rust2: decode | encode | decode peak memory |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Sapphire Rapids | 16 | 1.28 | 1.57 | 0.97 | 1.52 | 3.10 | 1.32 |
| Graviton4 | 16 | 1.15 | 1.48 | 0.98 | 1.62 | 2.89 | 1.36 |

The charts [at the top](#why-a-fork) average the two machines, with 7-Zip as
the 1x line: a bar to the right is faster than 7-Zip, one to the left slower.
sevenz-rust2 reads its archives through a buffered input in these runs, as it
is meant to be fed; see
[the benchmarks page](docs/benchmarks.md#sevenz-turbo-vs-sevenz-rust2).

- LZMA2 decoding is within 5% of 7-Zip at every thread count on both
  machines. The decode average is above 1.00 because of encrypted, stored,
  PPMd and non-solid archives.
- Slower than 7-Zip: nearly incompressible archives decoded on every thread
  on Sapphire Rapids (0.95 to 0.96), single-thread decoding through the ARM64
  filter on Graviton4 (0.93), and, at 0.97, a single-thread non-solid tree
  encode on Sapphire Rapids, and on Graviton4 encrypted decoding and level 9
  encoding on every thread.
- Memory: sevenz-turbo holds more than 7-Zip when decoding stored and
  non-solid archives on several threads (0.5 to 0.7) and when encoding a
  non-solid tree on every thread (0.3 to 0.6).

Every test on every machine is in [docs/benchmarks.md](docs/benchmarks.md),
and how to measure your own is in [docs/benchmarking.md](docs/benchmarking.md).

## Features

On by default: `aes256`, `aws-lc-crypto`, `bzip2`, `compress`, `ppmd` and
`util`.

- `aes256`: encrypted archives. Needs `aws-lc-crypto` or `native-crypto`.
- `aws-lc-crypto`: AES-256 and SHA-256 from AWS-LC. Needs a C compiler.
- `native-crypto`: AES-256 and SHA-256 from RustCrypto, in pure Rust. On
  WebAssembly with `simd128`, the AES is `aes-wasm-turbo`.
- `bzip2`: BZip2 through `bzip2-turbo`, on one thread or several.
  LGPL-2.1-or-later.
- `bzip2-permissive`: BZip2 through the `bzip2` crate and `libbz2-rs-sys`,
  on one thread. MIT OR Apache-2.0, and bzip2-1.0.6.
- `compress`: writing archives.
- `ppmd`: PPMd, through `ppmd-turbo`.
- `util`: `decompress_file`, `compress_to_path` and the other one-call
  helpers.
- `brotli`, `deflate`, `lz4`, and `zstd` enable the corresponding methods. `zstd` builds C code.
- `lz4` uses `lz4_flex` 1.0, which always encodes and decodes in safe Rust. `lz4-safe` is a compatibility alias for `lz4`.
- `mbrotli` and `mzstd` independently enable Rust providers for the Brotli and Zstandard methods. Encoding also requires `compress`. When both providers for a method are enabled, `brotli` or `zstd` takes precedence.
- `nt-time`: converts `NtTime` to and from `nt_time::FileTime`.
- `default_wasm`, `aes256_wasm`, `crypto-host`, `crc-host`: see
  [WebAssembly](#webassembly).
- `kernel-ab`: internal kernel comparisons. Leave it off.

### Choosing a backend

The defaults are the fastest. The other backends are for builds that can't
use them.

Without a C compiler:

```toml
sevenz-turbo = { version = "0.31", default-features = false, features = [
    "aes256", "native-crypto", "bzip2", "compress", "ppmd", "util",
] }
```

Without LGPL code:

```toml
sevenz-turbo = { version = "0.31", default-features = false, features = [
    "aes256", "aws-lc-crypto", "bzip2-permissive", "compress", "ppmd", "util",
] }
```

For both, use `native-crypto` and `bzip2-permissive` together.

If both backends for the same thing are on, the faster one is used. Cargo
features only add, so `bzip2-permissive` can't turn `bzip2` off; that takes
`default-features = false`. And if another crate in your dependency graph
uses sevenz-turbo with its default features, Cargo merges them and you get
the default backend back. To catch that, check
`sevenz_turbo::crypto_backend()` (`"aws-lc"` or `"rustcrypto"`, and
`"aes-wasm-turbo"` or `"host"` on WebAssembly) or
`sevenz_turbo::bzip2_backend()` (`"bzip2-turbo"` or `"libbz2-rs-sys"`) in a
test.

With `bzip2-permissive`, `Bzip2Options` still sets the level and block size,
but its thread count and passes are ignored. Both backends read and write the
same archives.

`aes256` without `aws-lc-crypto` or `native-crypto` doesn't compile.

## WebAssembly

The `default_wasm` feature set builds for `wasm32-unknown-unknown`. It uses
RustCrypto, since AWS-LC needs C:

```bash
RUSTFLAGS='--cfg getrandom_backend="wasm_js"' cargo build --target wasm32-unknown-unknown --no-default-features --features=default_wasm
```

Adding `-C target-feature=+simd128` to `RUSTFLAGS` makes AES-256 and file
names faster, in a runtime that has WebAssembly SIMD. AES-256 then comes from
[`aes-wasm-turbo`](https://github.com/scryer-media/aes-wasm-turbo).

With `util`, the module exports `decompress`, and `compress` as well when
the `compress` feature is on. These `wasm-bindgen` exports, and
`ArchiveLimits` as a JavaScript class, exist on `wasm32-unknown-unknown`
only.

The crate also runs as an ordinary program on `wasm32-wasip1` and
`wasm32-wasip2` (under wasmtime, for example) and on
`wasm32-unknown-emscripten` (under Node), with nothing delegated to a host:

```bash
cargo build --target wasm32-wasip2 --no-default-features --features=aes256,native-crypto,bzip2,compress,ppmd
```

CI builds
[`examples/wasm_portable_check.rs`](examples/wasm_portable_check.rs) with
that feature set for all three targets, and for `wasm32-wasip1` with
`simd128` too, extracts every test archive and
writes and reads back one per method, and requires each report to equal the
native one byte for byte.

The program that embeds the module can usually decrypt and checksum much
faster than code inside it. Two features hand that work over, on `wasm32`
only; on native targets they change nothing:

- `crypto-host`: AES-256 decryption and the key derivation's SHA-256.
- `crc-host`: the 7z container's CRC-32 checksums; codec-internal checksums
  such as BZip2's CRC-32/BZIP2 remain in the guest.

```bash
RUSTFLAGS='--cfg getrandom_backend="wasm_js"' cargo build --target wasm32-unknown-unknown --no-default-features --features=aes256_wasm,crc-host,crypto-host,bzip2,ppmd
```

LZMA and LZMA2 still decode inside the module, and encrypting a new archive
still happens there too. The host installs its functions before opening an
archive, all through `sevenz_turbo::hooks`:

```rust,ignore
use sevenz_turbo::hooks::{
    HostAesError, HostCryptoHooks, HostHashHooks, install_host_crypto_hooks,
    install_host_hash_hooks,
};

fn aes_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, HostAesError> {
    // forward to the embedder's AES-256-CBC
}

install_host_crypto_hooks(HostCryptoHooks { aes_cbc_decrypt });
install_host_hash_hooks(HostHashHooks::new(
    crc32, crc64_xz, sha256_init, sha256_clone, sha256_update, sha256_finalize, sha256_drop,
));
```

- `aes_cbc_decrypt` returns `data` decrypted with AES-256-CBC under `key`
  and `iv`, with no padding, as exactly `data.len()` bytes. `key` is 32
  bytes, `iv` 16, and `data` a whole number of 16-byte blocks, possibly none.
- Each call stands alone: this crate carries the IV from one call to the
  next.
- The hash functions follow `lzma-turbo`'s contract, in `lzma_turbo::hooks`.
  7z has no CRC-64, so `crc64_xz` is never called.
- A function that is missing, fails or returns the wrong length panics. There
  is no fallback inside the module.

[`examples/wasm_host_extract_conformance.rs`](examples/wasm_host_extract_conformance.rs)
is a complete guest, and [`tools/wasm-conformance`](tools/wasm-conformance) is
the host that runs it in CI.

## Acknowledgements

Almost none of this crate is ours, and the people it belongs to should be
named before the licence is.

- **Nils Hasenbanck** wrote and maintains
  [`sevenz-rust2`](https://github.com/hasenbanck/sevenz-rust2), which is
  where the code in this repository comes from: the archive reader and
  writer, the coders, the encryption, the tests and the examples all started
  as his. This fork is built on his work, and if you are not sure you need
  what it changes, his crate is the one to use.
- **dyz1990** wrote the original
  [`sevenz-rust`](https://github.com/dyz1990/sevenz-rust) that `sevenz-rust2`
  continued, and with it the first 7z implementation in pure Rust.
- **Igor Pavlov** designed the 7z format, LZMA and LZMA2, and wrote
  [7-Zip](https://www.7-zip.org/), whose public-domain code is what
  [`lzma-turbo`](https://github.com/scryer-media/lzma-turbo) ports and whose
  `7zz` this crate's differential tests compare against.
- Everyone in [CONTRIBUTORS.md](CONTRIBUTORS.md), which lists the upstream
  authors by name.

## Licence

The archive code is licensed under the
[Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0),
the same as upstream, and upstream's copyright notices are unchanged.
`lzma-turbo` is Apache-2.0 too, from its 0.7.0 release on; earlier releases
were GPL-3.0-or-later.

[`bzip2-turbo`](https://github.com/scryer-media/bzip2-turbo), used by the
default `bzip2` feature, is a translation of 7-Zip's BZip2 code and is
LGPL-2.1-or-later, with MIT notices on its compatibility adapters; see its
licence files. For a build without it, use `bzip2-permissive`
([Features](#features)).
