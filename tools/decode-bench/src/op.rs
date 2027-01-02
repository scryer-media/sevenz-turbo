//! `decode-bench op <kind> ...`: exactly one operation per process, and one
//! JSON object on the last line of stdout.
//!
//! This is the lane `bench/sevenz-turbo-bench` drives. One operation per
//! process is the point: the harness reads wall time, CPU time and the peak
//! resident set from the kernel's accounting of the exited child, so each
//! row's peak RSS is that operation's and nothing else's, measured the same
//! way `7zz` is measured. The human-oriented modes above stay as they were.
//!
//! ```text
//! decode-bench op version
//! decode-bench op list   --archive A [--password P]
//! decode-bench op decode --archive A [--threads N] [--password P]
//!                        [--memory-limit BYTES] [--no-verify] [--stream]
//!                        [--fed] [--read] [--adaptive [--poll-ms MS]]
//!                        [--engine turbo|upstream] [--digest] [--ledger]
//! decode-bench op decode --unordered [--copy|--coded-only] --archive A
//!                        [--threads N] [--password P] [--memory-limit BYTES]
//!                        [--no-verify] [--digest]
//! decode-bench op decode --by-offset [--copy|--coded-only] --archive A
//!                        [--threads N] [--password P] [--memory-limit BYTES]
//!                        [--no-verify] [--digest]
//! decode-bench op decode --folders --archive A [--threads N]
//!                        [--password P] [--memory-limit BYTES] [--no-verify]
//!                        [--digest]
//! decode-bench op extract A --out DIR [--threads N] [--password P]
//!                        [--memory-limit BYTES]
//! decode-bench op extract --unordered [--coded-only]|--folders A --out DIR
//!                        [--threads N] [--password P] [--memory-limit BYTES]
//!                        [--no-verify] [--digest]
//! decode-bench op encode --input DIR --out FILE [--level L] [--threads N]
//!                        [--non-solid] [--password P] [--filter FILTER]
//!                        [--engine turbo|upstream] [--encode-memory-limit BYTES]
//!                        [--store-incompressible]
//! decode-bench op tree   --input PATH --out FILE [--route ROUTE] [--level L] [--store]
//!                        [--threads N] [--password P]
//!                        [--store-incompressible] [--encode-memory-limit BYTES]
//!                        [--filter FILTER] [--lz4-frame BYTES]
//!                        FILTER: x86|arm64|delta4, and bcj2 with encode
//!                        ROUTE: solid|non-solid|stored|streamed|streamed-at|mixed|compress
//! ```
//!
//! A decode counts the bytes it drains and does nothing else with them, as
//! `7zz t` does: the timed rows are run without `--digest`. The harness asks
//! for the order-sensitive digest of the output in a separate, untimed run,
//! to hold every engine to the same bytes.
//!
//! The decoder's own output is what a decode is handed. `--read` takes each
//! entry through `Read::read` instead, into one 1 MiB buffer used for all of
//! them, as a consumer that reads its entries does; the options and the JSON
//! are otherwise the same.
//!
//! `--fed` leaves the reader untold that the archive is all there, as a
//! consumer decoding one that is still arriving does: a parallel LZMA2 decode
//! is then fed through the reader's own cursor instead of having its workers
//! read the archive themselves, and folders go one after another. It goes
//! with `--unordered` and `--folders` too, where folders that decode side by
//! side still do, but not with `--by-offset`, which needs the whole archive.
//! To feed a decode of an archive that is known to be complete, set
//! `SEVENZ_TURBO_MT_FED=1` in the environment instead.
//!
//! An extract writes the archive's files under `--out` with
//! `ArchiveReader::extract_to`, so unlike a decode it measures the writes too.
//! `--out` must be missing or an empty directory. Nothing here removes files
//! or reads them back: clearing the directory between runs and comparing the
//! trees is the caller's.
//!
//! `--unordered` walks with `ArchiveReader::for_each_entries_unordered` on a
//! reader set up the way Weaver's 7z run sets one up: see [`open_unordered`].
//! Its decode only counts the bytes. Its extract does with each piece what
//! Weaver does: see [`extract_unordered`]. Under `--digest` the unordered
//! decode and the ordered one both report `digest_entries`, one digest per
//! entry keyed by the entry's index and summed, so it does not depend on the
//! order the entries came in and the two walks can be compared. An extract
//! with `--digest` reports it over what it wrote, which is the same for an
//! archive with no links in it.
//!
//! `--folders` is Weaver's other 7z route, for a set that mixes stored and
//! coded folders: the coded ones alone, one after another, each through a
//! `block_decoder` of its own. Weaver streams the stored ones without the
//! crate, so this lane leaves them out and says how many in
//! `folders_skipped`; see [`walk_folders`].
//!
//! `--unordered --coded-only` decodes the folders `--folders` does, side by
//! side with `ArchiveReader::for_each_entries_unordered_in`. It copies and
//! sends its pieces as `--folders` does, and the two report the same
//! `folders_decoded`, `folders_skipped` and `digest_entries`.
//!
//! `--by-offset` is `--unordered` through
//! `ArchiveReader::for_each_entries_by_offset`, or its `_in` with
//! `--coded-only`. Its `digest_entries` is
//! the other walks': under `--digest` pieces that come early are held until
//! those before them have been digested.
//!
//! `by_offset`, in the JSON of an unordered decode and of any extract, says
//! whether a folder was decoded by offset, and `by_offset_folders` how many
//! were. `false` beside `--by-offset` means that every folder took the walk in
//! order.
//!
//! `handoff` says what became of each piece. `copy`, which is every extract
//! and `--folders` by default and an unordered decode with `--copy` or
//! `--coded-only`, copies it into an allocation of its own and sends that to
//! another thread, as Weaver does. `count` is the plain unordered decode.
//!
//! `--ledger` asks the reader to keep a ledger of its parallel LZMA2 decode
//! (`Lzma2Handle::keep_ledger`) and adds it to the JSON as `ledger_*` fields:
//! what the decoder and the reader's queue held at most, how the runs went out
//! to the workers, and how often input was refused for room. Without it the
//! reader keeps none and the decode is the one a consumer runs.
//!
//! Exit status 0 with the JSON line on success; 1 with
//! `{"ok":false,"error":...}` when the operation itself failed; 2 on a usage
//! error.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::{Sink, fork_password};

/// One cached window of the archive an upstream decode reads through.
const UPSTREAM_WINDOW: usize = 256 << 10;
/// How many windows [`UpstreamInput`] keeps: more than the four pack streams
/// of a BCJ2 folder, so each stream keeps its own.
const UPSTREAM_WINDOWS: usize = 8;

/// The archive as upstream `sevenz-rust2` is given it. Its LZMA range decoder
/// takes one byte per read, so a bare `File` costs a system call a byte; and
/// the reader it shares between the pack streams of a folder seeks to its own
/// position before every read, which empties a `BufReader`, so a BCJ2
/// folder's four interleaved streams refilled a whole buffer on each small
/// read. This keeps a few recently read windows of the file and makes a seek
/// only a change of position: each stream reads out of its own window, and a
/// read the size of a window or more goes to the file directly.
pub(crate) struct UpstreamInput {
    file: File,
    len: u64,
    pos: u64,
    /// Least recently used first.
    windows: Vec<Window>,
}

struct Window {
    start: u64,
    data: Vec<u8>,
}

impl UpstreamInput {
    pub(crate) fn open(path: &Path) -> std::io::Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Ok(Self {
            file,
            len,
            pos: 0,
            windows: Vec::with_capacity(UPSTREAM_WINDOWS),
        })
    }

    /// The window holding `pos`, read in if no window does, moved to the
    /// most recently used end.
    fn window(&mut self) -> std::io::Result<&Window> {
        let pos = self.pos;
        let hit = self
            .windows
            .iter()
            .rposition(|w| pos >= w.start && pos - w.start < w.data.len() as u64);
        match hit {
            Some(i) if i + 1 == self.windows.len() => {}
            Some(i) => {
                let window = self.windows.remove(i);
                self.windows.push(window);
            }
            None => {
                let mut data = if self.windows.len() == UPSTREAM_WINDOWS {
                    self.windows.remove(0).data
                } else {
                    Vec::new()
                };
                data.resize(UPSTREAM_WINDOW, 0);
                self.file.seek(SeekFrom::Start(pos))?;
                let mut filled = 0;
                while filled < data.len() {
                    match self.file.read(&mut data[filled..])? {
                        0 => break,
                        n => filled += n,
                    }
                }
                data.truncate(filled);
                self.windows.push(Window { start: pos, data });
            }
        }
        Ok(self.windows.last().expect("a window was just placed"))
    }
}

impl Read for UpstreamInput {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || self.pos >= self.len {
            return Ok(0);
        }
        let pos = self.pos;
        let cached = self
            .windows
            .iter()
            .any(|w| pos >= w.start && pos - w.start < w.data.len() as u64);
        if !cached && buf.len() >= UPSTREAM_WINDOW {
            self.file.seek(SeekFrom::Start(pos))?;
            let n = self.file.read(buf)?;
            self.pos += n as u64;
            return Ok(n);
        }
        let window = self.window()?;
        let at = (pos - window.start) as usize;
        let n = buf.len().min(window.data.len() - at);
        buf[..n].copy_from_slice(&window.data[at..at + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for UpstreamInput {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        let target = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
        };
        self.pos = target.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before the start")
        })?;
        Ok(self.pos)
    }
}

/// The buffer `op decode --read` reads every entry into.
const READ_LEN: usize = 1 << 20;

const USAGE: &str = "usage: decode-bench op version|list|decode|extract|encode|tree [options]";

#[derive(Default)]
struct Opts {
    archive: Option<PathBuf>,
    input: Option<PathBuf>,
    out: Option<PathBuf>,
    threads: u32,
    password: Option<String>,
    memory_limit: Option<u64>,
    no_verify: bool,
    stream: bool,
    /// The reader is not told that its input is complete.
    fed: bool,
    /// Entries are read into a buffer and not handed over.
    read: bool,
    adaptive: bool,
    poll_ms: u64,
    digest: bool,
    ledger: bool,
    unordered: bool,
    folders: bool,
    /// The unordered walk over the folders `--folders` decodes.
    coded_only: bool,
    copy: bool,
    /// The unordered walk, its entries' pieces in any order.
    by_offset: bool,
    engine: String,
    level: u32,
    non_solid: bool,
    /// The filter an encode puts before LZMA2: "" for none, or one
    /// that [`filter_before`] names.
    filter: String,
    /// The crate helper `op tree` adds the source with; "" for `solid`.
    route: String,
    /// `op tree` stores the members instead of coding them.
    store: bool,
    store_incompressible: bool,
    /// Codes a tree with LZ4 in frames of this many bytes, not with LZMA2.
    lz4_frame: Option<u32>,
    /// `Lzma2Options::set_memory_limit` for what an encode codes.
    encode_memory_limit: Option<u64>,
}

impl Opts {
    /// Whether the operation is on one of Weaver's walks.
    fn walks(&self) -> bool {
        self.unordered || self.folders
    }
}

/// Runs one operation and exits.
pub fn main(args: Vec<String>) -> ! {
    let Some((kind, rest)) = args.split_first() else {
        usage("op needs a kind")
    };
    let opts = parse(kind, rest);
    let started = Instant::now();
    let result = match kind.as_str() {
        "version" => Ok(version()),
        "list" => list(&opts),
        "decode" if opts.walks() => decode_unordered(&opts),
        "decode" => match opts.engine.as_str() {
            "" | "turbo" => decode_turbo(&opts),
            "upstream" => decode_upstream(&opts),
            other => usage(&format!("unknown engine {other}")),
        },
        "extract" if opts.walks() => extract_unordered(&opts),
        "extract" => extract(&opts),
        "encode" => match opts.engine.as_str() {
            "" | "turbo" => encode(&opts),
            "upstream" => encode_upstream(&opts),
            other => usage(&format!("unknown engine {other}")),
        },
        "tree" => tree(&opts),
        other => usage(&format!("unknown op {other}")),
    };
    match result {
        Ok(mut fields) => {
            fields.push(("ok", Json::Bool(true)));
            fields.push(("op", Json::Str(kind.clone())));
            fields.push((
                "inner_seconds",
                Json::Float(started.elapsed().as_secs_f64()),
            ));
            println!("{}", render(&fields));
            std::process::exit(0);
        }
        Err(error) => {
            let fields = vec![
                ("ok", Json::Bool(false)),
                ("op", Json::Str(kind.clone())),
                ("error", Json::Str(error)),
            ];
            println!("{}", render(&fields));
            std::process::exit(1);
        }
    }
}

fn usage(message: &str) -> ! {
    eprintln!("decode-bench op: {message}\n{USAGE}");
    std::process::exit(2);
}

fn parse(kind: &str, args: &[String]) -> Opts {
    let mut opts = Opts {
        threads: 1,
        level: 5,
        poll_ms: ADAPTIVE_POLL_MS,
        ..Opts::default()
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if kind == "extract" {
            if !arg.starts_with('-') && opts.archive.is_none() {
                opts.archive = Some(PathBuf::from(arg));
                continue;
            }
            // An option that would change nothing is refused rather than
            // ignored; those from `--no-verify` go with Weaver's walks only,
            // below.
            const TAKES: [&str; 10] = [
                "--archive",
                "--out",
                "--threads",
                "--password",
                "--unordered",
                "--folders",
                "--coded-only",
                "--memory-limit",
                "--no-verify",
                "--digest",
            ];
            if !TAKES.contains(&arg.as_str()) {
                usage(&format!("extract does not take {arg}"));
            }
        }
        let mut value = || {
            args.next()
                .cloned()
                .unwrap_or_else(|| usage(&format!("{arg} needs a value")))
        };
        match arg.as_str() {
            "--archive" => opts.archive = Some(PathBuf::from(value())),
            "--input" => opts.input = Some(PathBuf::from(value())),
            "--out" => opts.out = Some(PathBuf::from(value())),
            "--threads" => {
                let text = value();
                opts.threads = if text == "all" {
                    super::all_threads()
                } else {
                    text.parse()
                        .unwrap_or_else(|_| usage("--threads takes a number or `all`"))
                };
            }
            "--password" => opts.password = Some(value()),
            "--memory-limit" => {
                opts.memory_limit = Some(
                    value()
                        .parse()
                        .unwrap_or_else(|_| usage("--memory-limit takes bytes")),
                );
            }
            "--no-verify" => opts.no_verify = true,
            "--stream" => opts.stream = true,
            "--fed" => opts.fed = true,
            "--read" => opts.read = true,
            "--adaptive" => opts.adaptive = true,
            "--poll-ms" => {
                opts.poll_ms = value()
                    .parse()
                    .unwrap_or_else(|_| usage("--poll-ms takes milliseconds"));
            }
            "--digest" => opts.digest = true,
            "--ledger" => opts.ledger = true,
            "--unordered" => opts.unordered = true,
            "--folders" => opts.folders = true,
            "--coded-only" => opts.coded_only = true,
            "--copy" => opts.copy = true,
            "--by-offset" => {
                opts.by_offset = true;
                opts.unordered = true;
            }
            "--engine" => opts.engine = value(),
            "--level" => {
                opts.level = value()
                    .parse()
                    .unwrap_or_else(|_| usage("--level takes 0-9"));
            }
            "--non-solid" => opts.non_solid = true,
            "--route" => opts.route = value(),
            "--store" => opts.store = true,
            "--store-incompressible" => opts.store_incompressible = true,
            "--lz4-frame" => {
                opts.lz4_frame = Some(
                    value()
                        .parse()
                        .ok()
                        .filter(|&bytes| bytes > 0)
                        .unwrap_or_else(|| usage("--lz4-frame takes bytes")),
                );
            }
            "--encode-memory-limit" => {
                opts.encode_memory_limit = Some(
                    value()
                        .parse()
                        .unwrap_or_else(|_| usage("--encode-memory-limit takes bytes")),
                );
            }
            "--filter" => {
                opts.filter = value();
                if filter_before(&opts.filter).is_none() {
                    usage("--filter takes x86, arm64, delta4 or bcj2");
                }
            }
            other => usage(&format!("unknown option {other}")),
        }
    }
    if opts.by_offset && kind != "decode" {
        usage("--by-offset goes with decode");
    }
    if opts.walks() {
        if !["decode", "extract"].contains(&kind) {
            usage(&format!("{kind} does not take --unordered or --folders"));
        }
        if kind == "decode" && opts.out.is_some() {
            usage("decode does not take --out");
        }
        if opts.unordered && opts.folders {
            usage("--folders is a walk of its own");
        }
        if opts.stream || opts.adaptive || opts.ledger || opts.engine == "upstream" {
            usage(
                "--unordered and --folders do not go with --stream, --adaptive, --ledger or upstream",
            );
        }
    } else if kind == "extract" && (opts.no_verify || opts.digest) {
        // The reader runs as `ArchiveReader::open_with_limits` leaves it.
        usage("extract takes --no-verify and --digest with --unordered or --folders only");
    }
    if opts.read && (kind != "decode" || opts.walks() || opts.engine == "upstream") {
        usage("--read goes with the ordered decode of --engine turbo");
    }
    if opts.fed && ((kind != "decode" && !opts.walks()) || opts.engine == "upstream") {
        usage("--fed goes with a decode, --unordered or --folders of --engine turbo");
    }
    if opts.fed && opts.by_offset {
        usage("--by-offset needs a complete input, which --fed does not say it has");
    }
    if opts.encode_memory_limit.is_some()
        && (!["encode", "tree"].contains(&kind) || opts.engine == "upstream")
    {
        usage("--encode-memory-limit goes with encode and tree of --engine turbo");
    }
    if opts.store_incompressible
        && !(kind == "tree"
            || kind == "encode"
                && opts.non_solid
                && opts.filter.is_empty()
                && opts.engine != "upstream")
    {
        usage(
            "--store-incompressible goes with tree, and with encode --non-solid of --engine turbo without --filter",
        );
    }
    if opts.lz4_frame.is_some() && kind != "tree" {
        usage("--lz4-frame goes with tree");
    }
    if opts.copy && !opts.unordered {
        usage("--copy goes with --unordered");
    }
    if opts.coded_only && !opts.unordered {
        usage("--coded-only goes with --unordered");
    }
    opts
}

type Fields = Vec<(&'static str, Json)>;

enum Json {
    Bool(bool),
    Int(u64),
    Float(f64),
    Str(String),
    Ints(Vec<u64>),
}

fn render(fields: &Fields) -> String {
    let mut out = String::from("{");
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&quote(key));
        out.push(':');
        match value {
            Json::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
            Json::Int(value) => out.push_str(&value.to_string()),
            Json::Float(value) => out.push_str(&format!("{value:.6}")),
            Json::Str(value) => out.push_str(&quote(value)),
            Json::Ints(values) => {
                let items: Vec<String> = values.iter().map(u64::to_string).collect();
                out.push('[');
                out.push_str(&items.join(","));
                out.push(']');
            }
        }
    }
    out.push('}');
    out
}

fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn str(value: &str) -> Json {
    Json::Str(value.to_string())
}

/// The `Cargo.lock` this binary was built against.
const CARGO_LOCK: &[u8] = include_bytes!("../../../Cargo.lock");

/// The SHA-256 of [`CARGO_LOCK`], lower-case hex: the same digest the harness
/// takes of a checkout's `Cargo.lock`, to tell whether that checkout built
/// this binary. CRLF line endings are read as LF, as the harness reads them,
/// so a binary built from a CRLF checkout carries the digest of the same lock
/// checked out with LF. Taken by the crate's own backend, so the
/// `native-crypto` build does not carry AWS-LC's SHA-256 beside RustCrypto's
/// for this one digest.
fn cargo_lock_sha256() -> String {
    let lf: Vec<u8> = CARGO_LOCK
        .iter()
        .enumerate()
        .filter(|&(at, &byte)| !(byte == b'\r' && CARGO_LOCK.get(at + 1) == Some(&b'\n')))
        .map(|(_, &byte)| byte)
        .collect();
    sevenz_turbo::sha256(&lf)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The `[[package]]` entries of [`CARGO_LOCK`], as `(name, version)`.
fn locked_packages() -> impl Iterator<Item = (&'static str, &'static str)> {
    let lock = std::str::from_utf8(CARGO_LOCK).unwrap_or_default();
    let mut lines = lock.lines().map(str::trim);
    std::iter::from_fn(move || {
        loop {
            let name = lines
                .next()?
                .strip_prefix("name = \"")
                .and_then(|rest| rest.strip_suffix('"'));
            let Some(name) = name else { continue };
            let version = lines
                .next()?
                .strip_prefix("version = \"")
                .and_then(|rest| rest.strip_suffix('"'));
            if let Some(version) = version {
                return Some((name, version));
            }
        }
    })
}

/// The version locked for `name`: the first, if the lock carries two.
fn locked_version(name: &str) -> Option<&'static str> {
    locked_packages()
        .find(|(locked, _)| *locked == name)
        .map(|(_, v)| v)
}

/// `name version` for every `ppmd-*` package locked, sorted: the PPMd engine
/// the crate links (`ppmd-turbo`) and the one upstream `sevenz-rust2` brings
/// with it (`ppmd-rust`), read from the lock so that neither is hard-coded.
fn locked_ppmd_crates() -> Vec<String> {
    let mut crates: Vec<String> = locked_packages()
        .filter(|(name, _)| name.starts_with("ppmd-"))
        .map(|(name, version)| format!("{name} {version}"))
        .collect();
    crates.sort();
    crates.dedup();
    crates
}

/// What the binary is: the crate version, the cryptography backend and LZMA
/// encoder the build selected, the Cargo profile it was built under, the
/// commit and `Cargo.lock` it was built from and whether its sources had
/// uncommitted changes then, and the versions locked when it was built.
fn version() -> Fields {
    vec![
        ("decode_bench", str(env!("CARGO_PKG_VERSION"))),
        ("crypto_backend", str(sevenz_turbo::crypto_backend())),
        ("lzma_encoder", str(sevenz_turbo::lzma_encoder())),
        ("build_profile", str(env!("DECODE_BENCH_PROFILE"))),
        ("git_commit", str(env!("DECODE_BENCH_GIT_COMMIT"))),
        ("git_dirty", str(env!("DECODE_BENCH_GIT_DIRTY"))),
        ("cargo_lock_sha256", Json::Str(cargo_lock_sha256())),
        (
            "sevenz_turbo",
            str(env!("DECODE_BENCH_SEVENZ_TURBO_VERSION")),
        ),
        ("lzma_turbo", str(env!("DECODE_BENCH_LZMA_TURBO_VERSION"))),
        (
            "sevenz_rust2",
            str(env!("DECODE_BENCH_SEVENZ_RUST2_VERSION")),
        ),
        ("aws_lc_rs", str(env!("DECODE_BENCH_AWS_LC_RS_VERSION"))),
        ("crc_turbo", str(env!("DECODE_BENCH_CRC_TURBO_VERSION"))),
        // Every PPMd crate the lock carries, by name, so the field means the
        // same thing before and after the PPMd engine changes crates.
        ("ppmd_crates", Json::Str(locked_ppmd_crates().join(", "))),
        (
            "ppmd_turbo",
            str(locked_version("ppmd-turbo").unwrap_or("absent")),
        ),
        (
            "available_parallelism",
            Json::Int(u64::from(super::all_threads())),
        ),
    ]
}

/// Where a decode's bytes go: counted, and digested only when `--digest`
/// asked, so a timed row does no work on the output that `7zz t` does not.
/// The decode's [`Output`] as a writer, noting the parallel decoder's
/// progress at each piece as the read loop it replaces did at each read.
struct DirectSink<'a> {
    out: Output,
    handle: &'a sevenz_turbo::Lzma2Handle,
    max_spawned: u32,
    parallel_seen: bool,
    /// The entry being written, digested on its own for `digest_entries`.
    entry: Option<Sink>,
}

impl std::io::Write for DirectSink<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.out.update(bytes);
        if let Some(entry) = &mut self.entry {
            entry.update(bytes);
        }
        if let Some(progress) = self.handle.progress() {
            self.parallel_seen = true;
            self.max_spawned = self.max_spawned.max(progress.spawned_threads);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Output {
    bytes: u64,
    digest: Option<Sink>,
}

impl Output {
    fn new(digest: bool) -> Self {
        Self {
            bytes: 0,
            digest: digest.then(Sink::default),
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        self.bytes += bytes.len() as u64;
        if let Some(sink) = &mut self.digest {
            sink.update(bytes);
        }
    }

    fn drain<R: Read + ?Sized>(&mut self, reader: &mut R, buf: &mut [u8]) -> std::io::Result<()> {
        loop {
            let read = reader.read(buf)?;
            if read == 0 {
                return Ok(());
            }
            self.update(&buf[..read]);
        }
    }

    /// `bytes_out`, and `digest` when one was taken.
    fn fields(self, fields: &mut Fields) {
        fields.push(("bytes_out", Json::Int(self.bytes)));
        if let Some(mut sink) = self.digest {
            fields.push(("digest", Json::Str(format!("{:016x}", sink.finish()))));
        }
    }
}

/// One entry's part of `digest_entries`: the digest of its bytes, hashed with
/// its index. The parts are summed, which is what makes the whole independent
/// of the order the entries finish in.
fn keyed_digest(file_index: usize, mut bytes: Sink) -> u64 {
    let mut keyed = Sink::default();
    keyed.update(&(file_index as u64).to_le_bytes());
    keyed.update(&bytes.finish().to_le_bytes());
    keyed.finish()
}

fn archive_path(opts: &Opts) -> &PathBuf {
    opts.archive
        .as_ref()
        .unwrap_or_else(|| usage("--archive is required"))
}

fn limits(opts: &Opts) -> sevenz_turbo::ArchiveLimits {
    match opts.memory_limit {
        Some(bytes) => sevenz_turbo::ArchiveLimits::memory(bytes),
        None => sevenz_turbo::ArchiveLimits::default(),
    }
}

/// The header pass alone: open, parse, and walk every entry's name, size and
/// CRC, which is what `7zz l` does.
fn list(opts: &Opts) -> Result<Fields, String> {
    let path = archive_path(opts);
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let started = Instant::now();
    let archive = sevenz_turbo::Archive::read_with_limits(
        &mut file,
        &fork_password(opts.password.as_deref()),
        &limits(opts),
    )
    .map_err(|e| e.to_string())?;
    let mut names = 0u64;
    let mut bytes = 0u64;
    let mut crcs = 0u64;
    for entry in &archive.files {
        names += entry.name.len() as u64;
        bytes += entry.size;
        if entry.has_crc {
            crcs += 1;
        }
    }
    let parse = started.elapsed().as_secs_f64();
    let memory = archive.decoder_memory_estimate().unwrap_or(0);
    Ok(vec![
        ("entries", Json::Int(archive.files.len() as u64)),
        ("blocks", Json::Int(archive.blocks.len() as u64)),
        ("bytes_out", Json::Int(bytes)),
        ("name_bytes", Json::Int(names)),
        ("crcs", Json::Int(crcs)),
        ("parse_seconds", Json::Float(parse)),
        ("decoder_memory_estimate", Json::Int(memory)),
    ])
}

/// A full decode through this crate, every entry drained into [`Output`].
///
/// `--stream` is the streaming consumer's path rather than the convenience
/// one: the header is parsed once, each block's pack-stream ranges and
/// sub-stream sizes are asked of the parsed archive, every block is decoded
/// through `ArchiveReader::block_decoder` on the same source, and each file's
/// CRC-32 is taken from the sub-stream hook rather than recomputed.
/// How often the adaptive lane's governor looks at the decode: the interval
/// weaver's direct-unpack chase polls at.
const ADAPTIVE_POLL_MS: u64 = 100;

/// The adaptive lane's governor: weaver's chase decode. The reader starts at
/// one thread with the adaptive coder engaged, and a thread beside it polls
/// the decode and sets the ceiling to one more than the complete runs waiting,
/// up to `--threads`. Weaver also pays for each widening from a shared memory
/// budget first; this lane leaves that out, so it shows the decoder's side of
/// the chase on an archive that is all there.
struct Governor {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    widest: std::sync::Arc<std::sync::atomic::AtomicU32>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Governor {
    fn start(handle: sevenz_turbo::Lzma2Handle, ceiling: u32, poll: std::time::Duration) -> Self {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
        let stop = Arc::new(AtomicBool::new(false));
        let widest = Arc::new(AtomicU32::new(1));
        let thread = (ceiling > 1).then(|| {
            let (stop, widest) = (Arc::clone(&stop), Arc::clone(&widest));
            std::thread::spawn(move || {
                let mut applied = 1u32;
                while !stop.load(Ordering::Acquire) {
                    std::thread::park_timeout(poll);
                    let Some(progress) = handle.progress() else {
                        continue;
                    };
                    let target = u32::try_from(progress.pending_runs)
                        .unwrap_or(u32::MAX)
                        .saturating_add(1)
                        .clamp(1, ceiling);
                    if target != applied {
                        handle.set_threads(target);
                        applied = target;
                        widest.fetch_max(target, Ordering::AcqRel);
                    }
                }
            })
        });
        Self {
            stop,
            widest,
            thread,
        }
    }

    /// Stops the governor and returns the widest ceiling it set.
    fn finish(mut self) -> u32 {
        self.stop_thread();
        self.widest.load(std::sync::atomic::Ordering::Acquire)
    }

    fn stop_thread(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

impl Drop for Governor {
    fn drop(&mut self) {
        self.stop_thread();
    }
}

fn decode_turbo(opts: &Opts) -> Result<Fields, String> {
    use std::io::Write as _;

    let path = archive_path(opts);
    let file = File::open(path).map_err(|e| e.to_string())?;
    let started = Instant::now();
    // A second handle as the positional source, the way `ArchiveReader::open`
    // sets one up, so that independent folders decode in parallel.
    let positional = file.try_clone().map_err(|e| e.to_string())?;
    let mut reader = sevenz_turbo::ArchiveReader::with_limits(
        file,
        fork_password(opts.password.as_deref()),
        limits(opts),
    )
    .map_err(|e| e.to_string())?;
    reader.set_positional_source(positional);
    // Retained fixtures are complete local files, as with ArchiveReader::open.
    // The stream flag changes entry delivery, not download availability.
    reader.set_input_complete(!opts.fed);
    let parse = started.elapsed().as_secs_f64();
    let ceiling = opts.threads.max(1);
    if opts.adaptive {
        reader.set_adaptive_lzma2(ceiling > 1);
        reader.set_threads(1);
    } else {
        reader.set_threads(ceiling);
    }
    reader.set_verify_checksums(!opts.no_verify);
    let handle = reader.lzma2_handle();
    if opts.ledger {
        handle.keep_ledger();
    }
    let governor = opts.adaptive.then(|| {
        Governor::start(
            handle.clone(),
            ceiling,
            std::time::Duration::from_millis(opts.poll_ms),
        )
    });

    // The entries are written to the sink from the decoder's own output, as
    // 7-Zip writes from its block buffer: there is no buffer here to read
    // them into, except under `--read`.
    let mut read_buf = vec![0; if opts.read { READ_LEN } else { 0 }];
    let mut sink = DirectSink {
        out: Output::new(opts.digest),
        handle: &handle,
        max_spawned: 0,
        parallel_seen: false,
        entry: None,
    };
    let mut entries = 0u64;
    // The index of each entry the ordered walk hands over. The streaming lane
    // leaves out the entries of no folder, so it takes no such digest.
    let mut order = (opts.digest && !opts.stream).then(|| reader.entry_order().into_iter());
    let mut digest_entries = 0u64;
    let mut each = |entry: &sevenz_turbo::ArchiveEntry,
                    rd: &mut dyn sevenz_turbo::EntryRead|
     -> Result<bool, sevenz_turbo::Error> {
        let file_index = order.as_mut().and_then(Iterator::next);
        if !entry.is_directory() {
            entries += 1;
            sink.entry = file_index.map(|_| Sink::default());
            if opts.read {
                loop {
                    let n = match rd.read(&mut read_buf) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e.into()),
                    };
                    sink.write_all(&read_buf[..n])?;
                }
            } else {
                rd.write_rest(&mut sink)?;
            }
            if let (Some(file_index), Some(bytes)) = (file_index, sink.entry.take()) {
                digest_entries = digest_entries.wrapping_add(keyed_digest(file_index, bytes));
            }
        }
        Ok(true)
    };

    let blocks = reader.archive().blocks.len() as u64;
    let mut pack_ranges = 0u64;
    let mut sub_streams = 0u64;
    let reported = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(usize, u32)>::new()));
    let mut expected = std::collections::BTreeMap::new();
    if opts.stream {
        let sink = std::sync::Arc::clone(&reported);
        reader.set_sub_stream_complete_hook(move |done| {
            // The CRC-32 the decoder already verified; a consumer reporting
            // per-file integrity takes it from here. The pair is checked
            // against the header once the decode is done.
            if let Ok(mut reported) = sink.lock() {
                reported.push((done.sub_stream_index, done.crc32));
            }
        });
        for block in 0..reader.archive().blocks.len() {
            pack_ranges += reader.archive().block_pack_streams(block).len() as u64;
            let streams = reader.archive().block_sub_streams(block);
            sub_streams += streams.len() as u64;
            for stream in streams {
                if let Some(crc) = stream.crc {
                    expected.insert(stream.index, crc);
                }
            }
            let decoder = reader.block_decoder(block).map_err(|e| e.to_string())?;
            decoder
                .for_each_entries_direct(&mut each)
                .map_err(|e| e.to_string())?;
        }
    } else {
        reader
            .for_each_entries_direct(&mut each)
            .map_err(|e| e.to_string())?;
    }
    let DirectSink {
        out: sink,
        max_spawned,
        parallel_seen,
        ..
    } = sink;
    let widest = governor.map(Governor::finish);
    let crcs_reported = if opts.stream {
        let reported = reported
            .lock()
            .map_err(|_| "the sub-stream hook panicked".to_string())?;
        check_reported_crcs(&expected, &reported, !opts.no_verify)?;
        reported.len() as u64
    } else {
        0
    };
    let mut fields = vec![
        ("engine", str("sevenz-turbo")),
        ("crypto_backend", str(sevenz_turbo::crypto_backend())),
        ("threads", Json::Int(u64::from(opts.threads.max(1)))),
        ("entries", Json::Int(entries)),
        ("blocks", Json::Int(blocks)),
    ];
    sink.fields(&mut fields);
    if opts.digest && !opts.stream {
        fields.push((
            "digest_entries",
            Json::Str(format!("{digest_entries:016x}")),
        ));
    }
    fields.extend([
        ("parse_seconds", Json::Float(parse)),
        ("verify", Json::Bool(!opts.no_verify)),
        ("parallel_path", Json::Bool(parallel_seen)),
        ("max_spawned_threads", Json::Int(u64::from(max_spawned))),
    ]);
    if let Some(limit) = opts.memory_limit {
        fields.push(("memory_limit", Json::Int(limit)));
    }
    if let Some(widest) = widest {
        fields.push(("adaptive", Json::Bool(true)));
        fields.push(("widest_threads", Json::Int(u64::from(widest))));
    }
    if opts.read {
        fields.push(("read", Json::Bool(true)));
    }
    if opts.fed {
        fields.push(("fed", Json::Bool(true)));
    }
    if opts.stream {
        fields.push(("stream", Json::Bool(true)));
        fields.push(("pack_ranges", Json::Int(pack_ranges)));
        fields.push(("sub_streams", Json::Int(sub_streams)));
        fields.push(("crcs_reported", Json::Int(crcs_reported)));
    }
    if let Some(ledger) = handle.ledger() {
        ledger_fields(&ledger, &mut fields);
    }
    Ok(fields)
}

/// A full extraction to `--out` through `ArchiveReader::extract_to`, on the
/// reader `ArchiveReader::open` gives.
///
/// No `Lzma2Handle` is taken and no hook is set: either would send a parallel
/// extraction down a different path from the one a consumer gets. `entries`
/// and `bytes_out` come from the parsed header, as the sizes of the files the
/// extraction wrote, so that counting them costs the extraction nothing.
fn extract(opts: &Opts) -> Result<Fields, String> {
    let path = archive_path(opts);
    let out = opts
        .out
        .as_ref()
        .unwrap_or_else(|| usage("--out is required"));
    missing_or_empty(out)?;

    let threads = opts.threads.max(1);
    let started = Instant::now();
    let mut reader = sevenz_turbo::ArchiveReader::open_with_limits(
        path,
        fork_password(opts.password.as_deref()),
        limits(opts),
    )
    .map_err(|e| e.to_string())?;
    let parse = started.elapsed().as_secs_f64();
    reader.set_threads(threads);
    reader.extract_to(out).map_err(|e| e.to_string())?;

    let archive = reader.archive();
    let files = || archive.files.iter().filter(|file| !file.is_directory());
    let mut fields = vec![
        ("engine", str("sevenz-turbo")),
        ("git_commit", str(env!("DECODE_BENCH_GIT_COMMIT"))),
        ("git_dirty", str(env!("DECODE_BENCH_GIT_DIRTY"))),
        ("crypto_backend", str(sevenz_turbo::crypto_backend())),
        ("threads", Json::Int(u64::from(threads))),
        ("entries", Json::Int(files().count() as u64)),
        ("blocks", Json::Int(archive.blocks.len() as u64)),
        ("bytes_out", Json::Int(files().map(|file| file.size).sum())),
        ("parse_seconds", Json::Float(parse)),
        ("verify", Json::Bool(true)),
        by_offset(reader.folders_decoded_by_offset()),
        by_offset_folders(reader.folders_decoded_by_offset()),
    ];
    if let Some(limit) = opts.memory_limit {
        fields.push(("memory_limit", Json::Int(limit)));
    }
    Ok(fields)
}

/// Whether any folder was decoded by offset, as opposed to asked for so.
fn by_offset(folders: u64) -> (&'static str, Json) {
    ("by_offset", Json::Bool(folders > 0))
}

fn by_offset_folders(folders: u64) -> (&'static str, Json) {
    ("by_offset_folders", Json::Int(folders))
}

/// Refuses an `--out` that is anything but missing or an empty directory.
fn missing_or_empty(out: &Path) -> Result<(), String> {
    match std::fs::read_dir(out) {
        Ok(mut dir) => match dir.next() {
            Some(_) => Err(format!("--out {} is not empty", out.display())),
            None => Ok(()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("--out {}: {e}", out.display())),
    }
}

type UnorderedReader = sevenz_turbo::ArchiveReader<sevenz_turbo::ReadAtCursor<File>>;

/// The reader as Weaver's 7z run opens it: one positional source, read by a
/// cursor for the header and handed to the reader for its workers; the end
/// header held to the memory limit as well as to its own; every other limit
/// the default. No handle or hook is taken. The archive is a whole file here,
/// so the reader is told that its input is complete, which Weaver has to say
/// for itself; `--fed` leaves it unsaid. Weaver may also lend the decoder its
/// windows and lower the thread count to fit them; that is left out.
fn open_unordered(opts: &Opts) -> Result<UnorderedReader, sevenz_turbo::Error> {
    let file = std::sync::Arc::new(File::open(archive_path(opts))?);
    let mut limits = limits(opts);
    limits.max_end_header_bytes = limits.max_end_header_bytes.min(limits.memory_limit_bytes);
    let password = fork_password(opts.password.as_deref());
    let mut cursor = sevenz_turbo::ReadAtCursor::new(std::sync::Arc::clone(&file));
    let archive = sevenz_turbo::Archive::read_with_limits(&mut cursor, &password, &limits)?;
    let mut reader =
        sevenz_turbo::ArchiveReader::from_archive_with_limits(archive, cursor, password, limits)?;
    reader.set_positional_source(file);
    reader.set_threads(opts.threads.max(1));
    reader.set_verify_checksums(!opts.no_verify);
    reader.set_input_complete(!opts.fed);
    Ok(reader)
}

/// What an unordered walk handed over, counted once a piece.
#[derive(Default)]
struct Pieces {
    entries: u64,
    bytes: u64,
    count: u64,
    largest: u64,
}

impl Pieces {
    fn add(&mut self, bytes: &[u8]) {
        let len = bytes.len() as u64;
        self.bytes += len;
        self.count += 1;
        self.largest = self.largest.max(len);
    }

    fn fields(
        &self,
        opts: &Opts,
        reader: &UnorderedReader,
        parse: f64,
        folders: Option<Folders>,
    ) -> Fields {
        let handoff = if sends(opts) { "copy" } else { "count" };
        let mut fields = vec![
            ("engine", str("sevenz-turbo")),
            ("git_commit", str(env!("DECODE_BENCH_GIT_COMMIT"))),
            ("git_dirty", str(env!("DECODE_BENCH_GIT_DIRTY"))),
            ("crypto_backend", str(sevenz_turbo::crypto_backend())),
            ("unordered", Json::Bool(opts.unordered)),
            by_offset(reader.folders_decoded_by_offset()),
            by_offset_folders(reader.folders_decoded_by_offset()),
            ("fed", Json::Bool(opts.fed)),
            ("coded_only", Json::Bool(opts.coded_only)),
            ("handoff", str(handoff)),
            ("threads", Json::Int(u64::from(opts.threads.max(1)))),
            ("entries", Json::Int(self.entries)),
            ("blocks", Json::Int(reader.archive().blocks.len() as u64)),
            ("bytes_out", Json::Int(self.bytes)),
            ("pieces", Json::Int(self.count)),
            ("largest_piece", Json::Int(self.largest)),
            ("parse_seconds", Json::Float(parse)),
            ("verify", Json::Bool(!opts.no_verify)),
        ];
        if let Some(limit) = opts.memory_limit {
            fields.push(("memory_limit", Json::Int(limit)));
        }
        if let Some(folders) = folders {
            fields.push(("folders_decoded", Json::Int(folders.decoded)));
            fields.push(("folders_skipped", Json::Int(folders.skipped)));
        }
        fields
    }
}

/// Whether the pieces go to another thread. An extract's always do.
fn sends(opts: &Opts) -> bool {
    opts.out.is_some() || opts.copy || opts.folders || opts.coded_only
}

/// What either walk tells its callback.
enum Walked<'a> {
    Begin {
        file_index: usize,
        entry: &'a sevenz_turbo::ArchiveEntry,
    },
    Piece {
        file_index: usize,
        offset: u64,
        bytes: &'a [u8],
    },
    End {
        file_index: usize,
    },
}

impl<'a> Walked<'a> {
    fn of(event: sevenz_turbo::UnorderedEntry<'a>) -> Option<Self> {
        use sevenz_turbo::UnorderedEntry;
        Some(match event {
            UnorderedEntry::Begin { file_index, entry } => Walked::Begin { file_index, entry },
            UnorderedEntry::Data {
                file_index,
                offset,
                bytes,
            } => Walked::Piece {
                file_index,
                offset,
                bytes,
            },
            UnorderedEntry::End { file_index } => Walked::End { file_index },
            _ => return None,
        })
    }
}

/// How many folders `--folders` or `--coded-only` decoded and left to the
/// store.
#[derive(Clone, Copy, Default)]
struct Folders {
    decoded: u64,
    skipped: u64,
}

/// The walk the options ask for, until `each` says to stop. Says how many
/// folders were decoded when the walk picks them.
fn walk<F>(
    opts: &Opts,
    reader: &mut UnorderedReader,
    mut each: F,
) -> Result<Option<Folders>, sevenz_turbo::Error>
where
    F: FnMut(Walked<'_>) -> Result<bool, sevenz_turbo::Error>,
{
    if opts.folders {
        return walk_folders(reader, &mut each).map(Some);
    }
    let each =
        |event: sevenz_turbo::UnorderedEntry<'_>| Walked::of(event).map_or(Ok(true), &mut each);
    if opts.coded_only {
        let blocks = &reader.archive().blocks;
        let coded: Vec<usize> = (0..blocks.len())
            .filter(|&folder| !is_stored(&blocks[folder]))
            .collect();
        let folders = Folders {
            decoded: coded.len() as u64,
            skipped: (blocks.len() - coded.len()) as u64,
        };
        if opts.by_offset {
            reader.for_each_entries_by_offset_in(&coded, each)?;
        } else {
            reader.for_each_entries_unordered_in(&coded, each)?;
        }
        return Ok(Some(folders));
    }
    if opts.by_offset {
        reader.for_each_entries_by_offset(each)?;
    } else {
        reader.for_each_entries_unordered(each)?;
    }
    Ok(None)
}

/// Weaver's walk of a set that mixes stored and coded folders: each coded
/// folder in turn through a `block_decoder` of its own, its entries begun,
/// written on and ended. Entries of no folder are not met, as Weaver's store
/// makes them.
fn walk_folders<F>(
    reader: &mut UnorderedReader,
    each: &mut F,
) -> Result<Folders, sevenz_turbo::Error>
where
    F: FnMut(Walked<'_>) -> Result<bool, sevenz_turbo::Error>,
{
    let first = reader.archive().stream_map.block_first_file_index.clone();
    let mut folders = Folders::default();
    for (folder, &first) in first.iter().enumerate() {
        if is_stored(&reader.archive().blocks[folder]) {
            folders.skipped += 1;
            continue;
        }
        folders.decoded += 1;
        let mut next = first;
        let go_on = reader
            .block_decoder(folder)?
            .for_each_entries_direct(&mut |entry, read| {
                let file_index = next;
                next += 1;
                if !each(Walked::Begin { file_index, entry })? {
                    return Ok(false);
                }
                let mut out = PieceWriter {
                    each: &mut *each,
                    file_index,
                    offset: 0,
                    stopped: None,
                };
                let written = read.write_rest(&mut out);
                if let Some(answer) = out.stopped.take() {
                    return answer.map(|()| false);
                }
                written?;
                each(Walked::End { file_index })
            })?;
        if !go_on {
            break;
        }
    }
    Ok(folders)
}

/// Whether Weaver's store streams the folder itself: Copy, or AES and Copy,
/// one stream in and one out of each.
fn is_stored(block: &sevenz_turbo::Block) -> bool {
    use sevenz_turbo::EncoderMethod;
    const COPY: &[u8] = EncoderMethod::ID_COPY;
    const AES: &[u8] = EncoderMethod::ID_AES256_SHA256;
    let methods: Vec<&[u8]> = block
        .ordered_coder_iter()
        .map(|(_, coder)| coder.encoder_method_id())
        .collect();
    block
        .coders
        .iter()
        .all(|coder| coder.num_input_streams() == 1 && coder.num_output_streams() == 1)
        && [&[COPY][..], &[AES, COPY], &[COPY, AES]].contains(&&methods[..])
}

/// An entry's bytes as the decoder writes them on, each write one piece.
struct PieceWriter<'a, F> {
    each: &'a mut F,
    file_index: usize,
    offset: u64,
    /// The callback's own error, or its wish to stop.
    stopped: Option<Result<(), sevenz_turbo::Error>>,
}

impl<F> std::io::Write for PieceWriter<'_, F>
where
    F: FnMut(Walked<'_>) -> Result<bool, sevenz_turbo::Error>,
{
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let answer = (self.each)(Walked::Piece {
            file_index: self.file_index,
            offset: self.offset,
            bytes,
        });
        self.offset += bytes.len() as u64;
        self.stopped = match answer {
            Ok(true) => return Ok(bytes.len()),
            Ok(false) => Some(Ok(())),
            Err(error) => Some(Err(error)),
        };
        Err(std::io::Error::other("the walk stopped"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The entries begun and not ended, each with its own digest, and the sum of
/// the ended ones': folders decoded side by side interleave, and an end can
/// come late.
#[derive(Default)]
struct EntryDigests {
    open: std::collections::HashMap<usize, Sink>,
    /// The pieces that came before one that goes before them, by entry and
    /// offset, when the walk may do that.
    early: Option<std::collections::BTreeMap<(usize, u64), Vec<u8>>>,
    sum: u64,
}

impl EntryDigests {
    fn new(by_offset: bool) -> Self {
        Self {
            early: by_offset.then(Default::default),
            ..Self::default()
        }
    }

    fn begin(&mut self, file_index: usize) {
        self.open.insert(file_index, Sink::default());
    }

    fn piece(
        &mut self,
        file_index: usize,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), sevenz_turbo::Error> {
        let sink = self.open.get_mut(&file_index).ok_or(OUT_OF_ORDER)?;
        if sink.bytes != offset {
            return match &mut self.early {
                Some(early) if offset > sink.bytes => {
                    early.insert((file_index, offset), bytes.to_vec());
                    Ok(())
                }
                _ => Err(OUT_OF_ORDER),
            };
        }
        sink.update(bytes);
        if let Some(early) = &mut self.early {
            while let Some(bytes) = early.remove(&(file_index, sink.bytes)) {
                sink.update(&bytes);
            }
        }
        Ok(())
    }

    fn end(&mut self, file_index: usize) {
        if let Some(sink) = self.open.remove(&file_index) {
            self.sum = self.sum.wrapping_add(keyed_digest(file_index, sink));
        }
    }

    fn field(&self, fields: &mut Fields) -> Result<(), String> {
        if !self.open.is_empty() {
            return Err(format!("{} entries never ended", self.open.len()));
        }
        if self.early.as_ref().is_some_and(|early| !early.is_empty()) {
            return Err("an entry ended with bytes missing".into());
        }
        fields.push(("digest_entries", Json::Str(format!("{:016x}", self.sum))));
        Ok(())
    }
}

/// A full decode on one of Weaver's walks. Each piece is counted and dropped,
/// or sent to another thread that drops it: see [`sends`]. Without `--digest`
/// nothing reads the bytes but the copy, so what is timed is the crate and
/// the handoff.
fn decode_unordered(opts: &Opts) -> Result<Fields, String> {
    let started = Instant::now();
    let mut reader = open_unordered(opts).map_err(|e| e.to_string())?;
    let parse = started.elapsed().as_secs_f64();
    if sends(opts) {
        return decode_sent(opts, &mut reader, parse);
    }

    let mut pieces = Pieces::default();
    let mut digests = EntryDigests::new(opts.by_offset);
    let folders = walk(opts, &mut reader, |event| {
        match event {
            Walked::Begin { file_index, entry } => {
                if !entry.is_directory() {
                    pieces.entries += 1;
                    if opts.digest {
                        digests.begin(file_index);
                    }
                }
            }
            Walked::Piece {
                file_index,
                offset,
                bytes,
            } => {
                pieces.add(bytes);
                if opts.digest {
                    digests.piece(file_index, offset, bytes)?;
                }
            }
            Walked::End { file_index } => digests.end(file_index),
        }
        Ok(true)
    })
    .map_err(|e| e.to_string())?;

    let mut fields = pieces.fields(opts, &reader, parse, folders);
    if opts.digest {
        digests.field(&mut fields)?;
    }
    Ok(fields)
}

/// What a decode that sends its pieces tells the thread that takes them.
enum Sent {
    Begin(usize),
    Piece {
        file_index: usize,
        offset: u64,
        bytes: Vec<u8>,
    },
    End(usize),
}

/// [`decode_unordered`] with each piece kept and sent, through a channel as
/// deep as the extract's, to a thread that digests it if asked to and frees
/// it.
fn decode_sent(opts: &Opts, reader: &mut UnorderedReader, parse: f64) -> Result<Fields, String> {
    let mut pieces = Pieces::default();
    let (send, receive) = std::sync::mpsc::sync_channel(WRITER_QUEUE);
    let digest = opts.digest;
    let by_offset = opts.by_offset;
    let (walked, taken) = std::thread::scope(|scope| {
        let taker = scope.spawn(move || {
            let mut digests = EntryDigests::new(by_offset);
            for message in receive {
                match message {
                    Sent::Begin(file_index) if digest => digests.begin(file_index),
                    Sent::Piece {
                        file_index,
                        offset,
                        bytes,
                    } if digest => digests.piece(file_index, offset, &bytes)?,
                    Sent::End(file_index) if digest => digests.end(file_index),
                    _ => {}
                }
            }
            Ok::<_, sevenz_turbo::Error>(digests)
        });
        let walked = walk(opts, reader, |event| {
            let message = match event {
                Walked::Begin { entry, .. } if entry.is_directory() => return Ok(true),
                Walked::Begin { file_index, .. } => {
                    pieces.entries += 1;
                    Sent::Begin(file_index)
                }
                Walked::Piece {
                    file_index,
                    offset,
                    bytes,
                } => {
                    pieces.add(bytes);
                    Sent::Piece {
                        file_index,
                        offset,
                        bytes: bytes.to_vec(),
                    }
                }
                Walked::End { file_index } => Sent::End(file_index),
            };
            // A thread that is gone has failed, and its error is the one told.
            Ok(send.send(message).is_ok())
        });
        drop(send);
        (walked, taker.join())
    });
    let digests = taken
        .map_err(|_| "the receiving thread panicked".to_string())?
        .map_err(|e| e.to_string())?;
    let folders = walked.map_err(|e| e.to_string())?;

    let mut fields = pieces.fields(opts, reader, parse, folders);
    if digest {
        digests.field(&mut fields)?;
    }
    Ok(fields)
}

const OUT_OF_ORDER: sevenz_turbo::Error = sevenz_turbo::Error::Other(std::borrow::Cow::Borrowed(
    "an entry's bytes did not come in order",
));

/// How many messages may wait for the writer: the capacity of the channel
/// Weaver's run speaks into.
const WRITER_QUEUE: usize = 64;

/// What the walk tells the writer thread.
enum ToWriter {
    Directory(PathBuf),
    File {
        file_index: usize,
        path: PathBuf,
        size: u64,
    },
    Piece {
        file_index: usize,
        offset: u64,
        bytes: Vec<u8>,
    },
}

/// A full extraction on one of Weaver's walks. As in Weaver, the callback
/// copies each piece whole into an allocation of its own and sends it on, and one
/// writer thread puts it in the entry's file with one write of that size. Weaver's
/// pieces pass through its job loop on the way, which also keeps the job's
/// records; here they go straight to the writer. Weaver writes at the piece's
/// offset; here the writer checks that the offset is where the file stands.
///
/// Directories are made; links and other entries that are not plain files are
/// left out, as Weaver leaves them out, and counted in `entries_skipped`. No
/// time, mode or attribute is restored.
fn extract_unordered(opts: &Opts) -> Result<Fields, String> {
    let out = opts
        .out
        .as_ref()
        .unwrap_or_else(|| usage("--out is required"));
    missing_or_empty(out)?;

    let started = Instant::now();
    let mut reader = open_unordered(opts).map_err(|e| e.to_string())?;
    let parse = started.elapsed().as_secs_f64();

    let mut pieces = Pieces::default();
    let mut skipped = 0u64;
    // Which entries are files being written: the others' bytes are dropped.
    let mut kept = vec![false; reader.archive().files.len()];
    let (send, receive) = std::sync::mpsc::sync_channel(WRITER_QUEUE);
    let digest = opts.digest;
    let (walked, written) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || write_entries(out, &receive, digest));
        let walked = walk(opts, &mut reader, |event| {
            let message = match event {
                Walked::Begin { file_index, entry } => {
                    if entry.is_anti_item() || entry.is_symlink() || !is_plain(entry) {
                        skipped += 1;
                        return Ok(true);
                    }
                    let path = out.join(relative_path(entry.name())?);
                    if entry.is_directory() {
                        ToWriter::Directory(path)
                    } else {
                        pieces.entries += 1;
                        kept[file_index] = true;
                        ToWriter::File {
                            file_index,
                            path,
                            size: entry.size(),
                        }
                    }
                }
                Walked::Piece {
                    file_index,
                    offset,
                    bytes,
                } if kept[file_index] && !bytes.is_empty() => {
                    pieces.add(bytes);
                    ToWriter::Piece {
                        file_index,
                        offset,
                        bytes: bytes.to_vec(),
                    }
                }
                _ => return Ok(true),
            };
            // A writer that is gone has failed, and its error is the one told.
            Ok(send.send(message).is_ok())
        });
        // The writer ends when nothing more can be sent.
        drop(send);
        (walked, writer.join())
    });
    let (short, digest_entries) =
        written.map_err(|_| "the writer thread panicked".to_string())??;
    let folders = walked.map_err(|e| e.to_string())?;
    if short > 0 {
        return Err(format!("{short} files are short of their size"));
    }

    let mut fields = pieces.fields(opts, &reader, parse, folders);
    fields.push(("entries_skipped", Json::Int(skipped)));
    if digest {
        fields.push((
            "digest_entries",
            Json::Str(format!("{digest_entries:016x}")),
        ));
    }
    Ok(fields)
}

/// The writer thread: makes what it is told to and writes each piece as it
/// comes. A file is let go at its last byte rather than at its entry's end,
/// which for a solid folder can come only with the folder's. Returns how many
/// files are short of their size once nothing more comes, and the files'
/// `digest_entries` if `digest` asks for it.
fn write_entries(
    out: &Path,
    messages: &std::sync::mpsc::Receiver<ToWriter>,
    digest: bool,
) -> Result<(usize, u64), String> {
    use std::io::Write as _;
    struct Open {
        file: File,
        path: PathBuf,
        at: u64,
        size: u64,
    }
    let failed = |path: &Path, e: std::io::Error| format!("{}: {e}", path.display());
    std::fs::create_dir_all(out).map_err(|e| failed(out, e))?;
    let mut open = std::collections::HashMap::<usize, Open>::new();
    let mut digests = EntryDigests::default();
    for message in messages {
        match message {
            ToWriter::Directory(path) => {
                std::fs::create_dir_all(&path).map_err(|e| failed(&path, e))?;
            }
            ToWriter::File {
                file_index,
                path,
                size,
            } => {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| failed(parent, e))?;
                }
                let file = File::create_new(&path).map_err(|e| failed(&path, e))?;
                if digest {
                    digests.begin(file_index);
                }
                if size > 0 {
                    let at = 0;
                    open.insert(
                        file_index,
                        Open {
                            file,
                            path,
                            at,
                            size,
                        },
                    );
                } else {
                    digests.end(file_index);
                }
            }
            ToWriter::Piece {
                file_index,
                offset,
                bytes,
            } => {
                let entry = open
                    .get_mut(&file_index)
                    .filter(|entry| entry.at == offset)
                    .ok_or_else(|| OUT_OF_ORDER.to_string())?;
                entry
                    .file
                    .write_all(&bytes)
                    .map_err(|e| failed(&entry.path, e))?;
                entry.at += bytes.len() as u64;
                if digest {
                    digests
                        .piece(file_index, offset, &bytes)
                        .map_err(|e| e.to_string())?;
                }
                if entry.at >= entry.size {
                    digests.end(file_index);
                    open.remove(&file_index);
                }
            }
        }
    }
    Ok((open.len(), digests.sum))
}

/// Whether Weaver takes the entry for a file or a directory: a mode that says
/// anything else (a device, a socket) is no member.
fn is_plain(entry: &sevenz_turbo::ArchiveEntry) -> bool {
    const KIND: u32 = 0o170_000;
    const FILE: u32 = 0o100_000;
    entry.is_directory()
        || entry
            .unix_mode()
            .is_none_or(|mode| matches!(mode & KIND, 0 | FILE))
}

/// An entry's name as a path that stays under `--out`. The name comes from
/// the archive, so one that is absolute, climbs, or names a drive or a stream
/// is refused. Files are made with `create_new` and no links are, so a name
/// under `--out` cannot lead out of it.
fn relative_path(name: &str) -> Result<PathBuf, sevenz_turbo::Error> {
    use std::path::Component;
    let path = Path::new(name);
    let normal = path
        .components()
        .all(|part| matches!(part, Component::Normal(_)));
    if name.is_empty() || !normal || (cfg!(windows) && name.contains(':')) {
        return Err(sevenz_turbo::Error::Other(
            format!("entry name {name:?} does not stay under --out").into(),
        ));
    }
    Ok(path.to_path_buf())
}

/// The reader's ledger of its parallel LZMA2 decode, as `ledger_*` fields.
/// Bytes are bytes and times are nanoseconds, as the library reports them.
fn ledger_fields(ledger: &sevenz_turbo::Lzma2Ledger, fields: &mut Fields) {
    fields.extend([
        ("ledger_blocks", Json::Int(ledger.blocks)),
        (
            "ledger_dictionary_bytes",
            Json::Int(ledger.dictionary_bytes),
        ),
        ("ledger_budget_bytes", Json::Int(ledger.budget_bytes)),
        ("ledger_threads", Json::Int(ledger.threads)),
        ("ledger_worker_threads", Json::Int(ledger.worker_threads)),
        ("ledger_peak_held_bytes", Json::Int(ledger.peak_held_bytes)),
        (
            "ledger_peak_queue_bytes",
            Json::Int(ledger.peak_queue_bytes),
        ),
        (
            "ledger_peak_queue_capacity_bytes",
            Json::Int(ledger.peak_queue_capacity_bytes),
        ),
        (
            "ledger_peak_spill_bytes",
            Json::Int(ledger.peak_spill_bytes),
        ),
        (
            "ledger_peak_total_bytes",
            Json::Int(ledger.peak_total_bytes),
        ),
        ("ledger_peak_runs_out", Json::Int(ledger.peak_runs_out)),
        (
            "ledger_peak_runs_pending",
            Json::Int(ledger.peak_runs_pending),
        ),
        ("ledger_runs", Json::Int(ledger.runs)),
        ("ledger_chase_bytes", Json::Int(ledger.chase_bytes)),
        ("ledger_wave_count", Json::Int(ledger.wave_count)),
        ("ledger_wave_runs", Json::Ints(ledger.wave_runs.clone())),
        (
            "ledger_wave_runs_out",
            Json::Ints(ledger.wave_runs_out.clone()),
        ),
        ("ledger_refused_feeds", Json::Int(ledger.refused_feeds)),
        (
            "ledger_refused_at_boundary",
            Json::Int(ledger.refused_at_boundary),
        ),
        (
            "ledger_refused_at_boundary_busy",
            Json::Int(ledger.refused_at_boundary_busy),
        ),
        (
            "ledger_refused_at_boundary_small",
            Json::Int(ledger.refused_at_boundary_small),
        ),
        (
            "ledger_refused_at_boundary_bytes",
            Json::Int(ledger.refused_at_boundary_bytes),
        ),
        ("ledger_refused_mid_run", Json::Int(ledger.refused_mid_run)),
        (
            "ledger_refused_run_pending",
            Json::Int(ledger.refused_run_pending),
        ),
        ("ledger_gate_refusals", Json::Int(ledger.gate_refusals)),
        ("ledger_backlog_stops", Json::Int(ledger.backlog_stops)),
        ("ledger_waits", Json::Int(ledger.waits)),
        (
            "ledger_wait_nanos_by_runs_out",
            Json::Ints(ledger.wait_nanos_by_runs_out.clone()),
        ),
    ]);
}

/// The streaming lane's check of the sub-stream hook: with verification on,
/// it fired exactly once for every sub-stream the header records a CRC-32 for,
/// with that CRC. A hook that stops firing, fires twice, or hands over a
/// different number fails the row instead of passing it as healthy.
fn check_reported_crcs(
    expected: &std::collections::BTreeMap<usize, u32>,
    reported: &[(usize, u32)],
    verify: bool,
) -> Result<(), String> {
    if !verify {
        return Ok(());
    }
    let mut seen = std::collections::BTreeSet::new();
    for &(index, crc) in reported {
        match expected.get(&index) {
            None => {
                return Err(format!(
                    "sub-stream hook reported unexpected sub-stream {index}"
                ));
            }
            Some(&want) if want != crc => {
                return Err(format!(
                    "sub-stream hook reported CRC {crc:08x} for sub-stream {index}, the header records {want:08x}"
                ));
            }
            Some(_) => {}
        }
        if !seen.insert(index) {
            return Err(format!("sub-stream hook reported sub-stream {index} twice"));
        }
    }
    if seen.len() != expected.len() {
        return Err(format!(
            "sub-stream hook reported {} of the {} sub-streams with a CRC",
            seen.len(),
            expected.len()
        ));
    }
    Ok(())
}

/// The same decode through upstream `sevenz-rust2`, the secondary reference,
/// with the archive read through [`UpstreamInput`] rather than the bare
/// `File` its own `ArchiveReader::open` uses.
fn decode_upstream(opts: &Opts) -> Result<Fields, String> {
    let path = archive_path(opts);
    let file = UpstreamInput::open(path).map_err(|e| e.to_string())?;
    let password = opts
        .password
        .as_deref()
        .map_or_else(sevenz_rust2::Password::empty, sevenz_rust2::Password::from);
    let mut reader = sevenz_rust2::ArchiveReader::new(file, password).map_err(|e| e.to_string())?;
    reader.set_thread_count(opts.threads.max(1));
    let mut sink = Output::new(opts.digest);
    let mut buf = vec![0u8; 1 << 20];
    let mut entries = 0u64;
    reader
        .for_each_entries(|entry, rd| {
            if !entry.is_directory() {
                entries += 1;
                sink.drain(rd, &mut buf)?;
            }
            Ok(true)
        })
        .map_err(|e| e.to_string())?;
    let mut fields = vec![
        ("engine", str("sevenz-rust2")),
        ("threads", Json::Int(u64::from(opts.threads.max(1)))),
        ("entries", Json::Int(entries)),
    ];
    sink.fields(&mut fields);
    Ok(fields)
}

/// The block size `7zz` uses for a multi-threaded LZMA2 encode when none is
/// given: four dictionaries, between 1 MiB and 256 MiB. Using the same one
/// makes the size ratio against `7zz a -mmt=N` a like-for-like comparison.
fn mt_block_size(dict: u32) -> u64 {
    (u64::from(dict) * 4).clamp(1 << 20, 256 << 20)
}

/// One regular file under an encode's `--input`.
struct Member {
    path: PathBuf,
    /// The archive name: the path relative to `--input`.
    name: String,
    size: u64,
    /// What the walk found, so the entry is built without looking the path
    /// up again (on Windows that lookup is an open of its own).
    meta: std::fs::Metadata,
}

/// The files `7zz a` is given for the same source: every regular file under
/// `input`, skipping top-level names that start with `.` (the fixture
/// generator's `.complete` marker; the harness leaves them off `7zz`'s
/// command line too), sorted by relative path so the order of a solid stream
/// does not depend on how the filesystem enumerates a directory.
fn source_members(input: &Path) -> Result<Vec<Member>, String> {
    let mut members = Vec::new();
    if input.is_file() {
        let meta = std::fs::metadata(input).map_err(|e| e.to_string())?;
        let size = meta.len();
        let name = input
            .file_name()
            .ok_or_else(|| format!("{} has no file name", input.display()))?
            .to_string_lossy()
            .to_string();
        members.push(Member {
            path: input.to_path_buf(),
            name,
            size,
            meta,
        });
        return Ok(members);
    }
    let mut stack = vec![input.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            if dir == input && entry.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            let kind = entry.file_type().map_err(|e| e.to_string())?;
            if kind.is_dir() {
                stack.push(entry.path());
            } else if kind.is_file() {
                let path = entry.path();
                let meta = entry.metadata().map_err(|e| e.to_string())?;
                let size = meta.len();
                let name = path
                    .strip_prefix(input)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .to_string();
                members.push(Member {
                    path,
                    name,
                    size,
                    meta,
                });
            }
        }
    }
    members.sort_by(|a, b| {
        Path::new(&a.name)
            .components()
            .cmp(Path::new(&b.name).components())
    });
    Ok(members)
}

/// A member's file, opened on its first read and closed at its end, so a
/// solid block of thousands of members does not hold thousands of handles.
struct LazyFile {
    path: PathBuf,
    file: Option<File>,
    done: bool,
}

impl Read for LazyFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.done {
            return Ok(0);
        }
        let file = match &mut self.file {
            Some(file) => file,
            None => self.file.insert(File::open(&self.path)?),
        };
        let read = file.read(buf)?;
        if read == 0 && !buf.is_empty() {
            self.file = None;
            self.done = true;
        }
        Ok(read)
    }
}

/// The filter `--filter` names.
fn filter_before(name: &str) -> Option<sevenz_turbo::EncoderConfiguration> {
    use sevenz_turbo::{EncoderMethod, encoder_options::DeltaOptions};

    Some(match name {
        "x86" => EncoderMethod::BCJ_X86_FILTER.into(),
        "arm64" => EncoderMethod::BCJ_ARM64_FILTER.into(),
        "delta4" => DeltaOptions::from_distance(4).into(),
        "bcj2" => EncoderMethod::BCJ2_FILTER.into(),
        _ => return None,
    })
}

/// `--filter` as the JSON names it.
fn filter_name(opts: &Opts) -> &str {
    if opts.filter.is_empty() {
        "none"
    } else {
        &opts.filter
    }
}

/// The largest solid block the crate's own `push_source_path` builds.
const MAX_SOLID_BLOCK: u64 = 4 << 30;

/// Writes an archive of `--input` (a directory) with LZMA2 at `--level`,
/// solid unless `--non-solid`, AES-256 when `--password` is given.
///
/// `--filter bcj2` writes the BCJ2 chain 7zz writes for `-mf=BCJ2`: BCJ2
/// first, its main stream into LZMA2 at `--level`, and its call and jump
/// streams into the crate's own LZMA side coders. The crate does not combine
/// BCJ2 with AES, so the two are refused together. `--filter x86`, `arm64` and
/// `delta4` put that one filter before LZMA2.
///
/// The members are walked once, before encoding, and that walk is where the
/// reported file and byte counts come from: there is no second pass over the
/// source after the archive is finished.
fn encode(opts: &Opts) -> Result<Fields, String> {
    use sevenz_turbo::encoder_options::{AesEncoderOptions, EncoderOptions, Lzma2Options};

    let input = opts
        .input
        .as_ref()
        .unwrap_or_else(|| usage("--input is required"));
    let out = opts
        .out
        .as_ref()
        .unwrap_or_else(|| usage("--out is required"));
    let threads = opts.threads.max(1);
    let dict = EncoderOptions::from(Lzma2Options::from_level(opts.level)).get_lzma_dict_size();
    let block = mt_block_size(dict);
    let mut lzma2 = if threads > 1 {
        Lzma2Options::from_level_mt(opts.level, threads, block)
    } else {
        Lzma2Options::from_level(opts.level)
    };
    lzma2.set_memory_limit(opts.encode_memory_limit.unwrap_or(u64::MAX));
    lzma2.set_store_incompressible(opts.store_incompressible);
    let mut methods = Vec::new();
    if let Some(password) = opts.password.as_deref() {
        methods.push(AesEncoderOptions::new(sevenz_turbo::Password::from(password)).into());
    }
    methods.push(lzma2.into());
    if opts.filter == "bcj2" && opts.password.is_some() {
        return Err("--filter bcj2 cannot be combined with --password".into());
    }
    methods.extend(filter_before(&opts.filter));

    let members = source_members(input)?;
    let files = members.len() as u64;
    let bytes_in: u64 = members.iter().map(|m| m.size).sum();

    let mut writer = sevenz_turbo::ArchiveWriter::create(out).map_err(|e| e.to_string())?;
    writer.set_content_methods(methods);
    let entry = |m: &Member| sevenz_turbo::ArchiveEntry::from_metadata(&m.meta, m.name.clone());
    if opts.non_solid {
        // Independent folders are coded on parallel workers and written in
        // member order; each member is opened on the thread that codes it.
        let entries = members.iter().map(entry).collect();
        writer
            .push_archive_entries_non_solid(
                entries,
                |index, _| File::open(&members[index].path).map(Some),
                threads,
            )
            .map_err(|e| e.to_string())?;
    } else {
        // The crate's `push_source_path` rule: a block closes before it would
        // reach 4 GiB, and a member that size or larger is a block of its own.
        // The block before such a member is closed first, so the archive
        // keeps member order.
        let mut entries = Vec::new();
        let mut sources = Vec::new();
        let mut block_bytes = 0u64;
        for member in &members {
            let lazy = || LazyFile {
                path: member.path.clone(),
                file: None,
                done: false,
            };
            if member.size >= MAX_SOLID_BLOCK {
                if !entries.is_empty() {
                    writer
                        .push_archive_entries_send(
                            std::mem::take(&mut entries),
                            std::mem::take(&mut sources),
                        )
                        .map_err(|e| e.to_string())?;
                    block_bytes = 0;
                }
                writer
                    .push_archive_entry_send(entry(member), Some(lazy()))
                    .map_err(|e| e.to_string())?;
                continue;
            }
            if block_bytes + member.size >= MAX_SOLID_BLOCK {
                writer
                    .push_archive_entries_send(
                        std::mem::take(&mut entries),
                        std::mem::take(&mut sources),
                    )
                    .map_err(|e| e.to_string())?;
                block_bytes = 0;
            }
            block_bytes += member.size;
            entries.push(entry(member));
            sources.push(sevenz_turbo::SourceReader::new(lazy()));
        }
        if !entries.is_empty() {
            writer
                .push_archive_entries_send(entries, sources)
                .map_err(|e| e.to_string())?;
        }
    }
    writer.finish().map_err(|e| e.to_string())?;

    let bytes_out = std::fs::metadata(out).map_err(|e| e.to_string())?.len();
    let mut fields = vec![
        ("engine", str("sevenz-turbo")),
        ("crypto_backend", str(sevenz_turbo::crypto_backend())),
        ("threads", Json::Int(u64::from(threads))),
        ("level", Json::Int(u64::from(opts.level))),
        ("dictionary", Json::Int(u64::from(dict))),
        ("block_size", Json::Int(if threads > 1 { block } else { 0 })),
        ("solid", Json::Bool(!opts.non_solid)),
        ("filter", str(filter_name(opts))),
        (
            "store_incompressible",
            Json::Bool(opts.store_incompressible),
        ),
        ("encrypted", Json::Bool(opts.password.is_some())),
        ("files", Json::Int(files)),
        ("bytes_in", Json::Int(bytes_in)),
        ("bytes_out", Json::Int(bytes_out)),
    ];
    if let Some(limit) = opts.encode_memory_limit {
        fields.push(("encode_memory_limit", Json::Int(limit)));
    }
    Ok(fields)
}

/// Writes an archive of `--input` through the crate's own tree helpers, which
/// walk the source themselves; `encode` above does its own walk. `--route`
/// picks `push_source_path` (`solid`, the default),
/// `push_source_path_non_solid` (`non-solid`) or `compress`, which takes no
/// coder settings. LZMA2 at `--level` on one thread, or stored with `--store`,
/// where the walk and the opens are a larger share of the run; AES-256 over
/// either with `--password`.
///
/// `--route stored` is a posting client's route instead: each member, in name
/// order, goes through `start_stored_entry` and 1 MiB `write_stored` calls.
/// `--route streamed` and `--route mixed` are the rest of it, and `--route
/// streamed-at` is `streamed` with members read by position: see
/// [`post_members`].
///
/// `--lz4-frame` codes `solid` and `non-solid` with LZ4 in frames of that size
/// (64 KiB at least) in place of LZMA2.
fn tree(opts: &Opts) -> Result<Fields, String> {
    use sevenz_turbo::encoder_options::{AesEncoderOptions, Lzma2Options};

    let input = opts
        .input
        .as_ref()
        .unwrap_or_else(|| usage("--input is required"));
    let out = opts
        .out
        .as_ref()
        .unwrap_or_else(|| usage("--out is required"));
    let route = match opts.route.as_str() {
        "" => "solid",
        route => route,
    };
    let posts = matches!(route, "streamed" | "streamed-at" | "mixed");
    if opts.store_incompressible
        && (opts.store || !matches!(route, "streamed" | "streamed-at" | "mixed" | "non-solid"))
    {
        usage(
            "--store-incompressible goes with --route streamed, streamed-at, mixed or non-solid, without --store",
        );
    }
    if !opts.filter.is_empty()
        && (opts.filter == "bcj2"
            || opts.store
            || opts.store_incompressible
            || matches!(route, "stored" | "compress"))
    {
        usage(
            "tree takes --filter x86, arm64 or delta4 where it codes, without --store-incompressible",
        );
    }
    if opts.lz4_frame.is_some()
        && (opts.store
            || opts.store_incompressible
            || !opts.filter.is_empty()
            || !matches!(route, "solid" | "non-solid"))
    {
        usage("--lz4-frame goes with --route solid or non-solid, and no other coder option");
    }
    if opts.encode_memory_limit.is_some() && !posts {
        // The other routes store, or code on one thread.
        usage("--encode-memory-limit goes with --route streamed, streamed-at or mixed");
    }
    if route == "compress" {
        if opts.store || opts.password.is_some() {
            usage("--route compress takes no --store or --password");
        }
        sevenz_turbo::compress_to_path(input, out).map_err(|e| e.to_string())?;
    } else if posts {
        if opts.store {
            usage("--route streamed, streamed-at and mixed take no --store");
        }
        if route == "streamed-at" && opts.password.is_some() {
            usage("--route streamed-at takes no --password");
        }
        post_members(opts, &source_members(input)?, out, route)?;
    } else {
        let mut writer = sevenz_turbo::ArchiveWriter::create(out).map_err(|e| e.to_string())?;
        let mut methods = Vec::new();
        if let Some(password) = opts.password.as_deref() {
            methods.push(AesEncoderOptions::new(sevenz_turbo::Password::from(password)).into());
        }
        methods.push(if opts.store || route == "stored" {
            sevenz_turbo::EncoderMethod::COPY.into()
        } else if let Some(frame) = opts.lz4_frame {
            sevenz_turbo::encoder_options::Lz4Options::default()
                .with_skippable_frame_size(frame)
                .into()
        } else {
            let mut options = Lzma2Options::from_level(opts.level);
            options.set_store_incompressible(opts.store_incompressible);
            options.into()
        });
        methods.extend(filter_before(&opts.filter));
        writer.set_content_methods(methods);
        match route {
            "solid" => {
                writer
                    .push_source_path(input, |_| true)
                    .map_err(|e| e.to_string())?;
            }
            "non-solid" => {
                writer
                    .push_source_path_non_solid(input, |_| true)
                    .map_err(|e| e.to_string())?;
            }
            "stored" => {
                let members = source_members(input)?;
                store_members(&mut writer, &members.iter().collect::<Vec<_>>())?;
            }
            other => usage(&format!("unknown route {other}")),
        }
        writer.finish().map_err(|e| e.to_string())?;
    }
    let bytes_out = std::fs::metadata(out).map_err(|e| e.to_string())?.len();
    let mut fields = vec![
        ("engine", str("sevenz-turbo")),
        ("route", str(route)),
        ("store", Json::Bool(opts.store || route == "stored")),
        ("filter", str(filter_name(opts))),
        (
            "store_incompressible",
            Json::Bool(opts.store_incompressible),
        ),
        ("encrypted", Json::Bool(opts.password.is_some())),
        ("bytes_out", Json::Int(bytes_out)),
    ];
    if let Some(limit) = opts.encode_memory_limit {
        fields.push(("encode_memory_limit", Json::Int(limit)));
    }
    if let Some(frame) = opts.lz4_frame {
        fields.push(("lz4_frame", Json::Int(u64::from(frame))));
    }
    Ok(fields)
}

/// Writes an archive of `members` as a posting client lays one out: the stored
/// members first, then a block of LZMA2 at `--level` for each of the others,
/// coded with `stream_block` straight into its place in the file before the
/// stored members are written. With `mixed` every other member is stored;
/// without it none is. A member shorter than one LZMA2 block, and every
/// member at `--threads 1`, is coded on one thread. With
/// `--store-incompressible` a member whose start looks incompressible is
/// stored by `stream_block` instead. The `streamed-at` route is `streamed`
/// through `stream_block_at`, whose block threads read the files themselves.
fn post_members(opts: &Opts, members: &[Member], out: &Path, route: &str) -> Result<(), String> {
    use sevenz_turbo::encoder_options::{AesEncoderOptions, EncoderOptions, Lzma2Options};
    use sevenz_turbo::{
        ArchiveEntry, ArchiveWriter, BlockIv, EncoderConfiguration, EncoderMethod, SourceReader,
        stream_block, stream_block_at,
    };

    let entry = |m: &Member| ArchiveEntry::from_metadata(&m.meta, m.name.clone());
    // One set of AES options, so that one key is derived for the archive.
    let aes = opts
        .password
        .as_deref()
        .map(|password| AesEncoderOptions::new(sevenz_turbo::Password::from(password)));
    let chain = |coder: EncoderConfiguration| -> Vec<EncoderConfiguration> {
        aes.iter().cloned().map(Into::into).chain([coder]).collect()
    };
    let (full, empty): (Vec<&Member>, Vec<&Member>) = members.iter().partition(|m| m.size > 0);
    let (mut stored, mut coded) = (Vec::new(), Vec::new());
    for (i, member) in full.into_iter().enumerate() {
        if route == "mixed" && i % 2 == 0 {
            stored.push(member);
        } else {
            coded.push(member);
        }
    }

    let mut writer = ArchiveWriter::create(out).map_err(|e| e.to_string())?;
    writer.set_content_methods(chain(EncoderMethod::COPY.into()));
    writer.set_store_header(true);
    // The blocks follow the 32-byte start header and the stored members.
    let mut at = 32;
    for member in &stored {
        at += writer
            .stored_packed_len(member.size)
            .map_err(|e| e.to_string())?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(out)
        .map_err(|e| e.to_string())?;
    file.seek(SeekFrom::Start(at)).map_err(|e| e.to_string())?;
    let single = Lzma2Options::from_level(opts.level);
    let block = mt_block_size(EncoderOptions::from(single.clone()).get_lzma_dict_size());
    let mut blocks = Vec::with_capacity(coded.len());
    for member in coded {
        let mut options = if opts.threads <= 1 || member.size < block {
            single.clone()
        } else {
            let threads = member.size.div_ceil(block).min(u64::from(opts.threads)) as u32;
            Lzma2Options::from_level_mt(opts.level, threads, block)
        };
        options.set_store_incompressible(opts.store_incompressible);
        options.set_memory_limit(opts.encode_memory_limit.unwrap_or(u64::MAX));
        let source = File::open(&member.path).map_err(|e| e.to_string())?;
        let methods = std::sync::Arc::new(
            chain(options.into())
                .into_iter()
                .chain(filter_before(&opts.filter))
                .collect::<Vec<_>>(),
        );
        let block = if route == "streamed-at" {
            stream_block_at(methods, vec![entry(member)], vec![source], &mut file)
        } else {
            stream_block(
                methods,
                vec![entry(member)],
                vec![SourceReader::new(source)],
                BlockIv::Random,
                &mut file,
            )
        };
        blocks.push(block.map_err(|e| e.to_string())?);
    }
    store_members(&mut writer, &stored)?;
    for block in blocks {
        writer
            .push_streamed_block(block)
            .map_err(|e| e.to_string())?;
    }
    for member in empty {
        writer
            .push_archive_entry::<&[u8]>(entry(member), None)
            .map_err(|e| e.to_string())?;
    }
    writer.finish().map_err(|e| e.to_string())?;
    Ok(())
}

/// Writes `members` a megabyte at a time through the stored-entry calls.
fn store_members(
    writer: &mut sevenz_turbo::ArchiveWriter<File>,
    members: &[&Member],
) -> Result<(), String> {
    let mut chunk = vec![0u8; 1 << 20];
    for member in members {
        let entry = sevenz_turbo::ArchiveEntry::from_metadata(&member.meta, member.name.clone());
        let mut source = File::open(&member.path).map_err(|e| e.to_string())?;
        writer
            .start_stored_entry(entry)
            .map_err(|e| e.to_string())?;
        loop {
            let n = source.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            writer
                .write_stored(&chunk[..n])
                .map_err(|e| e.to_string())?;
        }
        writer.finish_stored_entry().map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The same encode through upstream `sevenz-rust2` 0.22.2, the secondary
/// reference, for what it can write: LZMA2 at `--level` from the same xz
/// preset table, solid or not, AES-256 with an encrypted header. It has no
/// BCJ2 encoder, and no other filter is set up here, so `--filter` is refused.
///
/// Solid, it is `push_archive_entries` under the same 4 GiB block rule, with
/// LZMA2's own multi-threaded encoder at the crate's block size when
/// `--threads` is above one. Non-solid at one thread it is
/// `push_archive_entry` per member; above one, the members are compressed on
/// `--threads` workers through its public `prepare_block` and appended in
/// member order with `push_prepared_block`, the parallel non-solid write
/// upstream offers.
fn encode_upstream(opts: &Opts) -> Result<Fields, String> {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex, mpsc};

    use sevenz_rust2::encoder_options::{AesEncoderOptions, Lzma2Options};

    if !opts.filter.is_empty() {
        return Err("--filter goes with --engine turbo".into());
    }
    let input = opts
        .input
        .as_ref()
        .unwrap_or_else(|| usage("--input is required"));
    let out = opts
        .out
        .as_ref()
        .unwrap_or_else(|| usage("--out is required"));
    let threads = opts.threads.max(1);
    let dict = sevenz_turbo::encoder_options::EncoderOptions::from(
        sevenz_turbo::encoder_options::Lzma2Options::from_level(opts.level),
    )
    .get_lzma_dict_size();
    let block = mt_block_size(dict);
    let mt_block = threads > 1 && !opts.non_solid;
    let lzma2 = if mt_block {
        Lzma2Options::from_level_mt(opts.level, threads, block)
    } else {
        Lzma2Options::from_level(opts.level)
    };
    let mut methods: Vec<sevenz_rust2::EncoderConfiguration> = Vec::new();
    if let Some(password) = opts.password.as_deref() {
        methods.push(AesEncoderOptions::new(sevenz_rust2::Password::from(password)).into());
    }
    methods.push(lzma2.into());

    let members = source_members(input)?;
    let files = members.len() as u64;
    let bytes_in: u64 = members.iter().map(|m| m.size).sum();
    let entry = |m: &Member| sevenz_rust2::ArchiveEntry::from_path(&m.path, m.name.clone());
    let lazy = |m: &Member| LazyFile {
        path: m.path.clone(),
        file: None,
        done: false,
    };

    let mut writer = sevenz_rust2::ArchiveWriter::create(out).map_err(|e| e.to_string())?;
    writer.set_content_methods(methods.clone());
    if opts.non_solid && threads > 1 {
        let methods = Arc::new(methods);
        let next = AtomicUsize::new(0);
        // A worker starts a member only within `window` of the next one to be
        // written, so a slow early member holds at most that many finished
        // blocks in memory behind it, not the rest of the archive.
        let window = threads as usize * 2;
        let written = (Mutex::new(0usize), Condvar::new());
        let (tx, rx) = mpsc::sync_channel(window);
        std::thread::scope(|scope| -> Result<(), String> {
            for _ in 0..threads.min(members.len().max(1) as u32) {
                let (tx, methods, next, members, written) =
                    (tx.clone(), &methods, &next, &members, &written);
                scope.spawn(move || {
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(member) = members.get(index) else {
                            break;
                        };
                        let mut done = written.0.lock().unwrap();
                        while index >= done.saturating_add(window) {
                            done = written.1.wait(done).unwrap();
                        }
                        drop(done);
                        let block = sevenz_rust2::prepare_block(
                            Arc::clone(methods),
                            vec![entry(member)],
                            vec![sevenz_rust2::SourceReader::new(lazy(member))],
                        )
                        .map_err(|e| e.to_string());
                        if tx.send((index, block)).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(tx);
            // Blocks come back in any order and go out in member order.
            let mut pending = BTreeMap::new();
            let mut wanted = 0;
            let result = (|| {
                for (index, block) in rx {
                    pending.insert(index, block?);
                    while let Some(block) = pending.remove(&wanted) {
                        writer
                            .push_prepared_block(block)
                            .map_err(|e| e.to_string())?;
                        wanted += 1;
                        *written.0.lock().unwrap() = wanted;
                        written.1.notify_all();
                    }
                }
                Ok(())
            })();
            // On a failure the workers waiting on the window are let go; the
            // receiver is gone, so each stops at its next send.
            if result.is_err() {
                *written.0.lock().unwrap() = usize::MAX;
                written.1.notify_all();
            }
            result
        })?;
    } else if opts.non_solid {
        for member in &members {
            writer
                .push_archive_entry(entry(member), Some(lazy(member)))
                .map_err(|e| e.to_string())?;
        }
    } else {
        // The same 4 GiB block rule as the crate's lane above.
        let mut entries = Vec::new();
        let mut sources = Vec::new();
        let mut block_bytes = 0u64;
        for member in &members {
            if member.size >= MAX_SOLID_BLOCK {
                if !entries.is_empty() {
                    writer
                        .push_archive_entries(
                            std::mem::take(&mut entries),
                            std::mem::take(&mut sources),
                        )
                        .map_err(|e| e.to_string())?;
                    block_bytes = 0;
                }
                writer
                    .push_archive_entry(entry(member), Some(lazy(member)))
                    .map_err(|e| e.to_string())?;
                continue;
            }
            if block_bytes + member.size >= MAX_SOLID_BLOCK {
                writer
                    .push_archive_entries(
                        std::mem::take(&mut entries),
                        std::mem::take(&mut sources),
                    )
                    .map_err(|e| e.to_string())?;
                block_bytes = 0;
            }
            block_bytes += member.size;
            entries.push(entry(member));
            sources.push(sevenz_rust2::SourceReader::new(lazy(member)));
        }
        if !entries.is_empty() {
            writer
                .push_archive_entries(entries, sources)
                .map_err(|e| e.to_string())?;
        }
    }
    writer.finish().map_err(|e| e.to_string())?;

    let bytes_out = std::fs::metadata(out).map_err(|e| e.to_string())?.len();
    Ok(vec![
        ("engine", str("sevenz-rust2")),
        ("crypto_backend", str("rustcrypto")),
        ("threads", Json::Int(u64::from(threads))),
        ("level", Json::Int(u64::from(opts.level))),
        ("block_size", Json::Int(if mt_block { block } else { 0 })),
        ("solid", Json::Bool(!opts.non_solid)),
        ("filter", str("none")),
        ("encrypted", Json::Bool(opts.password.is_some())),
        ("files", Json::Int(files)),
        ("bytes_in", Json::Int(bytes_in)),
        ("bytes_out", Json::Int(bytes_out)),
    ])
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use std::io::{Read, Seek, SeekFrom};

    use super::{
        Opts, UPSTREAM_WINDOW, UPSTREAM_WINDOWS, UpstreamInput, check_reported_crcs, encode,
        locked_packages, locked_ppmd_crates, locked_version, source_members,
    };

    /// The PPMd record comes from the embedded lock, by prefix: whatever
    /// PPMd crates it holds are listed, sorted, each with a version the lock
    /// gives it.
    #[test]
    fn the_ppmd_record_lists_every_locked_ppmd_crate() {
        let crates = locked_ppmd_crates();
        assert!(!crates.is_empty(), "the lock carries no ppmd-* crate");
        assert!(crates.is_sorted());
        for entry in &crates {
            let (name, version) = entry.split_once(' ').expect("name version");
            assert!(name.starts_with("ppmd-"));
            assert!(locked_packages().any(|locked| locked == (name, version)));
        }
        assert_eq!(locked_version("no-such-crate"), None);
    }

    /// A scratch directory under the system temp dir, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("decode-bench-op-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// `--read` gives the bytes the hand-over gives, for entries shorter and
    /// longer than its buffer and folders with and without a filter.
    #[test]
    fn a_decode_that_reads_gives_the_same_bytes() {
        use sevenz_turbo::{
            ArchiveEntry, ArchiveWriter, EncoderConfiguration, EncoderMethod,
            encoder_options::{DeltaOptions, Lzma2Options},
        };

        let scratch = Scratch::new("read");
        let path = scratch.0.join("a.7z");
        let lzma2 = || EncoderConfiguration::from(Lzma2Options::from_level(1));
        let mut writer = ArchiveWriter::create(&path).unwrap();
        let mut total = 0;
        for (index, methods) in [
            vec![EncoderConfiguration::new(EncoderMethod::COPY)],
            vec![lzma2()],
            vec![
                EncoderConfiguration::new(EncoderMethod::BCJ_X86_FILTER),
                lzma2(),
            ],
            vec![
                EncoderConfiguration::new(EncoderMethod::BCJ_ARM64_FILTER),
                lzma2(),
            ],
            vec![DeltaOptions::from_distance(4).into(), lzma2()],
        ]
        .into_iter()
        .enumerate()
        {
            writer.set_content_methods(methods);
            for len in [70_001, 2_500_003] {
                let data: Vec<u8> = (0..len)
                    .map(|i| if i % 5 == 0 { 0xE8 } else { (i / 7) as u8 })
                    .collect();
                total += len;
                writer
                    .push_archive_entry(
                        ArchiveEntry::new_file(&format!("{index}/{len}")),
                        Some(data.as_slice()),
                    )
                    .unwrap();
            }
        }
        writer.finish().unwrap();

        let text = |fields: &super::Fields, key: &str| {
            fields
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| match value {
                    super::Json::Str(text) => text.clone(),
                    super::Json::Int(n) => n.to_string(),
                    _ => panic!("{key}"),
                })
        };
        for (threads, stream) in [(1, false), (4, false), (1, true)] {
            let run = |read| {
                super::decode_turbo(&Opts {
                    archive: Some(path.clone()),
                    digest: true,
                    threads,
                    stream,
                    read,
                    ..Opts::default()
                })
                .unwrap()
            };
            let (handed, read) = (run(false), run(true));
            assert_eq!(text(&read, "bytes_out"), Some(total.to_string()));
            for key in ["entries", "bytes_out", "digest", "digest_entries"] {
                assert_eq!(text(&read, key), text(&handed, key), "{key}");
            }
        }
    }

    /// Every walk of an archive that mixes stored, encrypted and LZMA2
    /// folders gives the same digest, whatever becomes of the pieces, and
    /// `--folders` and `--coded-only` decode the coded ones only.
    #[test]
    fn the_walks_agree_however_the_pieces_are_handed_over() {
        use sevenz_turbo::{
            ArchiveEntry, ArchiveWriter, EncoderConfiguration, EncoderMethod, Password,
            encoder_options::{AesEncoderOptions, Lzma2Options},
        };

        let scratch = Scratch::new("walks");
        let copy = || EncoderConfiguration::new(EncoderMethod::COPY);
        let lzma2 = || EncoderConfiguration::from(Lzma2Options::from_level(1));
        let aes = || AesEncoderOptions::new(Password::from("walks")).into();
        let write = |name: &str, folders: &[Vec<EncoderConfiguration>]| {
            let path = scratch.0.join(name);
            let mut writer = ArchiveWriter::create(&path).unwrap();
            for (index, methods) in folders.iter().enumerate() {
                writer.set_content_methods(methods.clone());
                let len = [2_500_000, 70_000, 0][index % 3];
                let data: Vec<u8> = (0..len).map(|i| (i * (index + 3) / 7) as u8).collect();
                writer
                    .push_archive_entry(
                        ArchiveEntry::new_file(&format!("dir/{index}")),
                        (len > 0).then_some(data.as_slice()),
                    )
                    .unwrap();
            }
            writer.finish().unwrap();
            path
        };
        let mixed = write(
            "mixed.7z",
            &[
                vec![copy()],
                vec![lzma2()],
                vec![copy()],
                vec![aes(), lzma2()],
                vec![aes(), copy()],
                vec![lzma2()],
                vec![lzma2()],
            ],
        );
        // The first folder is three runs.
        let mut runs = Lzma2Options::from_level_mt(1, 2, 1 << 20);
        runs.set_dictionary_size(1 << 16);
        let coded = write("coded.7z", &[vec![runs.into()], vec![aes(), lzma2()]]);

        let text = |fields: &super::Fields, key: &str| {
            fields
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| match value {
                    super::Json::Str(text) => text.clone(),
                    super::Json::Int(n) => n.to_string(),
                    _ => panic!("{key}"),
                })
        };
        let mut runs = 0;
        for (archive, threads) in [(&mixed, 1), (&mixed, 4), (&coded, 1), (&coded, 4)] {
            let base = || Opts {
                archive: Some(archive.clone()),
                password: Some("walks".into()),
                memory_limit: Some(1 << 30),
                digest: true,
                threads,
                ..Opts::default()
            };
            let mut seen = [None, None];
            for (folders, coded_only) in [(false, false), (true, false), (false, true)] {
                let coded_folders = folders || coded_only;
                for copy in [false, true] {
                    if copy && coded_folders {
                        continue;
                    }
                    runs += 1;
                    let walk = |out: Option<PathBuf>| Opts {
                        unordered: !folders,
                        folders,
                        coded_only,
                        copy: copy && out.is_none(),
                        out,
                        ..base()
                    };
                    let decoded = super::decode_unordered(&walk(None)).unwrap();
                    if !folders {
                        let by_offset = super::decode_unordered(&Opts {
                            by_offset: true,
                            ..walk(None)
                        })
                        .unwrap();
                        for key in ["digest_entries", "bytes_out", "entries", "folders_decoded"] {
                            assert_eq!(text(&by_offset, key), text(&decoded, key), "{key}");
                        }
                    }
                    let fed = super::decode_unordered(&Opts {
                        fed: true,
                        ..walk(None)
                    })
                    .unwrap();
                    for key in ["digest_entries", "bytes_out", "entries", "folders_decoded"] {
                        assert_eq!(text(&fed, key), text(&decoded, key), "{key}, fed");
                    }
                    let out = scratch.0.join(format!("out-{runs}"));
                    let extracted = super::extract_unordered(&walk(Some(out))).unwrap();
                    let digest = text(&decoded, "digest_entries").unwrap();
                    assert_eq!(text(&extracted, "digest_entries"), Some(digest.clone()));
                    assert_eq!(text(&extracted, "bytes_out"), text(&decoded, "bytes_out"));
                    let want = match (coded_folders, archive == &mixed) {
                        (false, _) => (None, None),
                        (true, true) => (Some("3"), Some("2")),
                        (true, false) => (Some("2"), Some("0")),
                    };
                    assert_eq!(text(&decoded, "folders_decoded").as_deref(), want.0);
                    assert_eq!(text(&decoded, "folders_skipped").as_deref(), want.1);
                    let first = seen[usize::from(coded_folders)].get_or_insert(digest.clone());
                    assert_eq!(*first, digest);
                }
            }
            assert_eq!(seen[0] == seen[1], archive == &coded);
        }
    }

    /// `by_offset` is what was done and not what was asked for.
    #[test]
    fn the_json_says_whether_a_folder_went_by_offset() {
        use sevenz_turbo::{
            ArchiveEntry, ArchiveWriter, Password,
            encoder_options::{AesEncoderOptions, Lzma2Options},
        };

        let scratch = Scratch::new("by-offset");
        let path = scratch.0.join("sealed.7z");
        let mut runs = Lzma2Options::from_level_mt(1, 2, 1 << 20);
        runs.set_dictionary_size(1 << 16);
        let mut writer = ArchiveWriter::create(&path).unwrap();
        writer.set_content_methods(vec![
            AesEncoderOptions::new(Password::from("sealed")).into(),
            runs.into(),
        ]);
        let data: Vec<u8> = (0..10_000_000u32).map(|i| (i / 7) as u8).collect();
        writer
            .push_archive_entry(ArchiveEntry::new_file("file"), Some(data.as_slice()))
            .unwrap();
        writer.finish().unwrap();

        let said = |fields: super::Fields| {
            let find = |key| fields.iter().find(|(name, _)| *name == key).unwrap();
            match (&find("by_offset").1, &find("by_offset_folders").1) {
                (super::Json::Bool(any), super::Json::Int(folders)) => (*any, *folders),
                _ => panic!("another type"),
            }
        };
        for (threads, want) in [(1, (false, 0)), (2, (true, 1))] {
            let opts = |by_offset, out: Option<PathBuf>| Opts {
                archive: Some(path.clone()),
                password: Some("sealed".into()),
                unordered: true,
                by_offset,
                threads,
                out,
                ..Opts::default()
            };
            assert_eq!(
                said(super::decode_unordered(&opts(true, None)).unwrap()),
                want
            );
            let in_order = super::decode_unordered(&opts(false, None)).unwrap();
            assert_eq!(said(in_order), (false, 0));
            let out = scratch.0.join(format!("out-{threads}"));
            assert_eq!(said(super::extract(&opts(false, Some(out))).unwrap()), want);
        }
    }

    fn tree(root: &std::path::Path) {
        for (name, bytes) in [
            ("zeta.txt", &b"zeta"[..]),
            ("alpha/b.bin", b"bb"),
            ("alpha/a.bin", b"a"),
            ("mid/.nested-dot", b"kept"),
            (".complete", b"marker"),
            (".hidden/inner.txt", b"skipped"),
        ] {
            let path = root.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
    }

    #[test]
    fn members_are_sorted_and_skip_top_level_dot_names() {
        let scratch = Scratch::new("members");
        tree(&scratch.0);
        let members = source_members(&scratch.0).unwrap();
        let names: Vec<_> = members.iter().map(|m| m.name.replace('\\', "/")).collect();
        assert_eq!(
            names,
            ["alpha/a.bin", "alpha/b.bin", "mid/.nested-dot", "zeta.txt"]
        );
        assert_eq!(members.iter().map(|m| m.size).sum::<u64>(), 1 + 2 + 4 + 4);
    }

    #[test]
    fn an_encode_writes_the_sorted_members_without_the_marker() {
        let scratch = Scratch::new("encode");
        let input = scratch.0.join("src");
        tree(&input);
        for non_solid in [false, true] {
            let out = scratch.0.join(format!("out-{non_solid}.7z"));
            let opts = Opts {
                input: Some(input.clone()),
                out: Some(out.clone()),
                threads: 1,
                level: 1,
                non_solid,
                ..Opts::default()
            };
            encode(&opts).unwrap();
            let archive = sevenz_turbo::Archive::open(&out).unwrap();
            let names: Vec<_> = archive
                .files
                .iter()
                .map(|f| f.name.replace('\\', "/"))
                .collect();
            assert_eq!(
                names,
                ["alpha/a.bin", "alpha/b.bin", "mid/.nested-dot", "zeta.txt"],
                "non_solid {non_solid}"
            );
        }
    }

    /// The posting client's routes, plain and encrypted, write every member
    /// and read back to the same bytes.
    #[test]
    fn a_posted_tree_round_trips() {
        let scratch = Scratch::new("tree-posted");
        let input = scratch.0.join("src");
        tree(&input);
        std::fs::write(input.join("empty"), b"").unwrap();
        for (route, password) in ["stored", "streamed", "mixed"]
            .into_iter()
            .flat_map(|route| [(route, None), (route, Some("p"))])
            .chain([("streamed-at", None)])
        {
            let out = scratch.0.join(format!("{route}-{}.7z", password.is_some()));
            let opts = Opts {
                input: Some(input.clone()),
                out: Some(out.clone()),
                route: route.into(),
                level: 3,
                password: password.map(str::to_string),
                ..Opts::default()
            };
            super::tree(&opts).unwrap();
            let password =
                password.map_or_else(sevenz_turbo::Password::empty, sevenz_turbo::Password::from);
            let mut reader = sevenz_turbo::ArchiveReader::open(&out, password).unwrap();
            for (name, bytes) in [
                ("alpha/a.bin", &b"a"[..]),
                ("alpha/b.bin", b"bb"),
                ("empty", b""),
                ("mid/.nested-dot", b"kept"),
                ("zeta.txt", b"zeta"),
            ] {
                let found = reader
                    .archive()
                    .files
                    .iter()
                    .map(|f| f.name.clone())
                    .find(|n| n.replace('\\', "/") == name)
                    .unwrap();
                assert_eq!(reader.read_file(&found).unwrap(), bytes, "{route} {name}");
            }
        }
    }

    /// `--store-incompressible` stores the member that does not compress and
    /// codes the other.
    #[test]
    fn a_posted_tree_stores_what_does_not_compress() {
        let scratch = Scratch::new("tree-store-incompressible");
        let input = scratch.0.join("src");
        std::fs::create_dir_all(&input).unwrap();
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let noise: Vec<u8> = (0..300_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect();
        std::fs::write(input.join("noise.bin"), &noise).unwrap();
        std::fs::write(input.join("zeros.bin"), vec![0; 300_000]).unwrap();
        for (route, threads) in [
            ("streamed", 1),
            ("streamed", 4),
            ("streamed-at", 1),
            ("streamed-at", 4),
            ("non-solid", 1),
            ("encode", 1),
            ("encode", 4),
        ] {
            let out = scratch.0.join(format!("{route}-{threads}.7z"));
            let mut opts = Opts {
                input: Some(input.clone()),
                out: Some(out.clone()),
                level: 3,
                threads,
                store_incompressible: true,
                ..Opts::default()
            };
            if route == "encode" {
                opts.non_solid = true;
                encode(&opts).unwrap();
            } else {
                opts.route = route.into();
                super::tree(&opts).unwrap();
            }
            let mut reader =
                sevenz_turbo::ArchiveReader::open(&out, sevenz_turbo::Password::empty()).unwrap();
            let mut coders: Vec<_> = reader
                .archive()
                .blocks
                .iter()
                .map(|block| block.coders[0].encoder_method_id().to_vec())
                .collect();
            // The crate's own walk takes the files as the directory lists them.
            coders.sort();
            assert_eq!(
                coders,
                [
                    sevenz_turbo::EncoderMethod::ID_COPY,
                    sevenz_turbo::EncoderMethod::ID_LZMA2
                ],
                "{route}"
            );
            assert_eq!(reader.read_file("noise.bin").unwrap(), noise);
        }
    }

    /// Every encode that takes one filter puts it before LZMA2, and the
    /// members read back.
    #[test]
    fn a_filtered_encode_writes_the_filter_and_round_trips() {
        let scratch = Scratch::new("encode-filter");
        let input = scratch.0.join("src");
        std::fs::create_dir_all(&input).unwrap();
        let code: Vec<u8> = (0u32..60_000)
            .flat_map(|i| ((i % 977).wrapping_mul(0x0100_0501) ^ 0x9400_00E8).to_le_bytes())
            .collect();
        std::fs::write(input.join("code.bin"), &code).unwrap();
        for filter in ["x86", "arm64", "delta4"] {
            for (route, threads) in [
                ("solid", 1),
                ("non-solid", 1),
                ("streamed", 4),
                ("encode", 1),
                ("encode", 4),
            ] {
                let out = scratch.0.join(format!("{filter}-{route}-{threads}.7z"));
                let mut opts = Opts {
                    input: Some(input.clone()),
                    out: Some(out.clone()),
                    level: 3,
                    threads,
                    filter: filter.into(),
                    ..Opts::default()
                };
                if route == "encode" {
                    encode(&opts).unwrap();
                } else {
                    opts.route = route.into();
                    super::tree(&opts).unwrap();
                }
                let mut reader =
                    sevenz_turbo::ArchiveReader::open(&out, sevenz_turbo::Password::empty())
                        .unwrap();
                let coders = reader.archive().block_coders(0);
                assert_eq!(coders.len(), 2, "{filter} {route}");
                assert_eq!(
                    coders[1].encoder_method_id(),
                    super::filter_before(filter).unwrap().method.id(),
                    "{filter} {route}"
                );
                assert_eq!(reader.read_file("code.bin").unwrap(), code);
            }
        }
    }

    /// A tree coded in LZ4 frames holds LZ4 folders that read back.
    #[test]
    fn an_lz4_tree_round_trips() {
        let scratch = Scratch::new("tree-lz4");
        let input = scratch.0.join("src");
        std::fs::create_dir_all(&input).unwrap();
        let bytes: Vec<u8> = (0u32..600_000)
            .flat_map(|i| (i / 7).to_le_bytes())
            .collect();
        std::fs::write(input.join("a.bin"), &bytes).unwrap();
        for route in ["solid", "non-solid"] {
            let out = scratch.0.join(format!("{route}.7z"));
            let opts = Opts {
                input: Some(input.clone()),
                out: Some(out.clone()),
                route: route.into(),
                lz4_frame: Some(1 << 20),
                ..Opts::default()
            };
            super::tree(&opts).unwrap();
            let mut reader =
                sevenz_turbo::ArchiveReader::open(&out, sevenz_turbo::Password::empty()).unwrap();
            assert_eq!(
                reader.archive().block_coders(0)[0].encoder_method_id(),
                sevenz_turbo::EncoderMethod::ID_LZ4,
                "{route}"
            );
            assert_eq!(reader.read_file("a.bin").unwrap(), bytes);
        }
    }

    /// The upstream lane writes every layout it supports, at one thread and
    /// several, and the crate reads each back to the same members.
    #[test]
    fn an_upstream_encode_round_trips_every_layout() {
        let scratch = Scratch::new("encode-upstream");
        let input = scratch.0.join("src");
        tree(&input);
        for (non_solid, threads, password) in [
            (false, 1, None),
            (false, 4, None),
            (true, 1, None),
            (true, 4, None),
            (true, 4, Some("p")),
        ] {
            let out = scratch.0.join(format!(
                "up-{non_solid}-{threads}-{}.7z",
                password.is_some()
            ));
            let opts = Opts {
                input: Some(input.clone()),
                out: Some(out.clone()),
                threads,
                level: 1,
                non_solid,
                password: password.map(str::to_string),
                engine: "upstream".into(),
                ..Opts::default()
            };
            super::encode_upstream(&opts).unwrap();
            let password =
                password.map_or_else(sevenz_turbo::Password::empty, sevenz_turbo::Password::from);
            let mut reader = sevenz_turbo::ArchiveReader::open(&out, password).unwrap();
            let mut seen = Vec::new();
            reader
                .for_each_entries(|entry, data| {
                    let mut bytes = Vec::new();
                    data.read_to_end(&mut bytes)?;
                    seen.push((entry.name().replace('\\', "/"), bytes));
                    Ok(true)
                })
                .unwrap();
            let names: Vec<_> = seen.iter().map(|(name, _)| name.as_str()).collect();
            assert_eq!(
                names,
                ["alpha/a.bin", "alpha/b.bin", "mid/.nested-dot", "zeta.txt"],
                "non_solid {non_solid}, threads {threads}"
            );
            assert_eq!(seen[3].1, b"zeta");
        }
        let refused = Opts {
            input: Some(input.clone()),
            out: Some(scratch.0.join("up-refused.7z")),
            filter: "bcj2".into(),
            engine: "upstream".into(),
            ..Opts::default()
        };
        assert!(super::encode_upstream(&refused).is_err());
    }

    #[test]
    fn a_bcj2_encode_writes_the_bcj2_chain_and_round_trips() {
        use sevenz_turbo::EncoderMethod;

        let scratch = Scratch::new("encode-bcj2");
        let input = scratch.0.join("src");
        tree(&input);
        // An x86-shaped member: calls and jumps with near targets.
        let mut code = Vec::new();
        for i in 0u32..4096 {
            code.extend_from_slice(&[0x55, 0x48, 0x89, 0xE5, 0xE8]);
            code.extend_from_slice(&(i % 97 * 16).to_le_bytes());
            code.extend_from_slice(&[0xE9]);
            code.extend_from_slice(&(i % 13 * 32).to_le_bytes());
        }
        std::fs::write(input.join("code.bin"), &code).unwrap();
        for threads in [1, 4] {
            let out = scratch.0.join(format!("out-bcj2-{threads}.7z"));
            let opts = Opts {
                input: Some(input.clone()),
                out: Some(out.clone()),
                threads,
                level: 5,
                filter: "bcj2".into(),
                ..Opts::default()
            };
            encode(&opts).unwrap();
            let mut reader =
                sevenz_turbo::ArchiveReader::open(&out, sevenz_turbo::Password::empty()).unwrap();
            let archive = reader.archive().clone();
            assert!(!archive.blocks.is_empty());
            for index in 0..archive.blocks.len() {
                let coders = archive.block_coders(index);
                assert_eq!(coders.len(), 4, "threads {threads}, block {index}");
                assert_eq!(coders[3].encoder_method_id(), EncoderMethod::ID_BCJ2);
                assert_eq!(coders[2].encoder_method_id(), EncoderMethod::ID_LZMA2);
            }
            let mut seen = None;
            reader
                .for_each_entries(|entry, data| {
                    if entry.name() == "code.bin" {
                        let mut bytes = Vec::new();
                        data.read_to_end(&mut bytes)?;
                        seen = Some(bytes);
                    } else {
                        std::io::copy(data, &mut std::io::sink())?;
                    }
                    Ok(true)
                })
                .unwrap();
            assert_eq!(seen.as_deref(), Some(&code[..]), "threads {threads}");
        }
        let refused = Opts {
            input: Some(input.clone()),
            out: Some(scratch.0.join("refused.7z")),
            threads: 1,
            level: 5,
            filter: "bcj2".into(),
            password: Some("p".into()),
            ..Opts::default()
        };
        assert!(encode(&refused).is_err());
    }

    #[test]
    fn the_stream_lane_refuses_a_hook_that_misses_or_misreports() {
        let expected: BTreeMap<usize, u32> = [(0, 0xAA), (1, 0xBB), (2, 0xCC)].into();
        assert!(check_reported_crcs(&expected, &[(0, 0xAA), (1, 0xBB), (2, 0xCC)], true).is_ok());
        // One file never reported.
        assert!(check_reported_crcs(&expected, &[(0, 0xAA), (2, 0xCC)], true).is_err());
        // Nothing reported at all.
        assert!(check_reported_crcs(&expected, &[], true).is_err());
        // A wrong CRC, a duplicate and a stranger.
        assert!(check_reported_crcs(&expected, &[(0, 0xAA), (1, 0x00), (2, 0xCC)], true).is_err());
        assert!(
            check_reported_crcs(
                &expected,
                &[(0, 0xAA), (0, 0xAA), (1, 0xBB), (2, 0xCC)],
                true
            )
            .is_err()
        );
        assert!(
            check_reported_crcs(&expected, &[(0, 0xAA), (1, 0xBB), (2, 0xCC), (9, 1)], true)
                .is_err()
        );
        // Without verification the hook is not held to anything.
        assert!(check_reported_crcs(&expected, &[], false).is_ok());
    }

    /// Interleaved cursors, more of them than there are windows, each
    /// seeking to its own place before every read as sevenz-rust2's shared
    /// pack-stream reader does, read the file's bytes; so do reads larger
    /// than a window, reads across a window's end, and the relative seeks.
    #[test]
    fn the_upstream_input_reads_the_file_through_interleaved_seeks() {
        let scratch = Scratch::new("upstream-input");
        let path = scratch.0.join("archive.bin");
        let len = UPSTREAM_WINDOW * (UPSTREAM_WINDOWS + 4) + 123;
        let bytes: Vec<u8> = (0..len).map(|i| (i * 31 + i / 997) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        let mut input = UpstreamInput::open(&path).unwrap();

        let cursors = UPSTREAM_WINDOWS + 2;
        let stride = len / cursors;
        let mut at: Vec<usize> = (0..cursors).map(|c| c * stride).collect();
        let mut buf = vec![0u8; UPSTREAM_WINDOW * 2];
        for round in 0..400 {
            for (c, pos) in at.iter_mut().enumerate() {
                let want = [1, 7, 4096, UPSTREAM_WINDOW + 5][(round + c) % 4];
                input.seek(SeekFrom::Start(*pos as u64)).unwrap();
                let n = input.read(&mut buf[..want]).unwrap();
                assert_eq!(&buf[..n], &bytes[*pos..*pos + n], "cursor {c} at {pos}");
                assert_eq!(n == 0, *pos == len, "cursor {c} at {pos}");
                *pos += n;
            }
        }

        assert_eq!(input.seek(SeekFrom::End(-3)).unwrap(), len as u64 - 3);
        let mut tail = Vec::new();
        input.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, &bytes[len - 3..]);
        input.seek(SeekFrom::Start(10)).unwrap();
        assert_eq!(input.seek(SeekFrom::Current(-4)).unwrap(), 6);
        let mut all = Vec::new();
        input.read_to_end(&mut all).unwrap();
        assert_eq!(all, &bytes[6..]);
        assert!(input.seek(SeekFrom::Current(-(len as i64) - 1)).is_err());
    }
}
