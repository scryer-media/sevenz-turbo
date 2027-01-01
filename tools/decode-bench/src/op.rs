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
//!                        [--adaptive [--poll-ms MS]]
//!                        [--engine turbo|upstream] [--digest] [--ledger]
//! decode-bench op encode --input DIR --out FILE [--level L] [--threads N]
//!                        [--non-solid] [--password P] [--filter bcj2]
//!                        [--engine turbo|upstream]
//! decode-bench op tree   --input PATH --out FILE [--route ROUTE] [--level L] [--store]
//!                        [--threads N] [--password P]
//!                        ROUTE: solid|non-solid|stored|streamed|mixed|compress
//! ```
//!
//! A decode counts the bytes it drains and does nothing else with them, as
//! `7zz t` does: the timed rows are run without `--digest`. The harness asks
//! for the order-sensitive digest of the output in a separate, untimed run,
//! to hold every engine to the same bytes.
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

const USAGE: &str = "usage: decode-bench op version|list|decode|encode|tree [options]";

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
    adaptive: bool,
    poll_ms: u64,
    digest: bool,
    ledger: bool,
    engine: String,
    level: u32,
    non_solid: bool,
    /// The filter an encode puts before LZMA2: "" for none, or "bcj2".
    filter: String,
    /// The crate helper `op tree` adds the source with; "" for `solid`.
    route: String,
    /// `op tree` stores the members instead of coding them.
    store: bool,
}

/// Runs one operation and exits.
pub fn main(args: Vec<String>) -> ! {
    let Some((kind, rest)) = args.split_first() else {
        usage("op needs a kind")
    };
    let opts = parse(rest);
    let started = Instant::now();
    let result = match kind.as_str() {
        "version" => Ok(version()),
        "list" => list(&opts),
        "decode" => match opts.engine.as_str() {
            "" | "turbo" => decode_turbo(&opts),
            "upstream" => decode_upstream(&opts),
            other => usage(&format!("unknown engine {other}")),
        },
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

fn parse(args: &[String]) -> Opts {
    let mut opts = Opts {
        threads: 1,
        level: 5,
        poll_ms: ADAPTIVE_POLL_MS,
        ..Opts::default()
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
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
            "--adaptive" => opts.adaptive = true,
            "--poll-ms" => {
                opts.poll_ms = value()
                    .parse()
                    .unwrap_or_else(|_| usage("--poll-ms takes milliseconds"));
            }
            "--digest" => opts.digest = true,
            "--ledger" => opts.ledger = true,
            "--engine" => opts.engine = value(),
            "--level" => {
                opts.level = value()
                    .parse()
                    .unwrap_or_else(|_| usage("--level takes 0-9"));
            }
            "--non-solid" => opts.non_solid = true,
            "--route" => opts.route = value(),
            "--store" => opts.store = true,
            "--filter" => {
                opts.filter = value();
                if opts.filter != "bcj2" {
                    usage("--filter takes bcj2");
                }
            }
            other => usage(&format!("unknown option {other}")),
        }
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
}

impl std::io::Write for DirectSink<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.out.update(bytes);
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
    reader.set_input_complete(true);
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
    // them into.
    let mut sink = DirectSink {
        out: Output::new(opts.digest),
        handle: &handle,
        max_spawned: 0,
        parallel_seen: false,
    };
    let mut entries = 0u64;
    let mut each = |entry: &sevenz_turbo::ArchiveEntry,
                    rd: &mut dyn sevenz_turbo::EntryRead|
     -> Result<bool, sevenz_turbo::Error> {
        if !entry.is_directory() {
            entries += 1;
            rd.write_rest(&mut sink)?;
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

/// The largest solid block the crate's own `push_source_path` builds.
const MAX_SOLID_BLOCK: u64 = 4 << 30;

/// Writes an archive of `--input` (a directory) with LZMA2 at `--level`,
/// solid unless `--non-solid`, AES-256 when `--password` is given.
///
/// `--filter bcj2` writes the BCJ2 chain 7zz writes for `-mf=BCJ2`: BCJ2
/// first, its main stream into LZMA2 at `--level`, and its call and jump
/// streams into the crate's own LZMA side coders. The crate does not combine
/// BCJ2 with AES, so the two are refused together.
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
    let lzma2 = if threads > 1 {
        Lzma2Options::from_level_mt(opts.level, threads, block)
    } else {
        Lzma2Options::from_level(opts.level)
    };
    let mut methods = Vec::new();
    if let Some(password) = opts.password.as_deref() {
        methods.push(AesEncoderOptions::new(sevenz_turbo::Password::from(password)).into());
    }
    methods.push(lzma2.into());
    let bcj2 = opts.filter == "bcj2";
    if bcj2 {
        if opts.password.is_some() {
            return Err("--filter bcj2 cannot be combined with --password".into());
        }
        methods.push(sevenz_turbo::EncoderMethod::BCJ2_FILTER.into());
    }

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
    Ok(vec![
        ("engine", str("sevenz-turbo")),
        ("crypto_backend", str(sevenz_turbo::crypto_backend())),
        ("threads", Json::Int(u64::from(threads))),
        ("level", Json::Int(u64::from(opts.level))),
        ("dictionary", Json::Int(u64::from(dict))),
        ("block_size", Json::Int(if threads > 1 { block } else { 0 })),
        ("solid", Json::Bool(!opts.non_solid)),
        ("filter", str(if bcj2 { "bcj2" } else { "none" })),
        ("encrypted", Json::Bool(opts.password.is_some())),
        ("files", Json::Int(files)),
        ("bytes_in", Json::Int(bytes_in)),
        ("bytes_out", Json::Int(bytes_out)),
    ])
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
/// `--route streamed` and `--route mixed` are the rest of it: see
/// [`post_members`].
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
    if route == "compress" {
        if opts.store || opts.password.is_some() {
            usage("--route compress takes no --store or --password");
        }
        sevenz_turbo::compress_to_path(input, out).map_err(|e| e.to_string())?;
    } else if route == "streamed" || route == "mixed" {
        if opts.store {
            usage("--route streamed and mixed take no --store");
        }
        post_members(opts, &source_members(input)?, out, route == "mixed")?;
    } else {
        let mut writer = sevenz_turbo::ArchiveWriter::create(out).map_err(|e| e.to_string())?;
        let mut methods = Vec::new();
        if let Some(password) = opts.password.as_deref() {
            methods.push(AesEncoderOptions::new(sevenz_turbo::Password::from(password)).into());
        }
        methods.push(if opts.store || route == "stored" {
            sevenz_turbo::EncoderMethod::COPY.into()
        } else {
            Lzma2Options::from_level(opts.level).into()
        });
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
    Ok(vec![
        ("engine", str("sevenz-turbo")),
        ("route", str(route)),
        ("store", Json::Bool(opts.store || route == "stored")),
        ("encrypted", Json::Bool(opts.password.is_some())),
        ("bytes_out", Json::Int(bytes_out)),
    ])
}

/// Writes an archive of `members` as a posting client lays one out: the stored
/// members first, then a block of LZMA2 at `--level` for each of the others,
/// coded with `stream_block` straight into its place in the file before the
/// stored members are written. With `mixed` every other member is stored;
/// without it none is. A member shorter than one LZMA2 block, and every
/// member at `--threads 1`, is coded on one thread.
fn post_members(opts: &Opts, members: &[Member], out: &Path, mixed: bool) -> Result<(), String> {
    use sevenz_turbo::encoder_options::{AesEncoderOptions, EncoderOptions, Lzma2Options};
    use sevenz_turbo::{
        ArchiveEntry, ArchiveWriter, BlockIv, EncoderConfiguration, EncoderMethod, SourceReader,
        stream_block,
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
        if mixed && i % 2 == 0 {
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
        let options = if opts.threads <= 1 || member.size < block {
            single.clone()
        } else {
            let threads = member.size.div_ceil(block).min(u64::from(opts.threads)) as u32;
            Lzma2Options::from_level_mt(opts.level, threads, block)
        };
        let source = File::open(&member.path).map_err(|e| e.to_string())?;
        blocks.push(
            stream_block(
                std::sync::Arc::new(chain(options.into())),
                vec![entry(member)],
                vec![SourceReader::new(source)],
                BlockIv::Random,
                &mut file,
            )
            .map_err(|e| e.to_string())?,
        );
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
/// BCJ2 encoder, so `--filter bcj2` is refused.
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

    if opts.filter == "bcj2" {
        return Err("sevenz-rust2 0.22.2 has no BCJ2 encoder".into());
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
