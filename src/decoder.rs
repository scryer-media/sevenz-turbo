use std::io::Read;
use std::sync::Arc;

#[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
mod bzip2;
#[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
use bzip2::Bzip2Decoder;

#[cfg(all(
    test,
    feature = "bzip2",
    feature = "compress",
    not(target_arch = "wasm32")
))]
mod bzip2_tests;

#[cfg(feature = "bzip2")]
use bzip2_turbo::Decoder as BzDecoder;
#[cfg(feature = "deflate")]
use flate2::bufread::DeflateDecoder;
use lzma_turbo::LzmaReader;
#[cfg(feature = "ppmd")]
use ppmd_turbo::{
    Arena as PpmdArena, Params as PpmdParams, SevenZDecoder as PpmdDecoder, io::SevenZReader,
};

#[cfg(any(feature = "brotli", feature = "mbrotli"))]
use crate::codec::brotli::BrotliDecoder;
#[cfg(feature = "lz4")]
use crate::codec::lz4::Lz4Decoder;
use crate::codec::lzma_turbo::{ReaderSlot, Reuse, Reused, WindowLoan};
use crate::codec::{
    filter::{bcj::BcjReader, delta::DeltaReader},
    lzma_turbo::{
        Lzma2Coder, Lzma2Control, Lzma2Plan, PackedInput, lzma2_clamped_prop, lzma2_decoder,
        lzma2_dictionary_size,
    },
};
use crate::container::{ArchiveLimits, coder_memory_estimate};
#[cfg(feature = "aes256")]
use crate::encryption::Aes256Sha256Decoder;
use crate::{Password, archive::EncoderMethod, block::Coder, error::Error};

/// Bytes a decoder that reads its input in small pieces is given at a time.
///
/// PPMd's range decoder takes its input one byte per call, Brotli and the
/// BCJ filters a few kilobytes, and straight off a pack stream every one of
/// those calls is a read system call: a PPMd block of 15 MB took 15 million
/// of them, and spent as long in the kernel as decoding. 7-Zip's filter
/// coders read at least this much at a time. [`PackInput`] hands a read at
/// least this large straight through, so a coder that already reads in large
/// pieces costs no second copy, and no buffer.
pub(crate) const INPUT_BUF_SIZE: usize = 64 << 10;

/// Everything a coder needs that is not in the archive: the caller's limits,
/// how many threads they will allow, and the live link to the LZMA2 coder.
///
/// It replaces the two loose parameters (`max_mem_limit_kb`, `threads`) that
/// upstream threads through the decode-stack builders. Bundling them is what
/// lets the LZMA2 coder be handed a control block as well without every
/// function between here and the reader growing a ninth argument.
#[derive(Clone, Copy)]
pub(crate) struct DecodeOptions<'a> {
    /// What the caller will let the archive allocate.
    pub(crate) limits: &'a ArchiveLimits,
    /// Thread ceiling for coders that can use one. One means inline.
    pub(crate) threads: u32,
    /// Build the LZMA2 coder so it can widen later even at one thread.
    pub(crate) adaptive_lzma2: bool,
    /// The caller permits framing reads anywhere in the complete input.
    pub(crate) input_complete: bool,
    /// The same packed bytes with independent cursors. Only complete-input
    /// graph decoding may hand these cursors to pipeline workers.
    pub(crate) positional: Option<&'a Arc<dyn crate::positional::ReadAt>>,
    /// The same complete bytes, for a folder decoded beside others: the
    /// workers of its LZMA2 coder may read their runs from it, and nothing
    /// else that `input_complete` allows is done. `None` unless the caller
    /// permits reads anywhere in the input.
    pub(crate) lzma2_source: Option<&'a Arc<dyn crate::positional::ReadAt>>,
    /// Complete seekable framing proved a lone unfiltered LZMA2 run.
    /// Keep its control/CRC plan, but enter the ring without read-ahead.
    pub(crate) single_run_lzma2: bool,
    /// The bytes this chain's one LZMA2 coder reads, when they can be read at
    /// an offset: a parallel decode then reads them on threads of its own.
    pub(crate) lzma2_packed: Option<&'a PackedInput>,
    /// Whether the header's checksums are to be checked at all. False only
    /// when the caller has said it verifies the bytes by other means.
    pub(crate) verify_checksums: bool,
    /// The live link back to the reader, when there is one. The header decode
    /// has none: it is one small block on the calling thread, before the
    /// caller has had any chance to ask for anything else.
    pub(crate) lzma2_control: Option<&'a Arc<Lzma2Control>>,
    /// Where the consumer's boundaries fall in this block's decoded stream —
    /// the offsets its files start at — so that a parallel LZMA2 coder can
    /// checksum each piece in the worker that produced it. Empty when nothing
    /// is to be checksummed there.
    pub(crate) checksum_splits: &'a [u64],
    /// Whether the caller checks each of this block's files against its own
    /// CRC-32 as it reads it. A block holding one file whose only checksum is
    /// that file's would otherwise be checked twice over the same bytes: once
    /// by the block's verifying reader, with the CRC borrowed from the file,
    /// and again by the caller's. False wherever the block's reader is the
    /// only check there is.
    pub(crate) files_verified: bool,
    /// Decoder memory, in kilobytes, that the other coders of this chain have
    /// already been granted out of `limits.memory_limit_bytes`. Set from
    /// [`check_chain_memory`]; a coder that fits itself to what is left
    /// (Zstandard's window) subtracts it, so that the chain stays within the
    /// limit as a whole rather than each coder within it alone.
    #[cfg_attr(not(any(feature = "zstd", feature = "mzstd")), allow(dead_code))]
    pub(crate) reserved_kb: usize,
    /// Kilobytes the memory model holds for the coders of this chain that
    /// [`check_chain_memory`] does not size, the filters and the fixed-size
    /// codecs, at [`unsized_coders_memory_kb`]'s figures. Not in
    /// `reserved_kb`; [`admit_chain`] has checked both against the limit.
    /// What the chain may hold beyond its coders, the parallel LZMA2 plan's
    /// buffers and the pipeline's pipes, is sized against the limit less
    /// these as well.
    pub(crate) unsized_kb: usize,
    /// How many Zstandard coders the chain has: they share what the other
    /// coders leave of the limit, see [`zstd_window_budget_kb`].
    #[cfg_attr(not(any(feature = "zstd", feature = "mzstd")), allow(dead_code))]
    pub(crate) zstd_coders: usize,
    /// Whether the chain being built decrypts (`Block::is_encrypted`): a
    /// coder that cannot make sense of its input then reports a possible
    /// wrong password, and otherwise damage, whatever password was supplied.
    pub(crate) encrypted: bool,
    /// Where an LZMA or single-threaded LZMA2 coder takes its buffers from
    /// and leaves them for the walk's next folder. None for a decode with no
    /// next folder, which frees them.
    pub(crate) reader_slot: Option<&'a Arc<ReaderSlot>>,
}

impl<'a> DecodeOptions<'a> {
    /// The options the header decode runs with: the caller's limits, one
    /// thread, no live control.
    pub(crate) fn header(limits: &'a ArchiveLimits) -> Self {
        Self {
            limits,
            threads: 1,
            adaptive_lzma2: false,
            input_complete: false,
            positional: None,
            lzma2_source: None,
            single_run_lzma2: false,
            lzma2_packed: None,
            verify_checksums: true,
            lzma2_control: None,
            checksum_splits: &[],
            files_verified: false,
            reserved_kb: 0,
            unsized_kb: 0,
            zstd_coders: 0,
            // Set from the header's own block once it has been read.
            encrypted: false,
            reader_slot: None,
        }
    }

    /// The same options, for a chain [`admit_chain`] has admitted.
    pub(crate) fn reserving(self, chain: ChainMemory) -> Self {
        Self {
            reserved_kb: chain.reserved_kb,
            unsized_kb: chain.unsized_kb,
            zstd_coders: chain.zstd_coders,
            ..self
        }
    }

    /// The same options, for a chain that does or does not decrypt.
    pub(crate) fn decrypting(self, encrypted: bool) -> Self {
        Self { encrypted, ..self }
    }

    /// The buffers an LZMA coder charged `own_kb` may take over from the
    /// folder before, when its walk keeps any.
    ///
    /// Under a finite limit they are held to what the limit, or the slot's
    /// own share of it, leaves beside everything else the chain is charged.
    /// Zstandard windows are fitted to all of that, so beside one the coder
    /// keeps to its own charge. Only the chain's first coder to ask finds
    /// buffers parked; the others allocate what they were charged.
    fn reuse(&self, own_kb: usize) -> Option<Reuse<'a>> {
        let slot = self.reader_slot?;
        let own = (own_kb as u64).saturating_mul(1024);
        let room = if self.zstd_coders > 0 {
            own
        } else {
            lzma2_plan_budget(
                self.limits.memory_limit_bytes.min(slot.share()),
                self.reserved_kb,
                self.unsized_kb,
                own_kb,
            )
        };
        Some(Reuse::new(slot, own, room))
    }

    /// Frees what the folder before left parked, for a decode that will not
    /// use it.
    fn drop_parked(&self) {
        if let Some(slot) = self.reader_slot {
            slot.clear();
        }
    }

    /// Whether the checksums of this block are being computed by the LZMA2
    /// workers rather than by whoever consumes the output.
    ///
    /// True only once the coder has actually been built and engaged the
    /// parallel path: a plan can always degrade to the single-threaded
    /// decoder, which computes no checksums, so the answer is read from the
    /// live coder and not from what was asked for. True as well for a stored
    /// folder whose reader thread checksums what it reads
    /// (`reader::store_overlap`), once that thread has been started.
    pub(crate) fn folding_checksums(&self) -> bool {
        !self.checksum_splits.is_empty()
            && self
                .lzma2_control
                .is_some_and(|control| control.progress().is_some() || control.folds_elsewhere())
    }
}

/// A stage of a decode chain that may hand its output over from a buffer of
/// its own, rather than copying it into one of the caller's.
///
/// A coder that decodes into blocks it holds anyway, the parallel LZMA2 coder,
/// can give a consumer each block as it stands; read through `Read`, the same
/// bytes are copied into the caller's buffer first, and a consumer that only
/// writes them on has paid for a buffer and a copy it did not need. Every
/// other stage keeps the default and is read.
pub(crate) trait DecodeRead: Read {
    /// Whether this fixed chain supports borrowed delivery. A supported
    /// reader may decline one span at a dictionary boundary and resume after
    /// an ordinary read; unsupported chains keep their existing push/copy path.
    fn supports_borrowed(&self) -> bool {
        false
    }

    /// One complete Read-equivalent span, validated by outer wrappers before
    /// delivery. Unsupported must leave input and state untouched. Unlike
    /// push, this preserves the copying Read path's error-side visibility.
    fn read_borrowed(
        &mut self,
        max: usize,
        sink: &mut dyn FnMut(&[u8]) -> std::io::Result<()>,
    ) -> Option<std::io::Result<usize>> {
        let _ = (max, sink);
        None
    }

    /// Hands up to `max` of the next bytes to `sink`, in order and straight
    /// from this stage's own output, and says how many that was. `Ok(0)` is
    /// the end of the stream, as it is from `read`.
    ///
    /// `None` means this stage keeps no output of its own to hand over, and
    /// is to be read instead.
    fn push(&mut self, max: usize, sink: &mut dyn FnMut(&[u8])) -> Option<std::io::Result<usize>> {
        let _ = (max, sink);
        None
    }

    /// Exchanges `spare` for an owned piece of at most `max` bytes. On
    /// success its length equals the returned count; zero means EOF. `None`
    /// leaves both the stream position and `spare` unchanged for a Read
    /// fallback. Only queued pipeline output currently implements this.
    fn take_chunk(&mut self, max: usize, spare: &mut Vec<u8>) -> Option<std::io::Result<usize>> {
        let _ = (max, spare);
        None
    }
}

impl<T: DecodeRead + ?Sized> DecodeRead for Box<T> {
    fn supports_borrowed(&self) -> bool {
        (**self).supports_borrowed()
    }

    fn read_borrowed(
        &mut self,
        max: usize,
        sink: &mut dyn FnMut(&[u8]) -> std::io::Result<()>,
    ) -> Option<std::io::Result<usize>> {
        (**self).read_borrowed(max, sink)
    }

    fn push(&mut self, max: usize, sink: &mut dyn FnMut(&[u8])) -> Option<std::io::Result<usize>> {
        (**self).push(max, sink)
    }

    fn take_chunk(&mut self, max: usize, spare: &mut Vec<u8>) -> Option<std::io::Result<usize>> {
        (**self).take_chunk(max, spare)
    }
}

impl<T: DecodeRead + ?Sized> DecodeRead for &mut T {
    fn supports_borrowed(&self) -> bool {
        (**self).supports_borrowed()
    }

    fn read_borrowed(
        &mut self,
        max: usize,
        sink: &mut dyn FnMut(&[u8]) -> std::io::Result<()>,
    ) -> Option<std::io::Result<usize>> {
        (**self).read_borrowed(max, sink)
    }

    fn push(&mut self, max: usize, sink: &mut dyn FnMut(&[u8])) -> Option<std::io::Result<usize>> {
        (**self).push(max, sink)
    }

    fn take_chunk(&mut self, max: usize, spare: &mut Vec<u8>) -> Option<std::io::Result<usize>> {
        (**self).take_chunk(max, spare)
    }
}

/// A stage that is only ever read: a pack stream, or a pipe from a coder on
/// a thread of its own.
pub(crate) struct ReadOnly<R>(pub(crate) R);

impl<R: Read> Read for ReadOnly<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl<R: Read> DecodeRead for ReadOnly<R> {}

/// A pack stream as the coder at the bottom of a chain reads it: a read of
/// [`INPUT_BUF_SIZE`] bytes, or of everything the stream has left, goes
/// straight into the coder's own buffer, and a smaller one is served from a
/// buffer of this reader's.
///
/// That buffer is allocated by the first read that needs it, and holds no more
/// than the stream has left then. An LZMA or LZMA2 coder reads
/// [`INPUT_BUF_SIZE`] at a time and never makes one, which an archive of many
/// small folders would otherwise pay for once a folder. The memory model
/// charges every chain the full size all the same.
pub(crate) struct PackInput<R> {
    input: R,
    /// What `input` has still to give.
    left: u64,
    buffer: Vec<u8>,
    /// The bytes of `buffer` read and not yet handed on.
    start: usize,
    end: usize,
}

impl<R: Read> PackInput<R> {
    /// `left` is the length of the pack stream `input` reads, which ends there.
    pub(crate) fn new(input: R, left: u64) -> Self {
        Self {
            input,
            left,
            buffer: Vec::new(),
            start: 0,
            end: 0,
        }
    }

    /// The most one read of the stream can use.
    fn piece(&self) -> usize {
        usize::try_from(self.left).map_or(INPUT_BUF_SIZE, |left| left.min(INPUT_BUF_SIZE))
    }

    /// Reads into the buffer, which is empty. It stays so at the end of the
    /// stream, and after an error.
    fn fill(&mut self) -> std::io::Result<()> {
        let piece = self.piece();
        if self.buffer.len() < piece {
            self.buffer = vec![0; piece];
        }
        self.start = 0;
        self.end = 0;
        self.end = self.input.read(&mut self.buffer[..piece])?;
        self.left = self.left.saturating_sub(self.end as u64);
        Ok(())
    }
}

impl<R: Read> Read for PackInput<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.start == self.end {
            if buf.len() >= self.piece() {
                let size = self.input.read(buf)?;
                self.left = self.left.saturating_sub(size as u64);
                return Ok(size);
            }
            self.fill()?;
        }
        let size = buf.len().min(self.end - self.start);
        buf[..size].copy_from_slice(&self.buffer[self.start..self.start + size]);
        self.start += size;
        Ok(size)
    }
}

/// Pushes from the buffer the chain's input estimate already charges. COPY
/// needs no second output allocation when this is its source.
impl<R: Read> DecodeRead for PackInput<R> {
    fn push(&mut self, max: usize, sink: &mut dyn FnMut(&[u8])) -> Option<std::io::Result<usize>> {
        if max == 0 {
            return Some(Ok(0));
        }
        while self.start == self.end {
            match self.fill() {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Some(Err(error)),
                Ok(()) => break,
            }
        }
        let size = max.min(self.end - self.start);
        if size != 0 {
            sink(&self.buffer[self.start..self.start + size]);
            self.start += size;
        }
        Some(Ok(size))
    }
}

/// Maximum owned output for a COPY or AES push. Allocated only on demand.
pub(crate) const PUSH_BUFFER_BYTES: usize = 1 << 20;

/// COPY's push buffer belongs to the coder; ordinary reads use the caller's.
pub(crate) struct CopyReader<R> {
    input: R,
    buffer: Vec<u8>,
    push_enabled: bool,
    /// What is left of the coder's declared output. The push buffer is never
    /// grown past it, so a small stored member allocates and zeroes a buffer
    /// its own size rather than [`PUSH_BUFFER_BYTES`]; on an archive of many
    /// small stored folders that zeroing was a measurable share of the decode.
    remaining: u64,
}

impl<R: Read> Read for CopyReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.input.read(buffer)?;
        self.remaining = self.remaining.saturating_sub(read as u64);
        Ok(read)
    }
}

impl<R: Read> CopyReader<R> {
    fn push(&mut self, max: usize, sink: &mut dyn FnMut(&[u8])) -> std::io::Result<usize> {
        let left = usize::try_from(self.remaining).unwrap_or(usize::MAX);
        let want = max.min(PUSH_BUFFER_BYTES).min(left);
        if want == 0 {
            return Ok(0);
        }
        if self.buffer.len() < want {
            self.buffer
                .try_reserve_exact(want - self.buffer.len())
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::OutOfMemory, error))?;
            self.buffer.resize(want, 0);
        }
        let read = loop {
            match self.input.read(&mut self.buffer[..want]) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        if read != 0 {
            self.remaining = self.remaining.saturating_sub(read as u64);
            sink(&self.buffer[..read]);
        }
        Ok(read)
    }
}

impl<R: Read> DecodeRead for Decoder<R> {
    fn supports_borrowed(&self) -> bool {
        match self {
            Decoder::Lzma2(r) => r.supports_borrowed(),
            Decoder::Bcj(_) => true,
            _ => false,
        }
    }

    fn read_borrowed(
        &mut self,
        max: usize,
        sink: &mut dyn FnMut(&[u8]) -> std::io::Result<()>,
    ) -> Option<std::io::Result<usize>> {
        match self {
            Decoder::Lzma2(r) => r.read_borrowed(max, sink),
            Decoder::Bcj(r) => Some(r.deliver(max, sink)),
            _ => None,
        }
    }

    fn push(&mut self, max: usize, sink: &mut dyn FnMut(&[u8])) -> Option<std::io::Result<usize>> {
        match self {
            Decoder::Lzma2(r) => r.push(max, sink),
            Decoder::Copy(r) if r.push_enabled => Some(r.push(max, sink)),
            #[cfg(feature = "aes256")]
            Decoder::Aes256Sha256(r) => Some(r.push(max, sink)),
            _ => None,
        }
    }
}

#[cfg(test)]
thread_local! {
    /// How many LZMA2 coders this thread has built with a parallel plan, for
    /// a test that counts a chain's.
    pub(crate) static PARALLEL_LZMA2_PLANS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

pub enum Decoder<R: Read> {
    Copy(CopyReader<R>),
    Lzma(Box<Reused<LzmaReader<R>>>),
    Lzma2(Box<Lzma2Coder<R>>),
    #[cfg(feature = "ppmd")]
    Ppmd(Box<SevenZReader<std::io::BufReader<R>>>),
    Bcj(BcjReader<R>),
    // Boxed: the filter's history (260 bytes on wasm32) would size every variant.
    Delta(Box<DeltaReader<R>>),
    #[cfg(any(feature = "brotli", feature = "mbrotli"))]
    Brotli(Box<BrotliDecoder<R>>),
    #[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
    Bzip2(Box<Bzip2Decoder<R>>),
    #[cfg(feature = "deflate")]
    Deflate(DeflateDecoder<std::io::BufReader<R>>),
    #[cfg(feature = "lz4")]
    Lz4(Lz4Decoder<R>),
    #[cfg(any(feature = "zstd", feature = "mzstd"))]
    Zstd(crate::codec::zstandard::Decoder<R>),
    #[cfg(feature = "aes256")]
    Aes256Sha256(Box<Aes256Sha256Decoder<R>>),
}

impl<R: Read> Read for Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Decoder::Copy(r) => r.read(buf),
            Decoder::Lzma(r) => r.read(buf),
            Decoder::Lzma2(r) => r.read(buf),
            #[cfg(feature = "ppmd")]
            Decoder::Ppmd(r) => r.read(buf),
            Decoder::Bcj(r) => r.read(buf),
            Decoder::Delta(r) => r.read(buf),
            #[cfg(any(feature = "brotli", feature = "mbrotli"))]
            Decoder::Brotli(r) => r.read(buf),
            #[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
            Decoder::Bzip2(r) => r.read(buf),
            #[cfg(feature = "deflate")]
            Decoder::Deflate(r) => r.read(buf),
            #[cfg(feature = "lz4")]
            Decoder::Lz4(r) => r.read(buf),
            #[cfg(any(feature = "zstd", feature = "mzstd"))]
            Decoder::Zstd(r) => r.read(buf),
            #[cfg(feature = "aes256")]
            Decoder::Aes256Sha256(r) => r.read(buf),
        }
    }
}

/// The window a sized coder decodes into, the LZMA or LZMA2 dictionary or the
/// PPMd model arena, and what the coder holds with and without it.
///
/// Where the window comes from, RAM or the caller's
/// [`crate::WindowAllocator`], is decided here and nowhere else: by
/// [`ArchiveLimits::lends`] on [`Window::bytes`]. The chain check, the
/// per-coder check, the coder's construction and
/// [`crate::Archive::decoder_memory`] all ask the same value, and charge
/// the same figure, [`Window::ram_kb`], rounded the same way.
#[derive(Clone, Copy)]
struct Window {
    /// The buffer the codec allocates, in bytes: what the caller's allocator
    /// is asked for when the window is lent, and what is charged when it is
    /// not.
    bytes: u64,
    /// Bytes the coder holds in RAM beyond its window, lent or not.
    state: u64,
    /// For LZMA2, the most one buffer of a threaded decoder's workers can
    /// be: `lzma-turbo`'s `Lzma2Decoder::max_worker_window_len`.
    worker: Option<u64>,
}

impl Window {
    /// An LZMA dictionary of `dict_size`, already clamped, for a coder whose
    /// first property byte is `lclppb`: the probability table it sizes is
    /// state, see [`crate::codec::lzma_turbo::lzma_state_bytes`].
    fn lzma(lclppb: u8, dict_size: u32) -> Self {
        Self {
            bytes: crate::codec::lzma_turbo::lzma_window_bytes(dict_size),
            state: crate::codec::lzma_turbo::lzma_state_bytes(lclppb),
            worker: None,
        }
    }

    /// An LZMA2 dictionary of property `dict_prop`, already clamped: the
    /// window `lzma-turbo`'s `Lzma2Decoder::window_len` gives for it.
    fn lzma2(dict_prop: u8) -> Result<Self, Error> {
        Ok(Self {
            bytes: crate::codec::lzma_turbo::lzma2_window_bytes(dict_prop)?,
            state: crate::codec::lzma_turbo::LZ_STATE_BYTES,
            worker: Some(crate::codec::lzma_turbo::lzma2_worker_window_bytes(
                dict_prop,
            )?),
        })
    }

    /// A PPMd model of `memory_size` bytes, with the decoder's tables and the
    /// [`INPUT_BUF_SIZE`] buffer [`add_decoder`] reads its input through
    /// charged at `crate::container`'s PPMd margin.
    #[cfg(feature = "ppmd")]
    fn ppmd(memory_size: u32) -> Self {
        Self {
            bytes: crate::container::ppmd_arena_bytes(memory_size),
            state: crate::container::PPMD_STATE_BYTES,
            worker: None,
        }
    }

    /// The largest buffer a threaded LZMA2 decoder's workers can be lent
    /// under `limits`: [`Window::worker`] held to the ceiling, when that is
    /// over the in-RAM limit. `None` when no worker buffer is lent, for a
    /// coder that has no workers, or without an allocator.
    fn lent_worker(self, limits: &ArchiveLimits) -> Option<u64> {
        let worker = self.worker?.min(limits.max_lent_window_bytes);
        limits.lends(worker).then_some(worker)
    }

    /// Kilobytes the coder holds in RAM under `limits`: its state, and its
    /// window unless `limits` lend it, rounded up to a whole kilobyte. The one
    /// figure every check charges a sized coder.
    fn ram_kb(self, limits: &ArchiveLimits) -> usize {
        let bytes = if limits.lends(self.bytes) {
            self.state
        } else {
            self.bytes.saturating_add(self.state)
        };
        usize::try_from(bytes.div_ceil(1024)).unwrap_or(usize::MAX)
    }

    /// Whether `limits` lend this window. A lent window over
    /// `max_lent_window_bytes` is refused here, before the allocator can be
    /// asked for it.
    fn lent(self, limits: &ArchiveLimits) -> Result<bool, Error> {
        if !limits.lends(self.bytes) {
            return Ok(false);
        }
        if self.bytes > limits.max_lent_window_bytes {
            return Err(Error::limit(
                crate::Limit::LentWindowBytes,
                limits.max_lent_window_bytes,
                self.bytes,
            ));
        }
        Ok(true)
    }

    /// The loan of this window from the caller's allocator, when
    /// [`Window::lent`] says it is lent.
    fn loan(self, limits: &ArchiveLimits) -> Result<Option<WindowLoan>, Error> {
        Ok(if self.lent(limits)? {
            WindowLoan::of(limits)
        } else {
            None
        })
    }

    /// The loan an LZMA2 decoder of this window is built with: whenever
    /// `limits` set an allocator, since the decoder lends each of its
    /// buffers by its own length, and a threaded decoder's workers can lend
    /// theirs when the dictionary itself stays in RAM. The dictionary over
    /// the ceiling is still refused here first.
    fn lzma2_loan(self, limits: &ArchiveLimits) -> Result<Option<WindowLoan>, Error> {
        self.lent(limits)?;
        Ok(WindowLoan::of(limits))
    }

    /// This window under `limits`, decided as [`add_decoder`] decides it.
    fn split(self, limits: &ArchiveLimits) -> WindowSplit {
        let lent = limits.lends(self.bytes);
        WindowSplit {
            in_ram: (self.ram_kb(limits) as u64).saturating_mul(1024),
            lent: lent.then_some(self.bytes),
            worker: self.lent_worker(limits),
        }
    }

    /// The error a coder's construction failed with: the caller's allocator's
    /// own when it could not supply the window, otherwise `other`'s.
    ///
    /// `lzma-turbo` hands the allocator's error back inside the `io::Error`
    /// it fails with, a panic in the allocator included; `ppmd-turbo` keeps
    /// only its kind, so the lender keeps the error itself for that codec.
    fn failure(
        self,
        loan: Option<&WindowLoan>,
        error: std::io::Error,
        other: impl FnOnce(std::io::Error) -> Error,
    ) -> Error {
        let error = match crate::codec::lzma_turbo::window_failure(error) {
            Ok(failed) => return failed,
            Err(error) => error,
        };
        match loan.and_then(|loan| loan.lender.take_refusal()) {
            Some(error) => Error::WindowAllocatorFailed {
                bytes: self.bytes,
                error,
            },
            None => other(error),
        }
    }
}

/// The window one coder's decoder holds, by the same model [`add_decoder`]
/// builds it with: the dictionary, clamped to the coder's output the way the
/// decoder clamps it, for LZMA and LZMA2; the declared model for PPMd.
///
/// `None` for every other coder: filters and the fixed-size codecs are not
/// sized against the limit, and Zstandard's window is fitted to whatever the
/// limit leaves (see [`DecodeOptions::reserved_kb`]). `None` too for
/// properties too short to read a size out of, so that [`add_decoder`] still
/// reports them in its own words when it reaches the coder.
fn coder_window(coder: &Coder, uncompressed_len: u64) -> Option<Window> {
    let method_id = coder.encoder_method_id();
    if method_id == EncoderMethod::ID_LZMA {
        Some(Window::lzma(
            *coder.properties().first()?,
            crate::codec::lzma_turbo::clamp_dictionary(
                crate::codec::lzma_turbo::lzma_dictionary_size(coder.properties()).ok()?,
                uncompressed_len,
            ),
        ))
    } else if method_id == EncoderMethod::ID_LZMA2 {
        let dict_prop = lzma2_clamped_prop(*coder.properties().first()?, uncompressed_len);
        Window::lzma2(dict_prop).ok()
    } else {
        #[cfg(feature = "ppmd")]
        if method_id == EncoderMethod::ID_PPMD {
            let size = coder.properties().get(1..5)?;
            return Some(Window::ppmd(u32::from_le_bytes([
                size[0], size[1], size[2], size[3],
            ])));
        }
        None
    }
}

/// One coder's window under a set of limits, by the decision [`add_decoder`]
/// makes when it builds the coder: on the window clamped to the coder's
/// output.
pub(crate) struct WindowSplit {
    /// The bytes the coder holds in RAM: [`Window::ram_kb`] in bytes, its
    /// state and, unless it is lent, its window as allocated.
    pub(crate) in_ram: u64,
    /// The window asked of the caller's allocator, when it is lent.
    pub(crate) lent: Option<u64>,
    /// The largest buffer a threaded LZMA2 decoder's workers can be lent,
    /// when they can be lent any.
    pub(crate) worker: Option<u64>,
}

/// [`WindowSplit`] for `coder` decoding to `uncompressed_len` bytes under
/// `limits`; `None` for a coder with no window, as for [`coder_window`].
pub(crate) fn coder_window_split(
    coder: &Coder,
    uncompressed_len: u64,
    limits: &ArchiveLimits,
) -> Option<WindowSplit> {
    coder_window(coder, uncompressed_len).map(|window| window.split(limits))
}

/// The memory limit a block's LZMA2 plan is sized against: the caller's
/// limit less what the rest of the chain was granted by
/// [`check_chain_memory`], and what the model holds for the coders that check
/// does not size. `reserved_kb` is the whole chain's reservation, this
/// coder's own `own_kb` included, and the plan subtracts its own dictionary
/// and state itself, so only the others' share comes off here; `unsized_kb`
/// is [`unsized_coders_memory_kb`]'s figure for the chain, which is live
/// beside the plan's buffers as much as a sized coder is. A limit of
/// `u64::MAX` is no limit and stays so.
///
/// # The memory contract
///
/// What the parallel decode keeps under this budget is two ledgers summed.
/// One is the decoder's held bytes: its input pieces, the output buffers of
/// the runs out with workers, the decoded runs waiting to be handed over, and
/// the buffers parked for reuse (`lzma-turbo`'s `AdaptiveLedger`:
/// `input_bytes`, `runs_out_bytes`, `runs_waiting_bytes`, `parked_bytes`).
/// The other is the reader's queue: the pieces read and not yet handed over,
/// at their capacity. Their sum stays at or under the budget. Dictionaries,
/// coder state and allocator slack are documented additions, not bounded by
/// it: the first two are reserved out of the caller's limit by the sizes the
/// headers declare before this budget is what is left, and the third is the
/// allocator's.
fn lzma2_plan_budget(
    memory_limit_bytes: u64,
    reserved_kb: usize,
    unsized_kb: usize,
    own_kb: usize,
) -> u64 {
    if memory_limit_bytes == u64::MAX {
        return u64::MAX;
    }
    let others_kb = reserved_kb
        .saturating_sub(own_kb)
        .saturating_add(unsized_kb) as u64;
    memory_limit_bytes.saturating_sub(others_kb.saturating_mul(1024))
}

/// Refuses a coder chain whose sized coders need more decoder memory
/// *together* than `limits.memory_limit_bytes`, before any of them is built.
///
/// [`add_decoder`] checks each coder alone, which bounds nothing about a chain
/// of them: a block can declare up to `max_coders_per_block` coders, each just
/// under the limit. `coders` is each coder the decode will build with the
/// output length it will be built for, exactly as [`add_decoder`] will be
/// handed them, so a chain that fits here fits there. The refusal is the same
/// [`Error::MaxMemLimited`] the per-coder check raises, with `actaul_kb` the
/// chain's total.
///
/// `base_kb` is what the chain's caller holds under it whatever its coders
/// are: a block's pack-stream buffer ([`INPUT_BUF_SIZE`]), or nothing.
///
/// Returns the kilobytes the chain's sized coders take, with `base_kb`, for
/// [`DecodeOptions::reserving`].
pub(crate) fn check_chain_memory<'c>(
    coders: impl IntoIterator<Item = (&'c Coder, u64)>,
    limits: &ArchiveLimits,
    base_kb: usize,
) -> Result<usize, Error> {
    let max_kb = limits.memory_limit_kb();
    let mut total_kb = base_kb;
    for window in coders
        .into_iter()
        .filter_map(|(coder, len)| coder_window(coder, len))
    {
        // A lent window over the ceiling is refused before any coder of the
        // chain is built, so no allocator is asked for a window of a chain
        // that cannot be decoded.
        window.lent(limits)?;
        total_kb = total_kb.saturating_add(window.ram_kb(limits));
    }
    if total_kb > max_kb {
        return Err(Error::MaxMemLimited {
            max_kb,
            actaul_kb: total_kb,
        });
    }
    Ok(total_kb)
}

/// Kilobytes the memory model holds for the coders of a chain that
/// [`check_chain_memory`] does not count: the filters and the fixed-size
/// codecs, each at [`coder_memory_estimate`]'s figure, which is what
/// `Archive::decoder_memory_estimate` charges it when an archive is opened
/// under a limit. A coder with no figure there counts for nothing here, and
/// is refused when [`add_decoder`] reaches it.
///
/// [`admit_chain`] refuses a chain on these, a Zstandard coder's at its floor.
/// They also decide how much room a chain has beyond its coders:
/// `pipeline::Chain::new` asks before it opens its pipes, and
/// [`lzma2_plan_budget`] takes them off what the parallel LZMA2 plan may
/// hold in run buffers. They reach both as [`DecodeOptions::unsized_kb`].
///
/// `coders` is as [`check_chain_memory`] takes it.
pub(crate) fn unsized_coders_memory_kb<'c>(
    coders: impl IntoIterator<Item = (&'c Coder, u64)>,
) -> usize {
    coders
        .into_iter()
        .filter(|&(coder, len)| coder_window(coder, len).is_none())
        .filter_map(|(coder, _)| coder_memory_estimate(coder).ok())
        .map(|bytes| usize::try_from(bytes.div_ceil(1024)).unwrap_or(usize::MAX))
        .fold(0, usize::saturating_add)
}

/// What one Zstandard decoder holds beside its window: its context and its
/// block and stream buffers, rounded up. A chain is admitted with this for
/// each such coder rather than the model's [`crate::container::ZSTD_BYTES`],
/// which is for the widest window: the window is fitted to what is left.
const ZSTD_STATE_KB: usize = 1024;

/// What [`admit_chain`] found a chain to hold, for
/// [`DecodeOptions::reserving`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChainMemory {
    /// [`check_chain_memory`]'s figure.
    pub(crate) reserved_kb: usize,
    /// [`unsized_coders_memory_kb`]'s figure.
    pub(crate) unsized_kb: usize,
    /// The chain's Zstandard coders.
    pub(crate) zstd_coders: usize,
}

/// Admits a whole coder chain to `limits.memory_limit_bytes`, or refuses it
/// with [`Error::MaxMemLimited`], before any coder of it is built.
///
/// Every decode goes through this, an encoded header's and a block's alike.
/// [`check_chain_memory`] refuses on the coders sized from their properties;
/// this adds the filters and fixed-size codecs, which [`add_decoder`] builds
/// without asking, at [`coder_memory_estimate`]'s figures. Those are what
/// `Archive::decoder_memory` charges, so a limit that estimate fits is not
/// refused here. A Zstandard coder is charged [`ZSTD_STATE_KB`]: its window
/// takes its share of the rest.
///
/// `coders` gives each coder the decode will build, as [`check_chain_memory`]
/// takes them, and `base_kb` is the same as there.
pub(crate) fn admit_chain<'c, I>(
    coders: impl Fn() -> I,
    limits: &ArchiveLimits,
    base_kb: usize,
) -> Result<ChainMemory, Error>
where
    I: Iterator<Item = (&'c Coder, u64)>,
{
    let memory = ChainMemory {
        reserved_kb: check_chain_memory(coders(), limits, base_kb)?,
        unsized_kb: unsized_coders_memory_kb(coders()),
        zstd_coders: coders()
            .filter(|(coder, _)| coder.encoder_method_id() == EncoderMethod::ID_ZSTD)
            .count(),
    };
    let max_kb = limits.memory_limit_kb();
    let least_kb = memory
        .reserved_kb
        .saturating_add(fixed_coders_kb(memory.unsized_kb, memory.zstd_coders));
    if least_kb > max_kb {
        return Err(Error::MaxMemLimited {
            max_kb,
            actaul_kb: least_kb,
        });
    }
    Ok(memory)
}

/// `unsized_kb` with each of its `zstd_coders` Zstandard coders at
/// [`ZSTD_STATE_KB`] in place of the model's widest window.
fn fixed_coders_kb(unsized_kb: usize, zstd_coders: usize) -> usize {
    const MODEL_KB: usize = (crate::container::ZSTD_BYTES / 1024) as usize;
    unsized_kb
        .saturating_sub(zstd_coders.saturating_mul(MODEL_KB))
        .saturating_add(zstd_coders.saturating_mul(ZSTD_STATE_KB))
}

/// The most one Zstandard coder of a chain may take for its window, in
/// kilobytes: an equal share, among the chain's Zstandard coders, of what
/// every other coder and their own state leave of `max_kb`.
#[cfg_attr(not(any(feature = "zstd", feature = "mzstd")), allow(dead_code))]
fn zstd_window_budget_kb(
    max_kb: usize,
    reserved_kb: usize,
    unsized_kb: usize,
    zstd_coders: usize,
) -> usize {
    let held_kb = reserved_kb.saturating_add(fixed_coders_kb(unsized_kb, zstd_coders));
    max_kb.saturating_sub(held_kb) / zstd_coders.max(1)
}

pub fn add_decoder<I: Read>(
    input: I,
    uncompressed_len: u64,
    coder: &Coder,
    #[allow(unused)] password: &Password,
    opts: &DecodeOptions<'_>,
) -> Result<Decoder<I>, Error> {
    let max_mem_limit_kb = opts.limits.memory_limit_kb();
    let method = EncoderMethod::by_id(coder.encoder_method_id());
    let method = if let Some(m) = method {
        m
    } else {
        return Err(Error::UnsupportedCompressionMethod(format!(
            "{:?}",
            coder.encoder_method_id()
        )));
    };
    match method.id() {
        EncoderMethod::ID_COPY => Ok(Decoder::Copy(CopyReader {
            input,
            buffer: Vec::new(),
            remaining: uncompressed_len,
            // COPY has always required no coder allocation in the admission
            // model. Finite-budget chains preserve their upstream push
            // stage instead; read-only header decoding needs no output here.
            push_enabled: opts.limits.memory_limit_bytes == u64::MAX,
        })),
        EncoderMethod::ID_LZMA => {
            // Validate the length before touching the properties: the decoder
            // slices `[1..5]`, which would panic on an attacker-supplied short field.
            if coder.properties().len() < 5 {
                return Err(Error::corrupted("LZMA properties too short"));
            }
            // Clamp before the budget check, so a coder that declares a huge
            // dictionary for a small stream is decoded rather than refused.
            let dict_size = crate::codec::lzma_turbo::clamp_dictionary(
                crate::codec::lzma_turbo::lzma_dictionary_size(coder.properties())?,
                uncompressed_len,
            );
            let window = Window::lzma(coder.properties()[0], dict_size);
            let mem_size = window.ram_kb(opts.limits);
            if mem_size > max_mem_limit_kb {
                return Err(Error::MaxMemLimited {
                    max_kb: max_mem_limit_kb,
                    actaul_kb: mem_size,
                });
            }
            let loan = window.loan(opts.limits)?;
            if loan.is_some() {
                opts.drop_parked();
            }
            let lz = crate::codec::lzma_turbo::lzma_decoder(
                input,
                uncompressed_len,
                coder.properties(),
                dict_size,
                loan.as_ref(),
                opts.reuse(mem_size).as_ref(),
            )
            .map_err(|e| {
                window.failure(loan.as_ref(), e, |e| Error::bad_password(e, opts.encrypted))
            })?;
            Ok(Decoder::Lzma(Box::new(lz)))
        }
        EncoderMethod::ID_LZMA2 => {
            // The dictionary is a table index rather than a number here, so the
            // clamp comes back as the property byte the decoders are built from.
            let dict_prop = coder
                .properties()
                .first()
                .copied()
                .ok_or_else(|| Error::corrupted("LZMA2 properties too short"))?;
            let dict_prop = lzma2_clamped_prop(dict_prop, uncompressed_len);
            let dic_size = lzma2_dictionary_size(&[dict_prop])?;
            let window = Window::lzma2(dict_prop)?;
            let mem_size = window.ram_kb(opts.limits);
            if mem_size > max_mem_limit_kb {
                return Err(Error::MaxMemLimited {
                    max_kb: max_mem_limit_kb,
                    actaul_kb: mem_size,
                });
            }
            let loan = window.lzma2_loan(opts.limits)?;
            // The plan is sized against what stays in RAM, buffer by buffer.
            // A lent dictionary is not charged: `mem_size` is then the
            // coder's state alone, and the plan is told it holds no
            // dictionary. A worker's run buffer over the in-RAM limit is lent
            // and `lzma-turbo` charges it nothing; one at or under it is RAM
            // and charged against the budget, as the input and the queues
            // are. The thread count is the caller's.
            let budget = lzma2_plan_budget(
                opts.limits.memory_limit_bytes,
                opts.reserved_kb,
                opts.unsized_kb,
                mem_size,
            );
            let dict_in_ram = if window.lent(opts.limits)? {
                0
            } else {
                dic_size
            };
            let plan = match opts.lzma2_control {
                Some(control) => Lzma2Plan::for_block(
                    opts.threads,
                    opts.adaptive_lzma2,
                    budget,
                    dict_in_ram,
                    uncompressed_len,
                    control,
                    opts.checksum_splits,
                ),
                None => Lzma2Plan::SingleThreaded,
            };
            #[cfg(test)]
            if !matches!(plan, Lzma2Plan::SingleThreaded) {
                PARALLEL_LZMA2_PLANS.with(|plans| plans.set(plans.get() + 1));
            }
            // A parallel decode, or one on the caller's memory, has no use for
            // the buffers, and is not to hold them beside its own.
            if loan.is_some() || !matches!(plan, Lzma2Plan::SingleThreaded) {
                opts.drop_parked();
            }
            let reuse = opts.reuse(mem_size);
            let mut lz = lzma2_decoder(input, dict_prop, plan, loan.as_ref(), reuse.as_ref())
                .map_err(|e| {
                    window.failure(loan.as_ref(), e, |e| Error::bad_password(e, opts.encrypted))
                })?;
            if opts.single_run_lzma2 {
                lz.use_single_run_ring();
            }
            if let Some(packed) = opts.lzma2_packed {
                let unlimited = opts.limits.memory_limit_bytes == u64::MAX;
                // A folder beside others has its share of the threads and of
                // the memory, and gets no threads that only read.
                let ahead = opts.lzma2_source.is_none();
                lz.read_input_from(packed.clone(), unlimited, ahead);
            }
            Ok(Decoder::Lzma2(Box::new(lz)))
        }
        #[cfg(feature = "ppmd")]
        EncoderMethod::ID_PPMD => {
            let params = get_ppmd_params(coder, opts.limits)?;
            // Buffered here rather than at the bottom of the chain only, so a
            // PPMd coder anywhere - under AES, inside a BCJ2 graph, in the
            // header - reads its input in large pieces, and an AES coder
            // under it decrypts them in bulk instead of a block per call. The
            // step decoder reads straight out of this buffer.
            let input = std::io::BufReader::with_capacity(INPUT_BUF_SIZE, input);
            // 7-Zip writes no end marker: the coder's unpacked size ends the
            // stream. A stream that is corrupt or cut short fails its read as
            // an I/O error of kind `InvalidData` or `UnexpectedEof`, the same
            // classes the LZMA decoders report.
            let window = Window::ppmd(params.mem_size());
            let loan = window.loan(opts.limits)?;
            let decoder = match &loan {
                None => PpmdDecoder::new(params, Some(uncompressed_len)),
                Some(loan) => PpmdDecoder::with_arena(
                    params,
                    Some(uncompressed_len),
                    // An in-RAM limit of zero: the choice to lend was made
                    // here, and the codec only carries it out.
                    PpmdArena::with_allocator(
                        0,
                        Arc::clone(&loan.lender) as Arc<dyn ppmd_turbo::ArenaAllocator>,
                    )
                    .with_max_lent(loan.max_bytes),
                ),
            }
            .map_err(|err| window.failure(loan.as_ref(), std::io::Error::from(err), Error::from))?;
            Ok(Decoder::Ppmd(Box::new(SevenZReader::from_decoder(
                input, decoder,
            ))))
        }
        #[cfg(any(feature = "brotli", feature = "mbrotli"))]
        EncoderMethod::ID_BROTLI => {
            let de = BrotliDecoder::new(input, INPUT_BUF_SIZE)?;
            Ok(Decoder::Brotli(Box::new(de)))
        }
        #[cfg(feature = "bzip2")]
        EncoderMethod::ID_BZIP2 => {
            // A finite budget takes the compact layout, at the threads the
            // chain planned: one, or two for the coder `pipeline::Chain`
            // chose, which charged the second thread's memory before it did.
            let compact = opts.limits.memory_limit_bytes != u64::MAX;
            let threads = opts.threads as usize;
            #[cfg(not(target_arch = "wasm32"))]
            if threads > 1
                && !opts.checksum_splits.is_empty()
                && let Some(control) = opts.lzma2_control
            {
                // The chain gives final-file splits only to an output BZip2
                // coder. Its workers take each chunk's CRC-32 where they
                // reconstruct it, in parallel; the in-order callback only
                // folds those into the reader's per-file pieces before the
                // chunk is queued.
                let mut checksums = crate::reader::store_overlap::Checksums::new(
                    Arc::clone(control),
                    opts.checksum_splits,
                    uncompressed_len,
                );
                let fold = move |bytes: &[u8], crc: u32| {
                    checksums.update_checked(bytes, crc);
                    Ok(())
                };
                let de = if compact {
                    BzDecoder::with_low_memory_crc32_output_callback(input, threads, fold)
                } else {
                    BzDecoder::with_crc32_output_callback(input, threads, fold)
                };
                control.fold_elsewhere();
                return Ok(Decoder::Bzip2(Box::new(Bzip2Decoder::new(
                    de,
                    uncompressed_len,
                ))));
            }
            let de = if compact {
                BzDecoder::with_low_memory(input, threads)
            } else {
                BzDecoder::with_threads(input, threads)
            };
            Ok(Decoder::Bzip2(Box::new(Bzip2Decoder::new(
                de,
                uncompressed_len,
            ))))
        }
        // One thread: the chain never plans BZip2 workers or hands this
        // backend final-file splits, so the reader folds every file CRC.
        #[cfg(all(feature = "bzip2-permissive", not(feature = "bzip2")))]
        EncoderMethod::ID_BZIP2 => Ok(Decoder::Bzip2(Box::new(Bzip2Decoder::single_threaded(
            input,
            uncompressed_len,
        )))),
        #[cfg(feature = "deflate")]
        EncoderMethod::ID_DEFLATE => {
            let buf_read = std::io::BufReader::new(input);
            let de = DeflateDecoder::new(buf_read);
            Ok(Decoder::Deflate(de))
        }
        #[cfg(feature = "lz4")]
        EncoderMethod::ID_LZ4 => {
            let de = Lz4Decoder::new(input)?;
            Ok(Decoder::Lz4(de))
        }
        #[cfg(any(feature = "zstd", feature = "mzstd"))]
        EncoderMethod::ID_ZSTD => {
            // A zstd frame declares its own back-reference window, and the
            // decoder allocates it. The format allows windows far larger than
            // any 7z encoder writes, so the window is bounded here: by the
            // caller's memory limit when there is one, and otherwise by the
            // 128 MiB the reference decoder itself refuses to exceed. The
            // budget is this coder's share of what the rest of the chain has
            // left of the limit, so neither a window beside an LZMA
            // dictionary nor a second Zstandard coder doubles it.
            const ZSTD_DEFAULT_WINDOW_LOG: u32 = 27;
            let window_log = if max_mem_limit_kb == usize::MAX {
                ZSTD_DEFAULT_WINDOW_LOG
            } else {
                let budget_kb = zstd_window_budget_kb(
                    max_mem_limit_kb,
                    opts.reserved_kb,
                    opts.unsized_kb,
                    opts.zstd_coders,
                );
                let bytes = (budget_kb as u64).saturating_mul(1024).max(1024);
                // The largest power of two that fits in the budget, never above
                // the default and never below the 1 KiB floor the format has.
                (63 - bytes.leading_zeros()).clamp(10, ZSTD_DEFAULT_WINDOW_LOG)
            };
            Ok(Decoder::Zstd(crate::codec::zstandard::decoder(
                input, window_log,
            )?))
        }
        EncoderMethod::ID_BCJ_X86 => {
            let de = BcjReader::new_x86(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_BCJ_ARM => {
            let de = BcjReader::new_arm(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_BCJ_ARM64 => {
            let de = BcjReader::new_arm64(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_BCJ_ARM_THUMB => {
            let de = BcjReader::new_arm_thumb(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_BCJ_PPC => {
            let de = BcjReader::new_ppc(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_BCJ_IA64 => {
            let de = BcjReader::new_ia64(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_BCJ_SPARC => {
            let de = BcjReader::new_sparc(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_BCJ_RISCV => {
            let de = BcjReader::new_riscv(input, 0);
            Ok(Decoder::Bcj(de))
        }
        EncoderMethod::ID_DELTA => {
            // The distance is `properties[0] + 1` in the range 1..=256. Widen to `usize`
            // before the `+1` so a property byte of `0xFF` yields 256, not 0 (a `u8`
            // `wrapping_add` would wrap to a zero distance and mis-decode / divide by zero).
            let d = coder.properties().first().map_or(1, |b| *b as usize + 1);
            let de = DeltaReader::new(input, d);
            Ok(Decoder::Delta(Box::new(de)))
        }
        #[cfg(feature = "aes256")]
        EncoderMethod::ID_AES256_SHA256 => {
            if password.is_empty() {
                return Err(Error::PasswordRequired);
            }
            let mut de = Aes256Sha256Decoder::new(
                input,
                coder.properties(),
                password,
                opts.limits.max_aes_cycles_power,
                opts.limits.max_aes_kdf_rounds,
            )?;
            if opts.limits.memory_limit_bytes != u64::MAX {
                de.keep_push_buffer_small();
            }
            de.limit_output(uncompressed_len);
            Ok(Decoder::Aes256Sha256(Box::new(de)))
        }
        _ => Err(Error::UnsupportedCompressionMethod(
            method.name().to_string(),
        )),
    }
}

#[cfg(feature = "ppmd")]
fn get_ppmd_params(coder: &Coder, limits: &ArchiveLimits) -> Result<PpmdParams, Error> {
    let max_mem_limit_kb = limits.memory_limit_kb();
    // 7-Zip reads the first five property bytes and ignores any after them.
    let props = coder
        .properties()
        .get(..5)
        .ok_or_else(|| Error::corrupted("PPMD properties too short"))?;
    let params = PpmdParams::from_7z_props(props).map_err(|_| {
        Error::corrupted(format!(
            "PPMD order {} or memory size {} out of range",
            props[0],
            u32::from_le_bytes([props[1], props[2], props[3], props[4]])
        ))
    })?;

    // Checked before the decoder allocates its model, which counts only
    // when it is in RAM.
    let memory_size_kb = Window::ppmd(params.mem_size()).ram_kb(limits);
    if memory_size_kb > max_mem_limit_kb {
        return Err(Error::MaxMemLimited {
            max_kb: max_mem_limit_kb,
            actaul_kb: memory_size_kb,
        });
    }

    Ok(params)
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    fn zstd() -> Coder {
        let mut coder = Coder::default();
        coder.set_id_size(EncoderMethod::ID_ZSTD.len() as u8);
        coder
            .decompression_method_id_mut()
            .copy_from_slice(EncoderMethod::ID_ZSTD);
        coder.set_stream_counts(1, 1);
        coder
    }

    /// Zstandard coders are admitted at their state alone, and their windows
    /// share what the chain leaves rather than each taking all of it.
    #[test]
    fn chained_zstd_coders_share_one_window_budget() {
        let coder = &zstd();
        let model_kb = (crate::container::ZSTD_BYTES / 1024) as usize;
        for count in 1..=4usize {
            let coders = || std::iter::repeat_n((coder, 1u64 << 40), count);
            for limit_kb in [count * ZSTD_STATE_KB, 9 << 10, 64 << 10, count * model_kb] {
                let limits = ArchiveLimits::memory((limit_kb as u64) << 10);
                let chain = admit_chain(coders, &limits, 0).unwrap();
                assert_eq!(chain.zstd_coders, count);
                let share = zstd_window_budget_kb(
                    limit_kb,
                    chain.reserved_kb,
                    chain.unsized_kb,
                    chain.zstd_coders,
                );
                assert!(count * (share + ZSTD_STATE_KB) <= limit_kb);
                // A limit the estimate fits still takes the widest window.
                assert!(limit_kb < count * model_kb || share >= 128 << 10);
            }
            let under = ArchiveLimits::memory(((count * ZSTD_STATE_KB - 1) as u64) << 10);
            assert!(matches!(
                admit_chain(coders, &under, 0),
                Err(Error::MaxMemLimited { .. })
            ));
        }
    }

    /// What the chain's other coders hold comes off the LZMA2 plan's limit,
    /// the sized ones out of the reservation and the rest at the model's
    /// figures; the coder's own share does not, because the plan subtracts
    /// that itself; and no limit stays no limit.
    #[test]
    fn the_plan_budget_is_the_limit_less_the_other_coders_share() {
        let limit = 64 << 20;
        assert_eq!(lzma2_plan_budget(limit, 0, 0, 0), limit);
        // Own share only: nothing comes off.
        assert_eq!(lzma2_plan_budget(limit, 9 << 10, 0, 9 << 10), limit);
        // The pack buffer (64 KiB) and a sized coder's share come off.
        assert_eq!(
            lzma2_plan_budget(limit, (9 << 10) + 64 + 1024, 0, 9 << 10),
            limit - ((64 + 1024) << 10)
        );
        // So does what the model holds for a coder the chain check does not
        // size: the cipher's megabyte, BCJ2's sixteen, a BZip2 or Zstandard
        // coder's figure. A chain of LZMA2 under BCJ2 with the pack buffer:
        assert_eq!(
            lzma2_plan_budget(limit, (9 << 10) + 64, 16 << 10, 9 << 10),
            limit - ((64 + (16 << 10)) << 10)
        );
        // A reservation past the limit leaves nothing, not a wrap.
        assert_eq!(lzma2_plan_budget(1 << 20, 4 << 20, 0, 0), 0);
        assert_eq!(lzma2_plan_budget(1 << 20, 0, 4 << 20, 0), 0);
        assert_eq!(lzma2_plan_budget(u64::MAX, 4 << 20, 4 << 20, 0), u64::MAX);
    }
}

#[cfg(test)]
mod copy_push_tests {
    use super::{CopyReader, DecodeRead, INPUT_BUF_SIZE, PUSH_BUFFER_BYTES, PackInput};
    use std::io::{self, Read};

    #[test]
    fn buffered_copy_push_uses_the_charged_input_buffer_and_one_cursor() {
        struct Input {
            bytes: io::Cursor<Vec<u8>>,
            interrupt: bool,
            destination: usize,
        }
        impl Read for Input {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                if std::mem::take(&mut self.interrupt) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.destination = bytes.as_ptr() as usize;
                self.bytes.read(bytes)
            }
        }
        let payload: Vec<u8> = (0..INPUT_BUF_SIZE * 2 + 173)
            .map(|at| (at % 251) as u8)
            .collect();
        let mut reader = PackInput::new(
            Input {
                bytes: io::Cursor::new(payload.clone()),
                interrupt: true,
                destination: 0,
            },
            payload.len() as u64,
        );
        assert_eq!(
            reader
                .push(0, &mut |_| panic!("empty push"))
                .unwrap()
                .unwrap(),
            0
        );
        assert!(reader.input.interrupt);
        assert_eq!(reader.buffer.capacity(), 0);
        let mut actual = Vec::new();
        let mut address = 0;
        assert_eq!(
            reader
                .push(13, &mut |bytes| {
                    address = bytes.as_ptr() as usize;
                    actual.extend_from_slice(bytes);
                })
                .unwrap()
                .unwrap(),
            13
        );
        assert_eq!(address, reader.input.destination);
        let mut middle = [0; 7];
        reader.read_exact(&mut middle).unwrap();
        actual.extend_from_slice(&middle);
        while reader
            .push(usize::MAX, &mut |bytes| {
                assert!(bytes.len() <= INPUT_BUF_SIZE);
                actual.extend_from_slice(bytes);
            })
            .unwrap()
            .unwrap()
            != 0
        {}
        assert_eq!(actual, payload);
        assert_eq!(reader.buffer.capacity(), INPUT_BUF_SIZE);
        assert_eq!(reader.read(&mut middle).unwrap(), 0);
    }

    /// A read as large as the buffer would be, or as what the stream has
    /// left, allocates nothing, and neither does the one that finds its end.
    #[test]
    fn pack_input_allocates_only_for_reads_that_need_a_buffer() {
        let payload: Vec<u8> = (0..INPUT_BUF_SIZE * 2 + 173)
            .map(|at| (at % 251) as u8)
            .collect();
        let open = |len: usize| PackInput::new(&payload[..len], len as u64);

        // LZMA and LZMA2: the same full buffer every time.
        for len in [0, 1, 173, INPUT_BUF_SIZE, payload.len()] {
            let mut reader = open(len);
            let mut buf = vec![0; INPUT_BUF_SIZE];
            let mut out = Vec::new();
            loop {
                let size = reader.read(&mut buf).unwrap();
                if size == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..size]);
            }
            assert_eq!(out, payload[..len]);
            assert_eq!(reader.buffer.capacity(), 0);
        }

        // A small stream read whole, then asked for more in a small piece.
        let mut reader = open(173);
        let mut whole = [0; 173];
        assert_eq!(reader.read(&mut whole).unwrap(), 173);
        assert_eq!(whole, payload[..173]);
        assert_eq!(reader.read(&mut whole[..1]).unwrap(), 0);
        assert_eq!(reader.buffer.capacity(), 0);

        // Small reads share one buffer, no longer than the stream.
        for (len, most) in [(173, 173), (payload.len(), INPUT_BUF_SIZE)] {
            let mut reader = open(len);
            let mut out = Vec::new();
            let mut piece = [0; 7];
            loop {
                let size = reader.read(&mut piece).unwrap();
                if size == 0 {
                    break;
                }
                out.extend_from_slice(&piece[..size]);
            }
            assert_eq!(out, payload[..len]);
            assert_eq!(reader.buffer.len(), most);
        }
    }

    /// Gives one step of `steps` a read: the next bytes of a counting
    /// stream, at most that many, or an error. After the last, the end.
    struct Steps {
        steps: std::vec::IntoIter<Result<usize, io::ErrorKind>>,
        next: u8,
    }

    impl Steps {
        fn new(steps: Vec<Result<usize, io::ErrorKind>>) -> Self {
            Self {
                steps: steps.into_iter(),
                next: 0,
            }
        }
    }

    impl Read for Steps {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let Some(step) = self.steps.next() else {
                return Ok(0);
            };
            let size = step?.min(bytes.len());
            for byte in &mut bytes[..size] {
                *byte = self.next;
                self.next += 1;
            }
            Ok(size)
        }
    }

    #[test]
    fn a_small_pack_input_read_passes_an_interruption_up_and_loses_nothing() {
        let steps = vec![Err(io::ErrorKind::Interrupted), Ok(20)];
        let mut reader = PackInput::new(Steps::new(steps), 20);
        let mut piece = [0; 8];
        let error = reader.read(&mut piece).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(reader.read(&mut piece).unwrap(), 8);
        let mut out = piece.to_vec();
        reader.read_to_end(&mut out).unwrap();
        assert!(out.iter().copied().eq(0..20));
    }

    #[test]
    fn pack_input_keeps_the_order_of_short_reads() {
        // The source gives less than it is asked for every time, to small
        // reads, to ones that take all that is left, and to pushes.
        let steps = || Steps::new([10, 3, 1, 40, 2, 30, 14].map(Ok).into());
        for sizes in [&[7][..], &[100], &[1, 64, 5], &[64, 1]] {
            for pushed in [false, true] {
                let mut reader = PackInput::new(steps(), 100);
                let mut out = Vec::new();
                for (turn, &size) in sizes.iter().cycle().enumerate() {
                    let got = if pushed && turn % 2 == 1 {
                        let sink = &mut |bytes: &[u8]| out.extend_from_slice(bytes);
                        reader.push(size, sink).unwrap().unwrap()
                    } else {
                        let mut piece = vec![0; size];
                        let got = reader.read(&mut piece).unwrap();
                        out.extend_from_slice(&piece[..got]);
                        got
                    };
                    assert!(got <= size);
                    if got == 0 {
                        break;
                    }
                }
                assert!(out.iter().copied().eq(0..100), "{sizes:?} {pushed}");
            }
        }
    }

    #[test]
    fn a_pack_input_error_comes_after_the_buffered_bytes() {
        let steps = vec![Ok(10), Err(io::ErrorKind::TimedOut), Ok(10)];
        let mut reader = PackInput::new(Steps::new(steps), 20);
        let mut piece = [0xff; 6];
        assert_eq!(reader.read(&mut piece).unwrap(), 6);
        assert_eq!(piece, [0, 1, 2, 3, 4, 5]);
        assert_eq!(reader.read(&mut piece).unwrap(), 4);
        assert_eq!(piece[..4], [6, 7, 8, 9]);
        let error = reader.read(&mut piece).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        // Nothing of the buffer is given twice, and a retry goes on.
        assert_eq!(reader.read(&mut piece).unwrap(), 6);
        assert_eq!(piece, [10, 11, 12, 13, 14, 15]);
        assert_eq!(reader.read(&mut piece).unwrap(), 4);
        assert_eq!(piece[..4], [16, 17, 18, 19]);
        assert_eq!(reader.read(&mut piece).unwrap(), 0);
    }

    #[test]
    fn copy_push_allocates_only_the_requested_bounded_buffer() {
        struct Input {
            interrupt: bool,
        }
        impl Read for Input {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                if std::mem::take(&mut self.interrupt) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                bytes.fill(37);
                Ok(bytes.len())
            }
        }
        let mut reader = CopyReader {
            input: Input { interrupt: false },
            buffer: Vec::new(),
            push_enabled: true,
            remaining: u64::MAX,
        };
        assert_eq!(reader.read(&mut [0; 13]).unwrap(), 13);
        assert!(reader.buffer.is_empty());
        assert_eq!(reader.push(0, &mut |_| panic!("empty push")).unwrap(), 0);
        assert!(reader.buffer.is_empty());
        reader.input.interrupt = true;
        assert_eq!(
            reader.push(19, &mut |b| assert_eq!(b, &[37; 19])).unwrap(),
            19
        );
        assert_eq!(reader.buffer.len(), 19);
        assert_eq!(
            reader
                .push(usize::MAX, &mut |b| assert_eq!(b.len(), PUSH_BUFFER_BYTES))
                .unwrap(),
            PUSH_BUFFER_BYTES
        );
        assert_eq!(reader.buffer.len(), PUSH_BUFFER_BYTES);
    }

    /// A stored member smaller than the push step gets a buffer its own size,
    /// not [`PUSH_BUFFER_BYTES`], and its end is where its declared size says.
    #[test]
    fn copy_push_buffer_is_sized_to_the_folder() {
        let member = vec![42u8; 4_097];
        let mut reader = CopyReader {
            input: io::Cursor::new(member.clone()),
            buffer: Vec::new(),
            push_enabled: true,
            remaining: member.len() as u64,
        };
        let mut out = Vec::new();
        assert_eq!(
            reader
                .push(PUSH_BUFFER_BYTES, &mut |b| out.extend_from_slice(b))
                .unwrap(),
            member.len()
        );
        assert_eq!(reader.buffer.len(), member.len());
        assert_eq!(reader.buffer.capacity(), member.len());
        assert_eq!(
            reader
                .push(PUSH_BUFFER_BYTES, &mut |_| panic!("past the end"))
                .unwrap(),
            0
        );
        assert_eq!(out, member);

        // Reads through the caller's buffer count against the same size.
        let mut reader = CopyReader {
            input: io::Cursor::new(member.clone()),
            buffer: Vec::new(),
            push_enabled: true,
            remaining: member.len() as u64,
        };
        assert_eq!(reader.read(&mut [0; 4_000]).unwrap(), 4_000);
        assert_eq!(
            reader
                .push(PUSH_BUFFER_BYTES, &mut |b| assert_eq!(b, &[42; 97]))
                .unwrap(),
            97
        );
        assert_eq!(reader.buffer.len(), 97);
    }
}
