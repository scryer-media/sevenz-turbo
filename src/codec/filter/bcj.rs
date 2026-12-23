//! Branch/call/jump filters, over `lzma-turbo`'s converters.
//!
//! `BcjReader` and `BcjWriter` come from `lzma-rust2` 0.20.1
//! (`src/filter/bcj.rs`) by Nils Hasenbanck, Apache-2.0, itself a port of XZ
//! for Java (public domain); see the provenance note in `mod.rs`. The
//! converters under them are `lzma-turbo`'s port of the public-domain LZMA
//! SDK branch filters.
//!
//! Modified from the `lzma-rust2` file (Apache-2.0 section 4(b)):
//!
//! - `BcjFilter` is a handle on `lzma_turbo::filters::bcj::Bcj` instead of
//!   `lzma-rust2`'s per-architecture converter functions and their `pos` /
//!   `prev_mask` state (see below), and its constructor rounds the start
//!   offset to the converter's alignment;
//! - the reader's buffer is `crate::decoder::INPUT_BUF_SIZE` bytes instead
//!   of 4096;
//! - before each read of its input, the reader moves only the bytes still to
//!   be filtered to the front with `copy_within`, instead of rotating the
//!   whole buffer with `rotate_left` when it fills;
//! - filtered bytes can be taken from the reader's own buffer
//!   (`BcjReader::deliver`), and `read` is a copy out of that;
//! - `crate::Result` is `std::io::Result`, and the `encoder` feature is
//!   `compress`;
//! - the round-trip tests run over a generated buffer instead of the `wget`
//!   binaries in `lzma-rust2`'s `tests/data/`, and a test of the reader's
//!   buffer compaction at several read sizes was added.
//!
//! What sat under the wrappers was a second port of the same
//! eight converters from the same public-domain C, and `lzma-turbo` already
//! carries one that is tested byte for byte against the SDK's own harness and
//! is where this crate's LZMA comes from. Two ports of one filter is one too
//! many, so `BcjFilter` is now a handle on that one.
//!
//! The contract lines up exactly: both convert in place, both return how many
//! leading bytes they converted, and both expect the caller to carry the tail
//! to the next call. The x86 converter's three bits of carried state live
//! inside the handle, as they did here.

use std::io::Read;
#[cfg(feature = "compress")]
use std::io::Write;

use lzma_turbo::filters::bcj::{Bcj, BcjKind};

pub(crate) struct BcjFilter {
    is_encoder: bool,
    bcj: Bcj,
}

impl BcjFilter {
    fn new(kind: BcjKind, start_pos: usize, is_encoder: bool) -> Self {
        // Every call site starts at zero, and the constructor only refuses a
        // start offset that is not a multiple of the converter's alignment,
        // which zero always is. A start offset that does not fit a `u32` is
        // the same kind of nonsense, and the filter is simply off for it.
        let start = u32::try_from(start_pos).unwrap_or(0);
        let bcj = Bcj::new(kind, start - (start % kind.alignment()))
            .expect("the start offset was just rounded to the converter's alignment");
        Self { is_encoder, bcj }
    }

    pub(crate) fn new_x86(start_pos: usize, encoder: bool) -> Self {
        Self::new(BcjKind::X86, start_pos, encoder)
    }

    pub(crate) fn new_arm(start_pos: usize, encoder: bool) -> Self {
        Self::new(BcjKind::Arm, start_pos, encoder)
    }

    pub(crate) fn new_arm_thumb(start_pos: usize, encoder: bool) -> Self {
        Self::new(BcjKind::ArmThumb, start_pos, encoder)
    }

    pub(crate) fn new_arm64(start_pos: usize, encoder: bool) -> Self {
        Self::new(BcjKind::Arm64, start_pos, encoder)
    }

    pub(crate) fn new_power_pc(start_pos: usize, encoder: bool) -> Self {
        Self::new(BcjKind::Ppc, start_pos, encoder)
    }

    pub(crate) fn new_sparc(start_pos: usize, encoder: bool) -> Self {
        Self::new(BcjKind::Sparc, start_pos, encoder)
    }

    pub(crate) fn new_ia64(start_pos: usize, encoder: bool) -> Self {
        Self::new(BcjKind::Ia64, start_pos, encoder)
    }

    pub(crate) fn new_riscv(start_pos: usize, encoder: bool) -> Self {
        Self::new(BcjKind::RiscV, start_pos, encoder)
    }

    #[inline]
    pub(crate) fn code(&mut self, buf: &mut [u8]) -> usize {
        if self.is_encoder {
            self.bcj.encode(buf)
        } else {
            self.bcj.decode(buf)
        }
    }
}

/// How much of its input the reader filters at a time, which off a pack
/// stream is also how much it reads per call: 7-Zip's filter coders use at
/// least this much.
const FILTER_BUF_SIZE: usize = crate::decoder::INPUT_BUF_SIZE;

/// Reader that applies BCJ (Branch/Call/Jump) filtering to compressed data.
pub struct BcjReader<R> {
    inner: R,
    filter: BcjFilter,
    state: State,
}

#[derive(Debug, Default)]
struct State {
    filter_buf: Vec<u8>,
    pos: usize,
    filtered: usize,
    unfiltered: usize,
    end_reached: bool,
}

impl<R> BcjReader<R> {
    fn new(inner: R, filter: BcjFilter) -> Self {
        Self {
            inner,
            filter,
            state: State {
                filter_buf: vec![0; FILTER_BUF_SIZE],
                ..Default::default()
            },
        }
    }

    /// Unwraps the reader, returning the underlying reader.
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Returns a reference to the inner reader.
    pub fn inner(&self) -> &R {
        &self.inner
    }

    /// Returns a mutable reference to the inner reader.
    pub fn inner_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Creates a new BCJ reader for x86 instruction filtering.
    #[inline]
    pub fn new_x86(inner: R, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_x86(start_pos, false))
    }

    /// Creates a new BCJ reader for ARM instruction filtering.
    #[inline]
    pub fn new_arm(inner: R, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_arm(start_pos, false))
    }

    /// Creates a new BCJ reader for ARM64 instruction filtering.
    #[inline]
    pub fn new_arm64(inner: R, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_arm64(start_pos, false))
    }

    /// Creates a new BCJ reader for ARM Thumb instruction filtering.
    #[inline]
    pub fn new_arm_thumb(inner: R, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_arm_thumb(start_pos, false))
    }

    /// Creates a new BCJ reader for PowerPC instruction filtering.
    #[inline]
    pub fn new_ppc(inner: R, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_power_pc(start_pos, false))
    }

    /// Creates a new BCJ reader for SPARC instruction filtering.
    #[inline]
    pub fn new_sparc(inner: R, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_sparc(start_pos, false))
    }

    /// Creates a new BCJ reader for IA-64 instruction filtering.
    #[inline]
    pub fn new_ia64(inner: R, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_ia64(start_pos, false))
    }

    /// Creates a new BCJ reader for RISC-V instruction filtering.
    #[inline]
    pub fn new_riscv(inner: R, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_riscv(start_pos, false))
    }
}

impl<R: Read> BcjReader<R> {
    /// Reads one more piece of the input and filters it, once everything
    /// filtered before it has been delivered. At the end of the input, the
    /// tail the converter had to leave becomes deliverable as it is.
    fn refill(&mut self) -> std::io::Result<()> {
        let state = &mut self.state;
        debug_assert_eq!(state.filtered, 0);
        // The converter's tail, a few bytes at most, goes to the front:
        // consumed bytes need not travel through memory with it.
        state
            .filter_buf
            .copy_within(state.pos..state.pos + state.unfiltered, 0);
        state.pos = 0;
        // Retried here: `read` may already have copied bytes out in this call,
        // which an `Interrupted` handed on would lose.
        let read = loop {
            match self.inner.read(&mut state.filter_buf[state.unfiltered..]) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        if read == 0 {
            state.end_reached = true;
            state.filtered = state.unfiltered;
            state.unfiltered = 0;
        } else {
            let pending = state.unfiltered + read;
            state.filtered = self.filter.code(&mut state.filter_buf[..pending]);
            state.unfiltered = pending - state.filtered;
        }
        Ok(())
    }

    /// Hands `sink` up to `max` of the next filtered bytes, straight from the
    /// buffer they were filtered in; `Ok(0)` is the end of the stream.
    pub(crate) fn deliver(
        &mut self,
        max: usize,
        sink: &mut dyn FnMut(&[u8]) -> std::io::Result<()>,
    ) -> std::io::Result<usize> {
        if max == 0 {
            return Ok(0);
        }
        while self.state.filtered == 0 {
            if self.state.end_reached {
                return Ok(0);
            }
            self.refill()?;
        }
        let state = &mut self.state;
        let size = state.filtered.min(max);
        let start = state.pos;
        state.pos += size;
        state.filtered -= size;
        sink(&state.filter_buf[start..start + size])?;
        Ok(size)
    }
}

impl<R: Read> Read for BcjReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut size = 0;
        while size < buf.len() {
            let left = buf.len() - size;
            let copied = self.deliver(left, &mut |bytes| {
                buf[size..size + bytes.len()].copy_from_slice(bytes);
                Ok(())
            })?;
            if copied == 0 {
                break;
            }
            size += copied;
        }
        Ok(size)
    }
}

/// Writer that applies BCJ (Branch/Call/Jump) filtering to data before compression.
#[cfg(feature = "compress")]
pub struct BcjWriter<W> {
    inner: W,
    filter: BcjFilter,
    buffer: Vec<u8>,
}

#[cfg(feature = "compress")]
impl<W> BcjWriter<W> {
    fn new(inner: W, filter: BcjFilter) -> Self {
        Self {
            inner,
            filter,
            buffer: Vec::with_capacity(FILTER_BUF_SIZE),
        }
    }

    /// Unwraps the writer, returning the underlying writer.
    pub fn into_inner(self) -> W {
        self.inner
    }

    /// Returns a reference to the inner writer.
    pub fn inner(&self) -> &W {
        &self.inner
    }

    /// Returns a mutable reference to the inner writer.
    pub fn inner_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    /// Creates a new BCJ writer for x86 instruction filtering.
    #[inline]
    pub fn new_x86(inner: W, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_x86(start_pos, true))
    }

    /// Creates a new BCJ writer for ARM instruction filtering.
    #[inline]
    pub fn new_arm(inner: W, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_arm(start_pos, true))
    }

    /// Creates a new BCJ writer for ARM64 instruction filtering.
    #[inline]
    pub fn new_arm64(inner: W, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_arm64(start_pos, true))
    }

    /// Creates a new BCJ writer for ARM Thumb instruction filtering.
    #[inline]
    pub fn new_arm_thumb(inner: W, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_arm_thumb(start_pos, true))
    }

    /// Creates a new BCJ writer for PowerPC instruction filtering.
    #[inline]
    pub fn new_ppc(inner: W, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_power_pc(start_pos, true))
    }

    /// Creates a new BCJ writer for SPARC instruction filtering.
    #[inline]
    pub fn new_sparc(inner: W, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_sparc(start_pos, true))
    }

    /// Creates a new BCJ writer for IA-64 instruction filtering.
    #[inline]
    pub fn new_ia64(inner: W, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_ia64(start_pos, true))
    }

    /// Creates a new BCJ writer for RISC-V instruction filtering.
    #[inline]
    pub fn new_riscv(inner: W, start_pos: usize) -> Self {
        Self::new(inner, BcjFilter::new_riscv(start_pos, true))
    }

    /// Finishes writing by flushing any remaining unprocessed data.
    /// This should be called when no more data will be written.
    pub fn finish(mut self) -> std::io::Result<W>
    where
        W: Write,
    {
        if !self.buffer.is_empty() {
            // Write any remaining unprocessed data.
            self.inner.write_all(&self.buffer)?;
            self.buffer.clear();
        }
        self.inner.flush()?;
        Ok(self.inner)
    }
}

#[cfg(feature = "compress")]
impl<W: Write> Write for BcjWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let original_len = buf.len();

        self.buffer.extend_from_slice(buf);

        let filtered_size = self.filter.code(&mut self.buffer);

        if filtered_size > 0 {
            self.inner.write_all(&self.buffer[..filtered_size])?;
        }

        if filtered_size < self.buffer.len() {
            self.buffer.copy_within(filtered_size.., 0);
            self.buffer.truncate(self.buffer.len() - filtered_size);
        } else {
            self.buffer.clear();
        }

        Ok(original_len)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(feature = "compress")]
#[cfg(test)]
mod tests {
    use std::io::{Cursor, copy};

    use super::*;

    /// Upstream's round-trip tests read real `wget` binaries from
    /// `tests/data/`. This fork does not carry executables as fixtures, so the
    /// same round trips run over a deterministic pseudo-random buffer, which is
    /// dense enough in every architecture's branch opcodes to exercise the
    /// filters (the `x86` case asserts that explicitly).
    fn sample(len: usize) -> Vec<u8> {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect()
    }

    type MakeWriter = fn(Cursor<Vec<u8>>, usize) -> BcjWriter<Cursor<Vec<u8>>>;
    type MakeReader = fn(Cursor<Vec<u8>>, usize) -> BcjReader<Cursor<Vec<u8>>>;

    fn round_trip(make_writer: MakeWriter, make_reader: MakeReader) -> (Vec<u8>, Vec<u8>) {
        let test_data = sample(64 * 1024);

        let mut writer = make_writer(Cursor::new(Vec::new()), 0);
        copy(&mut test_data.as_slice(), &mut writer).expect("Failed to encode data");
        let encoded_buffer = writer
            .finish()
            .expect("Failed to finish encoding")
            .into_inner();

        let mut decoded_data = Vec::new();
        let mut reader = make_reader(Cursor::new(encoded_buffer.clone()), 0);
        copy(&mut reader, &mut decoded_data).expect("Failed to decode data");

        assert_eq!(test_data, decoded_data);
        (test_data, encoded_buffer)
    }

    #[test]
    fn large_start_pos_does_not_panic() {
        let data = [0u8; 64];
        for make in [
            BcjReader::new_x86,
            BcjReader::new_arm,
            BcjReader::new_arm_thumb,
        ] {
            let mut reader = make(Cursor::new(data), usize::MAX);
            let mut out = Vec::new();
            copy(&mut reader, &mut out).unwrap();
        }
    }

    #[test]
    fn compaction_preserves_filtered_bytes_and_instruction_tails() {
        let data = sample(3 * FILTER_BUF_SIZE + 37);
        let pairs: [(MakeWriter, MakeReader); 8] = [
            (BcjWriter::new_x86, BcjReader::new_x86),
            (BcjWriter::new_arm, BcjReader::new_arm),
            (BcjWriter::new_arm64, BcjReader::new_arm64),
            (BcjWriter::new_arm_thumb, BcjReader::new_arm_thumb),
            (BcjWriter::new_ppc, BcjReader::new_ppc),
            (BcjWriter::new_sparc, BcjReader::new_sparc),
            (BcjWriter::new_ia64, BcjReader::new_ia64),
            (BcjWriter::new_riscv, BcjReader::new_riscv),
        ];
        for (filter, (writer, reader)) in pairs.into_iter().enumerate() {
            let mut writer = writer(Cursor::new(Vec::new()), 0);
            writer.write_all(&data).unwrap();
            let encoded = writer.finish().unwrap().into_inner();
            for size in [1, 7, 4093, FILTER_BUF_SIZE - 1, FILTER_BUF_SIZE + 3] {
                let mut reader = reader(Cursor::new(encoded.clone()), 0);
                let mut chunk = vec![0; size];
                let mut decoded = Vec::new();
                loop {
                    let count = reader.read(&mut chunk).unwrap();
                    if count == 0 {
                        break;
                    }
                    decoded.extend_from_slice(&chunk[..count]);
                }
                assert_eq!(decoded, data, "filter {filter}, read size {size}");
            }
        }
    }

    /// Gives short reads, and interrupts every other one.
    struct Choppy {
        data: Cursor<Vec<u8>>,
        calls: usize,
    }

    impl Read for Choppy {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.calls += 1;
            if self.calls.is_multiple_of(2) {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let len = buf.len().min(1 + self.calls * 37 % 5000);
            self.data.read(&mut buf[..len])
        }
    }

    #[test]
    fn delivered_pieces_are_the_bytes_read_gives() {
        let data = sample(3 * FILTER_BUF_SIZE + 37);
        let mut writer = BcjWriter::new_x86(Cursor::new(Vec::new()), 0);
        writer.write_all(&data).unwrap();
        let encoded = writer.finish().unwrap().into_inner();
        for max in [1, 4093, usize::MAX] {
            let choppy = Choppy {
                data: Cursor::new(encoded.clone()),
                calls: 0,
            };
            let mut reader = BcjReader::new_x86(choppy, 0);
            let mut out = Vec::new();
            loop {
                let before = out.len();
                let size = reader
                    .deliver(max, &mut |bytes| {
                        out.extend_from_slice(bytes);
                        Ok(())
                    })
                    .unwrap();
                assert_eq!(out.len() - before, size);
                assert!(size <= max);
                if size == 0 {
                    break;
                }
                // Reads and pieces come from one position.
                let mut one = [0];
                let read = reader.read(&mut one).unwrap();
                out.extend_from_slice(&one[..read]);
            }
            assert_eq!(out, data, "at most {max} at a time");
        }
    }

    #[test]
    fn test_bcj_x86_roundtrip() {
        let (plain, encoded) = round_trip(BcjWriter::new_x86, BcjReader::new_x86);
        assert_ne!(plain, encoded, "the x86 filter must have changed something");
    }

    #[test]
    fn test_bcj_arm_roundtrip() {
        round_trip(BcjWriter::new_arm, BcjReader::new_arm);
    }

    #[test]
    fn test_bcj_arm64_roundtrip() {
        round_trip(BcjWriter::new_arm64, BcjReader::new_arm64);
    }

    #[test]
    fn test_bcj_arm_thumb_roundtrip() {
        round_trip(BcjWriter::new_arm_thumb, BcjReader::new_arm_thumb);
    }

    #[test]
    fn test_bcj_ppc_roundtrip() {
        round_trip(BcjWriter::new_ppc, BcjReader::new_ppc);
    }

    #[test]
    fn test_bcj_sparc_roundtrip() {
        round_trip(BcjWriter::new_sparc, BcjReader::new_sparc);
    }

    #[test]
    fn test_bcj_ia64_roundtrip() {
        round_trip(BcjWriter::new_ia64, BcjReader::new_ia64);
    }

    #[test]
    fn test_bcj_riscv_roundtrip() {
        round_trip(BcjWriter::new_riscv, BcjReader::new_riscv);
    }
}
