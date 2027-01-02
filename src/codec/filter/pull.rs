//! A branch converter or delta filter in front of an encoder that reads its
//! own input: what the source supplies is filtered where the encoder asked
//! for it, in its window, and goes through no buffer on the way.

use std::io::Read;

use super::{bcj::BcjFilter, delta::Delta};

/// An encoding filter over a stream's bytes, in order and in place.
pub(crate) enum InputFilter {
    Bcj(BcjFilter),
    Delta(Box<Delta>),
}

impl InputFilter {
    /// Filters the front of `buf` and returns how long it is. What is left, a
    /// few bytes at most, comes again in front of the bytes that follow it,
    /// and stays as it is if none do.
    fn code(&mut self, buf: &mut [u8]) -> usize {
        match self {
            Self::Bcj(filter) => filter.code(buf),
            Self::Delta(filter) => {
                filter.encode(buf);
                buf.len()
            }
        }
    }
}

/// The room a read needs past the bytes held back to be filtered in place.
/// More than any converter looks ahead, so that a read makes progress; one
/// with less is served from [`FilterReader::held`].
const IN_PLACE_MIN: usize = 64;

/// Reads `inner` through an encoding filter.
///
/// Each read makes one of `inner` unless it has to read on to have a byte to
/// return. A failed read of `inner` loses nothing and may be tried again.
pub(crate) struct FilterReader<R> {
    inner: R,
    filter: InputFilter,
    /// Filtered bytes from `pos` to `filtered`, which a short read left, then
    /// those the filter held back.
    held: Vec<u8>,
    pos: usize,
    filtered: usize,
    ended: bool,
}

impl<R> FilterReader<R> {
    pub(crate) fn new(inner: R, filter: InputFilter) -> Self {
        Self {
            inner,
            filter,
            held: Vec::new(),
            pos: 0,
            filtered: 0,
            ended: false,
        }
    }
}

impl<R: Read> Read for FilterReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pos < self.filtered {
                let n = buf.len().min(self.filtered - self.pos);
                buf[..n].copy_from_slice(&self.held[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.ended {
                return Ok(0);
            }
            self.held.drain(..self.pos);
            self.pos = 0;
            self.filtered = 0;
            let back = self.held.len();
            if buf.len() >= back + IN_PLACE_MIN {
                let n = self.inner.read(&mut buf[back..])?;
                buf[..back].copy_from_slice(&self.held);
                self.held.clear();
                if n == 0 {
                    self.ended = true;
                    return Ok(back);
                }
                let filtered = self.filter.code(&mut buf[..back + n]);
                self.held.extend_from_slice(&buf[filtered..back + n]);
                if filtered > 0 {
                    return Ok(filtered);
                }
            } else {
                self.held.resize(back + IN_PLACE_MIN, 0);
                let read = self.inner.read(&mut self.held[back..]);
                self.held.truncate(back + *read.as_ref().unwrap_or(&0));
                if read? == 0 {
                    self.ended = true;
                    self.filtered = back;
                } else {
                    self.filtered = self.filter.code(&mut self.held);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind, Write};

    use super::*;
    use crate::codec::filter::{bcj::BcjWriter, delta::DeltaWriter};

    /// Bytes dense in every converter's branches, whose opcodes it repeats
    /// among noise.
    fn sample(len: usize) -> Vec<u8> {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let words: [[u8; 4]; 6] = [
            [0xE8, 1, 2, 0],       // x86 CALL
            [0x10, 0x20, 0, 0xEB], // ARM BL
            [0x10, 0xF0, 0x20, 0xF8],
            [0x10, 0x20, 0, 0x94], // ARM64 BL
            [0x48, 1, 2, 1],       // PPC bl
            [0x40, 0, 0x10, 0x20], // SPARC call
        ];
        let mut bytes = Vec::with_capacity(len + 4);
        while bytes.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            match words.get((state % 12) as usize) {
                Some(word) => bytes.extend_from_slice(word),
                None => bytes.extend_from_slice(&state.to_le_bytes()[..4]),
            }
        }
        bytes.truncate(len);
        bytes
    }

    /// What the filter's own writer makes of `bytes`.
    fn written(at: usize, bytes: &[u8]) -> Vec<u8> {
        let bcj = |new: fn(Vec<u8>, usize) -> BcjWriter<Vec<u8>>| {
            let mut writer = new(Vec::new(), 0);
            writer.write_all(bytes).unwrap();
            writer.finish().unwrap()
        };
        match at {
            0 => bcj(BcjWriter::new_x86),
            1 => bcj(BcjWriter::new_arm),
            2 => bcj(BcjWriter::new_arm_thumb),
            3 => bcj(BcjWriter::new_arm64),
            4 => bcj(BcjWriter::new_ppc),
            5 => bcj(BcjWriter::new_sparc),
            6 => bcj(BcjWriter::new_ia64),
            7 => bcj(BcjWriter::new_riscv),
            _ => {
                let mut writer = DeltaWriter::new(Vec::new(), DISTANCES[at - 8]);
                writer.write_all(bytes).unwrap();
                writer.into_inner()
            }
        }
    }

    const DISTANCES: [usize; 3] = [1, 4, 256];
    const FILTERS: usize = 8 + DISTANCES.len();

    fn filter(at: usize) -> InputFilter {
        InputFilter::Bcj(match at {
            0 => BcjFilter::new_x86(0, true),
            1 => BcjFilter::new_arm(0, true),
            2 => BcjFilter::new_arm_thumb(0, true),
            3 => BcjFilter::new_arm64(0, true),
            4 => BcjFilter::new_power_pc(0, true),
            5 => BcjFilter::new_sparc(0, true),
            6 => BcjFilter::new_ia64(0, true),
            7 => BcjFilter::new_riscv(0, true),
            _ => return InputFilter::Delta(Box::new(Delta::new(DISTANCES[at - 8]))),
        })
    }

    /// Reads at most `most` bytes a call and interrupts every third.
    struct Pieces<'a> {
        bytes: &'a [u8],
        most: usize,
        calls: usize,
    }

    impl Read for Pieces<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.calls += 1;
            if self.calls.is_multiple_of(3) {
                // What a failed read left behind is not to be kept.
                buf.fill(0xE8);
                return Err(ErrorKind::Interrupted.into());
            }
            let len = buf.len().min(self.most);
            self.bytes.read(&mut buf[..len])
        }
    }

    /// Every byte `bytes` filters to, read `asks` bytes at a time in turn.
    fn read_filtered(at: usize, bytes: &[u8], most: usize, asks: &[usize]) -> Vec<u8> {
        let source = Pieces {
            bytes,
            most,
            calls: 0,
        };
        let mut reader = FilterReader::new(source, filter(at));
        let mut out = Vec::new();
        for &ask in asks.iter().cycle() {
            let end = out.len();
            out.resize(end + ask, 0);
            let read = loop {
                match reader.read(&mut out[end..]) {
                    Err(error) if error.kind() == ErrorKind::Interrupted => {}
                    read => break read.unwrap(),
                }
            };
            out.truncate(end + read);
            if read == 0 {
                break;
            }
        }
        assert_eq!(reader.read(&mut [0; 100]).unwrap(), 0, "ended twice");
        out
    }

    #[test]
    fn a_read_filters_as_the_filters_writer_does() {
        for len in (0..40).chain([63, 64, 65, 20_011]) {
            let bytes = sample(len);
            for at in 0..FILTERS {
                let expected = written(at, &bytes);
                if len > 20_000 {
                    assert!(expected != bytes, "filter {at} changed nothing");
                }
                for most in [1, 5, 1000, usize::MAX] {
                    for asks in [&[1][..], &[3], &[64], &[67, 4], &[4096, 1, 70], &[1 << 16]] {
                        assert!(
                            read_filtered(at, &bytes, most, asks) == expected,
                            "filter {at}, {len} bytes in {most}, read by {asks:?}"
                        );
                    }
                }
            }
        }
    }

    /// Fails once its bytes are read.
    struct Failing<'a>(&'a [u8]);

    impl Read for Failing<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.0.read(buf)? {
                0 => Err(Error::new(ErrorKind::TimedOut, "source")),
                n => Ok(n),
            }
        }
    }

    #[test]
    fn a_failed_source_is_returned_as_it_failed() {
        let bytes = sample(1003);
        for at in 0..FILTERS {
            for ask in [1, 4096] {
                let mut reader = FilterReader::new(Failing(&bytes), filter(at));
                let mut buf = vec![0; ask];
                let error = loop {
                    match reader.read(&mut buf) {
                        Ok(n) => assert!(n > 0, "filter {at} ended"),
                        Err(error) => break error,
                    }
                };
                assert_eq!(error.kind(), ErrorKind::TimedOut, "filter {at}");
                assert_eq!(error.to_string(), "source", "filter {at}");
            }
        }
    }
}
