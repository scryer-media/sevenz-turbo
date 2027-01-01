//! The delta filter, over `lzma-turbo`'s.
//!
//! `DeltaReader` and `DeltaWriter` come from `lzma-rust2` 0.20.1
//! (`src/filter/delta.rs`) by Nils Hasenbanck, Apache-2.0, itself a port of
//! XZ for Java (public domain); see the provenance note in `mod.rs`. The
//! filter under them is `lzma-turbo`'s port of the public-domain LZMA SDK
//! delta filter.
//!
//! Modified from the `lzma-rust2` file (Apache-2.0 section 4(b)):
//!
//! - `Delta` is a handle on `lzma_turbo::filters::delta::Delta` instead of
//!   `lzma-rust2`'s ring-buffer implementation (see below), and clamps the
//!   distance to the 1..=256 range a 7z property byte can express;
//! - `Delta::encode` is visible to the module's other filters;
//! - `crate::Result` is `std::io::Result`, and the `encoder` feature (and the
//!   tests' `encoder` + `std` gate) is `compress`.
//!
//! What sat under the wrappers in `lzma-rust2` was a 256-byte ring with a
//! moving index, walked one byte at a time in both directions: per byte, two
//! masked index computations, a load, an add and a store. The filter it
//! implements is `out[i] = in[i] + out[i - distance]`, and the ring exists
//! only to carry the last `distance` bytes from one call to the next.
//!
//! `lzma-turbo` carries the C's own shape instead - the history as a plain
//! prefix that is shifted rather than rotated, so the body is a straight walk
//! over the buffer, and at distances of sixteen and up a block of `distance`
//! bytes at a time, which is legal because any `distance` consecutive outputs
//! depend on bytes that are already final. It is checked byte for byte against
//! the SDK's own delta filter.

use std::io::Read;
#[cfg(feature = "compress")]
use std::io::Write;

use lzma_turbo::filters::delta::Delta as TurboDelta;

pub(crate) struct Delta(TurboDelta);

impl Delta {
    pub(crate) fn new(distance: usize) -> Self {
        // Spec: the property byte is the distance minus one, so distances run
        // from 1 to 256. The 7z method properties are one byte, so a distance
        // outside that range cannot have come off a disk; clamping rather than
        // failing keeps the signature, which cannot fail.
        let props = u8::try_from(distance.clamp(1, 256) - 1).expect("clamped to 0..=255");
        Self(TurboDelta::new(props).expect("every one-byte property is a valid distance"))
    }

    pub(crate) fn decode(&mut self, buf: &mut [u8]) {
        self.0.decode(buf);
    }

    #[cfg(feature = "compress")]
    pub(super) fn encode(&mut self, buf: &mut [u8]) {
        self.0.encode(buf);
    }
}

/// Reader that applies delta filtering to decompress data.
pub struct DeltaReader<R> {
    inner: R,
    delta: Delta,
}

impl<R> DeltaReader<R> {
    /// Creates a new delta reader with the specified distance.
    pub fn new(inner: R, distance: usize) -> Self {
        Self {
            inner,
            delta: Delta::new(distance),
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
}

impl<R: Read> Read for DeltaReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 {
            return Ok(n);
        }
        self.delta.decode(&mut buf[..n]);
        Ok(n)
    }
}

#[cfg(feature = "compress")]
/// Writer that applies delta filtering before compression.
pub struct DeltaWriter<W> {
    inner: W,
    delta: Delta,
    buffer: Vec<u8>,
}

#[cfg(feature = "compress")]
impl<W> DeltaWriter<W> {
    /// Creates a new delta writer with the specified distance.
    pub fn new(inner: W, distance: usize) -> Self {
        Self {
            inner,
            delta: Delta::new(distance),
            buffer: Vec::with_capacity(4096),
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
}

#[cfg(feature = "compress")]
impl<W: Write> Write for DeltaWriter<W> {
    /// Encodes and writes all of `buf`, or fails.
    ///
    /// Encoding moves the filter's history past the whole of `buf`, so a short
    /// count from the inner writer cannot be passed on: the caller would send
    /// the rest again and it would be encoded against the wrong history. After
    /// an error the history is ahead of the output and the stream cannot be
    /// continued.
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        // An empty write finishes the coders further down the chain, and
        // `write_all` would not pass it on.
        if buf.is_empty() {
            return self.inner.write(buf);
        }
        let data_size = buf.len();

        if data_size > self.buffer.len() {
            self.buffer.resize(data_size, 0);
        }

        self.buffer[..data_size].copy_from_slice(buf);
        self.delta.encode(&mut self.buffer[..data_size]);
        self.inner.write_all(&self.buffer[..data_size])?;
        Ok(data_size)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(feature = "compress")]
#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn test_delta_roundtrip() {
        let test_cases = [
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
            vec![1, 2, 3, 1, 2, 3, 1, 2, 3],
            vec![42, 13, 255, 0, 128, 64, 32, 99, 200, 150],
            vec![100; 20],
            vec![0, 255, 0, 255, 0, 255, 0, 255],
            (0..300).map(|i| (i % 256) as u8).collect(),
        ];

        let distances = vec![1, 2, 4, 8, 16, 32, 64, 128, 256];

        for distance in distances {
            for (i, original_data) in test_cases.iter().enumerate() {
                let mut encoded_buffer = Vec::new();
                let mut writer = DeltaWriter::new(Cursor::new(&mut encoded_buffer), distance);
                std::io::copy(&mut original_data.as_slice(), &mut writer)
                    .expect("Failed to encode data");

                let mut decoded_data = Vec::new();
                let mut reader = DeltaReader::new(Cursor::new(&encoded_buffer), distance);
                std::io::copy(&mut reader, &mut decoded_data).expect("Failed to decode data");

                assert_eq!(
                    original_data, &decoded_data,
                    "Roundtrip failed for distance {distance} with data set {i}",
                );
            }
        }
    }

    /// Takes at most `SHORT` bytes a call, interrupts every third call, and
    /// fails once it holds `room` bytes.
    struct ShortWrites {
        bytes: Vec<u8>,
        calls: usize,
        room: usize,
    }

    const SHORT: usize = 4093;

    impl ShortWrites {
        fn new(room: usize) -> Self {
            Self {
                bytes: Vec::new(),
                calls: 0,
                room,
            }
        }
    }

    impl Write for ShortWrites {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.calls += 1;
            if self.calls.is_multiple_of(3) {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            if self.bytes.len() >= self.room {
                return Err(std::io::Error::other("sink is full"));
            }
            let len = buf.len().min(SHORT).min(self.room - self.bytes.len());
            self.bytes.extend_from_slice(&buf[..len]);
            Ok(len)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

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

    #[test]
    fn short_and_interrupted_inner_writes_keep_the_history_in_step() {
        let data = sample(300_007);
        for distance in [1, 4, 16, 256] {
            let mut writer = DeltaWriter::new(ShortWrites::new(usize::MAX), distance);
            writer.write_all(&data).unwrap();
            let encoded = writer.into_inner().bytes;

            let mut decoded = Vec::new();
            DeltaReader::new(Cursor::new(encoded), distance)
                .read_to_end(&mut decoded)
                .unwrap();
            assert!(decoded == data, "distance {distance}");
        }
    }

    #[test]
    fn an_inner_error_partway_is_returned() {
        let data = sample(3 * SHORT);
        let mut writer = DeltaWriter::new(ShortWrites::new(SHORT + 1), 4);
        let error = writer.write(&data).unwrap_err();
        assert_eq!(error.to_string(), "sink is full");
    }
}
