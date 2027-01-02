#[cfg(feature = "compress")]
use std::io::Write;
use std::io::{Cursor, Read};

use lz4_flex::frame::FrameDecoder;
#[cfg(feature = "compress")]
use lz4_flex::frame::{FrameEncoder, FrameInfo};

use super::{Opening, fill};
#[cfg(feature = "compress")]
use crate::ByteWriter;
use crate::{ByteReader, Error};

/// Magic bytes of a skippable frame as used in LZ4 by zstdmt.
const SKIPPABLE_FRAME_MAGIC: u32 = 0x184D2A50;

/// Custom decoder to support the custom format first implemented by zstdmt, which allows to have
/// optional skippable frames.
pub(crate) struct Lz4Decoder<R: Read> {
    inner: Opening<R, FrameDecoder<InnerReader<R>>>,
}

impl<R: Read> Lz4Decoder<R> {
    /// Reads nothing: the frame header is read, and an invalid one reported,
    /// by the first read.
    pub(crate) fn new(input: R) -> Result<Self, Error> {
        Ok(Lz4Decoder {
            inner: Opening::Input(input),
        })
    }

    fn open(mut input: R) -> Result<FrameDecoder<InnerReader<R>>, Error> {
        let mut header = [0u8; 12];
        let header_read = fill(&mut input, &mut header)?;
        if header_read < 4 {
            return Err(Error::corrupted("Input too short"));
        }

        let magic_value = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);

        let inner_reader = if magic_value == SKIPPABLE_FRAME_MAGIC && header_read >= 12 {
            let skippable_size = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
            if skippable_size != 4 {
                return Err(Error::corrupted("Invalid lz4 skippable frame size"));
            }

            let compressed_size =
                u32::from_le_bytes([header[8], header[9], header[10], header[11]]);

            InnerReader::new_skippable(input, compressed_size)
        } else {
            InnerReader::new_standard(input, header[..header_read].to_vec())
        };

        Ok(FrameDecoder::new(inner_reader))
    }
}

impl<R: Read> Read for Lz4Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(inner) = self.inner.decoder(Self::open)? {
            match inner.read(buf) {
                Ok(0) => {
                    let inner_reader = inner.get_mut();

                    if inner_reader.read_next_frame_header()? {
                        let reader = std::mem::replace(inner_reader, InnerReader::empty());
                        let mut deencoder = FrameDecoder::new(reader);
                        let result = deencoder.read(buf);
                        self.inner = Opening::Decoding(deencoder);
                        result
                    } else {
                        self.inner = Opening::Ended;
                        Ok(0)
                    }
                }
                result => result,
            }
        } else {
            Ok(0)
        }
    }
}

enum InnerReader<R: Read> {
    Empty,
    Standard {
        reader: R,
        header_buffer: Cursor<Vec<u8>>,
        header_finished: bool,
    },
    Skippable {
        reader: R,
        remaining_in_frame: u32,
        frame_finished: bool,
    },
}

impl<R: Read> InnerReader<R> {
    fn empty() -> Self {
        InnerReader::Empty
    }

    fn new_standard(reader: R, header: Vec<u8>) -> Self {
        InnerReader::Standard {
            reader,
            header_buffer: Cursor::new(header),
            header_finished: false,
        }
    }

    fn new_skippable(reader: R, remaining_in_frame: u32) -> Self {
        InnerReader::Skippable {
            reader,
            remaining_in_frame,
            frame_finished: false,
        }
    }

    fn read_next_frame_header(&mut self) -> std::io::Result<bool> {
        match self {
            InnerReader::Empty => Ok(false),
            InnerReader::Standard { .. } => Ok(false),
            InnerReader::Skippable {
                reader,
                remaining_in_frame,
                frame_finished,
            } => {
                if !*frame_finished {
                    return Ok(false);
                }

                match reader.read_u32() {
                    Ok(magic) => {
                        if magic != SKIPPABLE_FRAME_MAGIC {
                            return Ok(false);
                        }

                        let skippable_size = reader.read_u32()?;
                        if skippable_size != 4 {
                            return Ok(false);
                        }

                        let compressed_size = reader.read_u32()?;

                        *remaining_in_frame = compressed_size;
                        *frame_finished = false;

                        Ok(true)
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
                    Err(e) => Err(e),
                }
            }
        }
    }
}

impl<R: Read> Read for InnerReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            InnerReader::Empty => Ok(0),
            InnerReader::Standard {
                reader,
                header_buffer,
                header_finished,
            } => {
                if !*header_finished {
                    let bytes_read = header_buffer.read(buf)?;
                    if bytes_read > 0 {
                        return Ok(bytes_read);
                    }
                    *header_finished = true;
                }
                reader.read(buf)
            }
            InnerReader::Skippable {
                reader,
                remaining_in_frame,
                frame_finished,
            } => {
                if *frame_finished || *remaining_in_frame == 0 {
                    return Ok(0);
                }

                let bytes_to_read = std::cmp::min(*remaining_in_frame as usize, buf.len());
                let bytes_read = reader.read(&mut buf[..bytes_to_read])?;

                if bytes_read == 0 {
                    *frame_finished = true;
                    return Ok(0);
                }

                *remaining_in_frame -= bytes_read as u32;
                if *remaining_in_frame == 0 {
                    *frame_finished = true;
                }

                Ok(bytes_read)
            }
        }
    }
}

/// A copy of the `lz4_flex` error an I/O error carries, as the payload of a
/// new one of `kind`; `None` if it carries none, or a variant this crate does
/// not know.
pub(crate) fn copy_io(
    kind: std::io::ErrorKind,
    inner: &(dyn std::error::Error + Send + Sync + 'static),
) -> Option<std::io::Error> {
    use lz4_flex::block::{CompressError, DecompressError};
    use lz4_flex::frame::Error as Lz4Error;

    let copy = match inner.downcast_ref::<Lz4Error>()? {
        Lz4Error::CompressionError(CompressError::OutputTooSmall) => {
            Lz4Error::CompressionError(CompressError::OutputTooSmall)
        }
        Lz4Error::DecompressionError(error) => Lz4Error::DecompressionError(match error {
            DecompressError::OutputTooSmall { expected, actual } => {
                DecompressError::OutputTooSmall {
                    expected: *expected,
                    actual: *actual,
                }
            }
            DecompressError::LiteralOutOfBounds => DecompressError::LiteralOutOfBounds,
            DecompressError::ExpectedAnotherByte => DecompressError::ExpectedAnotherByte,
            DecompressError::OffsetZero => DecompressError::OffsetZero,
            DecompressError::OffsetOutOfBounds => DecompressError::OffsetOutOfBounds,
            _ => return None,
        }),
        Lz4Error::IoError(error) => Lz4Error::IoError(crate::error::copy_io(error)),
        Lz4Error::UnsupportedBlocksize(size) => Lz4Error::UnsupportedBlocksize(*size),
        Lz4Error::UnsupportedVersion(version) => Lz4Error::UnsupportedVersion(*version),
        Lz4Error::WrongMagicNumber => Lz4Error::WrongMagicNumber,
        Lz4Error::ReservedBitsSet => Lz4Error::ReservedBitsSet,
        Lz4Error::InvalidBlockInfo => Lz4Error::InvalidBlockInfo,
        Lz4Error::BlockTooBig => Lz4Error::BlockTooBig,
        Lz4Error::HeaderChecksumError => Lz4Error::HeaderChecksumError,
        Lz4Error::BlockChecksumError => Lz4Error::BlockChecksumError,
        Lz4Error::ContentChecksumError => Lz4Error::ContentChecksumError,
        Lz4Error::SkippableFrame(size) => Lz4Error::SkippableFrame(*size),
        Lz4Error::DictionaryNotSupported => Lz4Error::DictionaryNotSupported,
        Lz4Error::ContentLengthError { expected, actual } => Lz4Error::ContentLengthError {
            expected: *expected,
            actual: *actual,
        },
        _ => return None,
    };
    Some(std::io::Error::new(kind, copy))
}

/// Custom encoder to support the custom format first implemented by zstdmt, which allows to have
/// optional skippable frames.
#[cfg(feature = "compress")]
pub(crate) struct Lz4Encoder<W: Write> {
    inner: InnerWriter<W>,
}

#[cfg(feature = "compress")]
enum InnerWriter<W: Write> {
    Standard(FrameEncoder<W>),
    Framed {
        writer: W,
        frame_size: usize,
        compressed_data: Vec<u8>,
        /// The start of a frame that no write has held whole. Empty until
        /// there is one, and never longer than a frame.
        partial: Vec<u8>,
    },
}

#[cfg(feature = "compress")]
impl<W: Write> Lz4Encoder<W> {
    pub(crate) fn new(writer: W, frame_size: usize) -> Result<Self, Error> {
        let inner = if frame_size == 0 {
            let encoder = FrameEncoder::new(writer);
            InnerWriter::Standard(encoder)
        } else {
            InnerWriter::Framed {
                writer,
                frame_size,
                compressed_data: Vec::with_capacity(frame_size),
                partial: Vec::new(),
            }
        };

        Ok(Self { inner })
    }

    fn write_frame(
        writer: &mut W,
        compressed_data: &mut Vec<u8>,
        uncompressed_data: &[u8],
    ) -> std::io::Result<()> {
        if uncompressed_data.is_empty() {
            return Ok(());
        }
        compressed_data.clear();

        // zstdmt expects that the content size is set when using skippable frames with LZ4.
        let frame_info = FrameInfo::default().content_size(Some(uncompressed_data.len() as u64));
        let mut frame_encoder = FrameEncoder::with_frame_info(frame_info, compressed_data);
        frame_encoder.write_all(uncompressed_data)?;
        let compressed_data = frame_encoder.finish()?;

        if compressed_data.is_empty() {
            return Ok(());
        }

        let packed_size = super::packed_frame_size(compressed_data.len())?;
        writer.write_u32(SKIPPABLE_FRAME_MAGIC)?;
        writer.write_u32(4)?;
        writer.write_u32(packed_size)?;
        writer.write_all(compressed_data.as_slice())?;

        Ok(())
    }

    pub fn finish(self) -> std::io::Result<W> {
        match self.inner {
            InnerWriter::Standard(encoder) => Ok(encoder.finish()?),
            InnerWriter::Framed {
                mut writer,
                mut compressed_data,
                partial,
                ..
            } => {
                Self::write_frame(&mut writer, &mut compressed_data, &partial)?;
                Ok(writer)
            }
        }
    }
}

#[cfg(feature = "compress")]
impl<W: Write> Write for Lz4Encoder<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match &mut self.inner {
            InnerWriter::Standard(encoder) => encoder.write(buf),
            InnerWriter::Framed {
                writer,
                frame_size,
                compressed_data,
                partial,
            } => {
                let mut rest = buf;
                if !partial.is_empty() {
                    let (head, after) = rest.split_at(rest.len().min(*frame_size - partial.len()));
                    partial.extend_from_slice(head);
                    rest = after;
                    if partial.len() < *frame_size {
                        return Ok(buf.len());
                    }
                    Self::write_frame(writer, compressed_data, partial)?;
                    partial.clear();
                }
                // A frame `buf` holds whole is compressed where it is.
                let mut frames = rest.chunks_exact(*frame_size);
                for frame in &mut frames {
                    Self::write_frame(writer, compressed_data, frame)?;
                }
                let tail = frames.remainder();
                if !tail.is_empty() {
                    partial.reserve_exact(*frame_size);
                    partial.extend_from_slice(tail);
                }

                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match &mut self.inner {
            InnerWriter::Standard(encoder) => encoder.flush(),
            InnerWriter::Framed {
                writer,
                compressed_data,
                partial,
                ..
            } => {
                Self::write_frame(writer, compressed_data, partial)?;
                partial.clear();
                writer.flush()
            }
        }
    }
}

#[cfg(all(test, feature = "compress"))]
mod tests {
    use super::*;

    const FRAME: usize = 4096;

    /// Runs of text and of noise.
    fn sample(len: usize) -> Vec<u8> {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        (0..len)
            .map(|i| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                if (i / 3000) % 2 == 0 {
                    b"the quick brown fox "[i % 20]
                } else {
                    (state >> 24) as u8
                }
            })
            .collect()
    }

    /// `segments`, each ended by a flush or the end, as frames cut from the
    /// start of each.
    fn framed(segments: &[&[u8]]) -> Vec<u8> {
        let (mut out, mut compressed) = (Vec::new(), Vec::new());
        for frame in segments.iter().flat_map(|segment| segment.chunks(FRAME)) {
            Lz4Encoder::write_frame(&mut out, &mut compressed, frame).unwrap();
        }
        out
    }

    fn write_pieces(encoder: &mut Lz4Encoder<Vec<u8>>, bytes: &[u8], pieces: &[usize]) {
        let mut rest = bytes;
        for &piece in pieces.iter().cycle() {
            if rest.is_empty() {
                break;
            }
            let (now, after) = rest.split_at(piece.min(rest.len()));
            assert_eq!(encoder.write(now).unwrap(), now.len());
            rest = after;
        }
    }

    /// The frames are cut from the stream, not from the writes that brought
    /// it, and a flush ends one early.
    #[test]
    fn frames_do_not_depend_on_how_the_input_is_written() {
        let pieces: [&[usize]; 9] = [
            &[1],
            &[FRAME - 1],
            &[FRAME],
            &[FRAME + 1],
            &[2 * FRAME],
            &[3 * FRAME - 5],
            &[100, FRAME, 2 * FRAME + 7],
            &[1, 5 * FRAME],
            &[usize::MAX],
        ];
        for len in [0, 1, FRAME - 1, FRAME, FRAME + 1, 3 * FRAME, 9 * FRAME + 77] {
            let bytes = sample(len);
            for flush_at in [0, len / 3, len / 2, len] {
                let (first, second) = bytes.split_at(flush_at);
                let expected = framed(&[first, second]);
                for pieces in pieces {
                    let what = format!("{len} bytes, flushed at {flush_at}, by {pieces:?}");
                    let mut encoder = Lz4Encoder::new(Vec::new(), FRAME).unwrap();
                    write_pieces(&mut encoder, first, pieces);
                    encoder.flush().unwrap();
                    write_pieces(&mut encoder, second, pieces);
                    let out = encoder.finish().unwrap();
                    assert!(out == expected, "{what}");
                    if len > 0 {
                        let mut back = Vec::new();
                        Lz4Decoder::new(out.as_slice())
                            .unwrap()
                            .read_to_end(&mut back)
                            .unwrap();
                        assert!(back == bytes, "{what}: reads back");
                    }
                }
            }
        }
    }

    /// Writes that end on a frame's end never reach the buffer.
    #[test]
    fn whole_frames_are_not_buffered() {
        let bytes = sample(6 * FRAME);
        let mut encoder = Lz4Encoder::new(Vec::new(), FRAME).unwrap();
        write_pieces(&mut encoder, &bytes, &[FRAME, 2 * FRAME]);
        let InnerWriter::Framed { partial, .. } = &encoder.inner else {
            panic!("framed");
        };
        assert_eq!(partial.capacity(), 0);
    }
}
