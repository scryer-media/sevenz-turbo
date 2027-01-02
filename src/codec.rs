#[cfg(any(feature = "brotli", feature = "mbrotli"))]
pub mod brotli;
pub(crate) mod filter;
#[cfg(feature = "lz4")]
pub mod lz4;
pub(crate) mod lzma_turbo;

#[cfg(all(
    feature = "compress",
    any(feature = "brotli", feature = "mbrotli", feature = "lz4")
))]
fn packed_frame_size(size: usize) -> std::io::Result<u32> {
    u32::try_from(size)
        .map_err(|_| std::io::Error::other("compressed frame exceeds its 32-bit size field"))
}

/// Reads into `buf` until it is full or `input` ends, retrying an
/// interrupted read, and returns how many bytes it holds. A source may hand
/// out fewer bytes per read than asked, so one read can stop short of a
/// header that is there.
#[cfg(any(feature = "brotli", feature = "mbrotli", feature = "lz4"))]
fn fill<R: std::io::Read>(input: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match input.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n.min(buf.len() - filled),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// A decoder that has to read the first bytes of its input before it can be
/// built, and is built at its first read.
///
/// A coder given a thread of its own is constructed on the thread that feeds
/// it, before anything has been fed: a constructor that read its input would
/// wait for itself.
#[cfg(any(feature = "brotli", feature = "mbrotli", feature = "lz4"))]
enum Opening<R, D> {
    /// Not read from yet.
    Input(R),
    Decoding(D),
    /// The stream has ended.
    Ended,
    /// The first bytes were refused, or could not be read.
    Failed,
}

#[cfg(any(feature = "brotli", feature = "mbrotli", feature = "lz4"))]
impl<R, D> Opening<R, D> {
    /// The decoder, built by `open` if this is the first call; `None` once
    /// the stream has ended. An input `open` refused stays refused.
    fn decoder(
        &mut self,
        open: impl FnOnce(R) -> Result<D, crate::Error>,
    ) -> std::io::Result<Option<&mut D>> {
        if matches!(self, Self::Input(_))
            && let Self::Input(input) = std::mem::replace(self, Self::Failed)
        {
            *self = Self::Decoding(open(input).map_err(crate::Error::into_io)?);
        }
        match self {
            Self::Decoding(decoder) => Ok(Some(decoder)),
            Self::Ended => Ok(None),
            Self::Input(_) | Self::Failed => {
                Err(crate::Error::corrupted("the coder's stream was already refused").into_io())
            }
        }
    }
}

#[cfg(all(
    test,
    feature = "compress",
    any(feature = "brotli", feature = "mbrotli", feature = "lz4")
))]
mod frame_size_tests {
    #[test]
    fn wire_size_is_checked_without_allocating_a_frame() {
        assert_eq!(
            super::packed_frame_size(u32::MAX as usize).unwrap(),
            u32::MAX
        );
        #[cfg(target_pointer_width = "64")]
        assert!(super::packed_frame_size(u32::MAX as usize + 1).is_err());
    }
}

#[cfg(any(
    all(feature = "mzstd", not(feature = "zstd")),
    all(feature = "mbrotli", not(feature = "brotli"))
))]
pub(crate) mod owned_io;
#[cfg(any(feature = "mzstd", feature = "zstd"))]
pub(crate) mod zstandard;
