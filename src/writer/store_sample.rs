//! Whether a block of one file is stored instead of coded, judged from how
//! the file starts: see [`Lzma2Options::set_store_incompressible`].
//!
//! The first test is the encoder's own. LZMA2's incompressible skip stores a
//! chunk untried when its byte values are spread evenly, and that is asked
//! here of every chunk of the sample; the packed size of a trial would need
//! an encoder and its window built first, which is the cost a stored file is
//! to be spared. The encoder tries one chunk in sixteen anyway, for data that
//! repeats although its bytes are spread evenly. Nothing is tried here, so
//! the second test looks for such repeats.
//!
//! [`Lzma2Options::set_store_incompressible`]: crate::encoder_options::Lzma2Options::set_store_incompressible

use std::io::Read;

/// How much of a file is looked at. No more than is read ahead of a file of
/// undeclared size, so that one is not read further ahead for it.
pub(super) const STORE_SAMPLE_LEN: usize = 1 << 20;

/// The unit the byte values are counted over, an LZMA2 stored chunk's most.
/// A file shorter than this is coded: it costs little to, and a few bytes do
/// not tell how evenly the rest are spread.
pub(super) const STORE_CHUNK_LEN: usize = 64 << 10;

/// One part in this many of the sample may look compressible, or be repeated,
/// in a file that is stored: room for a media file's header.
const STORE_TOLERANCE: usize = 16;

/// One position in this many, picked by what stands there, is remembered and
/// looked for again.
const ANCHOR_RATE: usize = 256;

/// Slots for the positions remembered: twice what a sample is likely to have.
const ANCHOR_SLOTS: usize = 2 * STORE_SAMPLE_LEN / ANCHOR_RATE;

/// Reads the first [`STORE_SAMPLE_LEN`] bytes of `source`, or all of a shorter
/// one. `declared` is the size it is said to have, which only sizes the
/// buffer: that grows as bytes arrive if there are more.
pub(super) fn read_sample(
    source: &mut impl Read,
    declared: Option<u64>,
) -> std::io::Result<Vec<u8>> {
    let most = STORE_SAMPLE_LEN as u64;
    let mut sample = Vec::with_capacity(declared.unwrap_or(0).min(most) as usize);
    source.take(most).read_to_end(&mut sample)?;
    Ok(sample)
}

/// Whether a file that starts with `sample` is to be stored.
pub(super) fn looks_incompressible(sample: &[u8]) -> bool {
    let Some(last) = sample.len().checked_sub(STORE_CHUNK_LEN) else {
        return false;
    };
    // The last chunk ends where the sample does, over the one before it if
    // need be, so that none is too short to judge.
    let starts = (0..last).step_by(STORE_CHUNK_LEN).chain([last]);
    let allowed = sample.len() / STORE_CHUNK_LEN / STORE_TOLERANCE;
    let uneven = starts
        .filter(|&at| !is_flat(&sample[at..at + STORE_CHUNK_LEN]))
        .take(allowed + 1)
        .count();
    uneven <= allowed && !repeats(sample)
}

/// Whether the byte values of `data` are spread so evenly that coding them
/// one by one saves nothing: the rule, and the 3%, of `lzma-turbo`'s
/// `is_flat`, which its incompressible skip goes by.
fn is_flat(data: &[u8]) -> bool {
    let mut counts = [0u32; 256];
    for &byte in data {
        counts[usize::from(byte)] += 1;
    }
    let squares: u64 = counts.iter().map(|&c| u64::from(c) * u64::from(c)).sum();
    let len = data.len() as u64;
    squares * 256 * 100 <= len * len * 103
}

/// Whether much of `data` is a copy of what came before it in `data`. A
/// position is picked by a hash of the eight bytes there, so both copies of a
/// run have the same ones picked, however far apart and however aligned.
fn repeats(data: &[u8]) -> bool {
    let mut seen = vec![0u32; ANCHOR_SLOTS];
    let (mut anchors, mut again) = (0, 0);
    for bytes in data.windows(8) {
        let value = u64::from_le_bytes(bytes.try_into().expect("eight bytes"));
        // The constant keeps a run of zeros from being picked at every byte.
        let hash = (value ^ 0x5A17).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        if hash >> (64 - ANCHOR_RATE.ilog2()) != 0 {
            continue;
        }
        anchors += 1;
        let slot = &mut seen[(hash >> 32) as usize % ANCHOR_SLOTS];
        // Never zero, which is an empty slot.
        let tag = hash as u32 | 1;
        again += usize::from(*slot == tag);
        *slot = tag;
    }
    // Data with few different positions may have none picked at all.
    let few = anchors < data.len() / ANCHOR_RATE / 2;
    few || again * STORE_TOLERANCE > anchors
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect()
    }

    fn text(len: usize) -> Vec<u8> {
        b"the quick brown fox "
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect()
    }

    #[test]
    fn noise_is_stored_from_one_chunk_up() {
        for len in [
            STORE_CHUNK_LEN,
            STORE_CHUNK_LEN + 1,
            300_007,
            STORE_SAMPLE_LEN,
        ] {
            assert!(looks_incompressible(&noise(len, 1)), "{len}");
        }
        for len in [0, 1, STORE_CHUNK_LEN - 1] {
            assert!(!looks_incompressible(&noise(len, 1)), "{len}");
        }
    }

    #[test]
    fn a_header_is_allowed_and_more_is_not() {
        for header in [vec![0; 8192], vec![0xFF; 8192], text(40_000)] {
            let mut sample = header;
            sample.extend(noise(STORE_SAMPLE_LEN - sample.len(), 2));
            assert!(looks_incompressible(&sample));
        }
        let mut sample = text(2 * STORE_CHUNK_LEN);
        sample.extend(noise(STORE_SAMPLE_LEN - sample.len(), 3));
        assert!(!looks_incompressible(&sample));
        // A short tail is judged with the noise before it, and shows.
        let mut sample = noise(STORE_CHUNK_LEN, 4);
        sample.extend(text(15_000));
        assert!(!looks_incompressible(&sample));
        assert!(!looks_incompressible(&text(STORE_SAMPLE_LEN)));
    }

    /// Bytes spread evenly that an encoder would still match.
    #[test]
    fn repeats_are_not_stored() {
        let once = noise(100_003, 5);
        let twice: Vec<u8> = once.iter().chain(&once).copied().collect();
        assert!(looks_incompressible(&once));
        assert!(!looks_incompressible(&twice));
        let counting: Vec<u8> = (0..STORE_SAMPLE_LEN).map(|i| i as u8).collect();
        assert!(is_flat(&counting));
        assert!(!looks_incompressible(&counting));
    }

    #[test]
    fn a_sample_is_filled_from_short_reads() {
        struct Short<'a>(&'a [u8]);
        impl Read for Short<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let len = buf.len().min(7);
                self.0.read(&mut buf[..len])
            }
        }
        let bytes = noise(STORE_SAMPLE_LEN + 1000, 6);
        for declared in [None, Some(0), Some(100), Some(u64::MAX)] {
            let mut source = Short(&bytes);
            let sample = read_sample(&mut source, declared).unwrap();
            assert!(sample == bytes[..STORE_SAMPLE_LEN]);
            let rest = read_sample(&mut source, declared).unwrap();
            assert!(rest == bytes[STORE_SAMPLE_LEN..]);
        }
    }
}
