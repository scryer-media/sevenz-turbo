//! ASCII fast paths for the 7z UTF-16LE names property.
use core::arch::wasm32::*;

#[inline]
fn load(block: &[u8; 16]) -> v128 {
    let (lo, hi) = block.split_at(8);
    u64x2(
        u64::from_le_bytes(lo.try_into().unwrap()),
        u64::from_le_bytes(hi.try_into().unwrap()),
    )
}

/// Return the first ASCII name and its length in bytes including the NUL.
/// Leave non-ASCII, incomplete and over-limit names to the regular decoder.
pub(super) fn read(bytes: &[u8]) -> Option<(String, usize)> {
    let (blocks, tail) = bytes.as_chunks::<16>();
    for (index, block) in blocks.iter().enumerate() {
        let words = load(block);
        // Subtraction wraps NUL to 65535. Only 1..=127 stay below 127.
        let stop = u16x8_bitmask(u16x8_gt(u16x8_sub(words, u16x8_splat(1)), u16x8_splat(126)));
        if stop != 0 {
            let end = index * 16 + 2 * stop.trailing_zeros() as usize;
            if bytes[end..end + 2] != [0, 0] {
                return None;
            }
            return pack(&bytes[..end]);
        }
    }
    for (index, pair) in tail.as_chunks::<2>().0.iter().enumerate() {
        match u16::from_le_bytes(*pair) {
            0 => return pack(&bytes[..blocks.len() * 16 + index * 2]),
            1..=127 => (),
            _ => return None,
        }
    }
    None
}

fn pack(bytes: &[u8]) -> Option<(String, usize)> {
    let mut name = Vec::with_capacity(bytes.len() / 2);
    let (blocks, tail) = bytes.as_chunks::<16>();
    for block in blocks {
        let words = load(block);
        let chars = u8x16_narrow_i16x8(words, words);
        name.extend_from_slice(&u64x2_extract_lane::<0>(chars).to_le_bytes());
    }
    for pair in tail.as_chunks::<2>().0 {
        name.push(pair[0]);
    }
    Some((String::from_utf8(name).ok()?, bytes.len() + 2))
}

#[cfg(feature = "compress")]
pub(super) fn write(name: &str, out: &mut Vec<u8>) -> bool {
    if name.len() < 8 || !name.is_ascii() {
        return false;
    }
    let (blocks, tail) = name.as_bytes().as_chunks::<8>();
    out.reserve(name.len() * 2 + 2);
    for block in blocks {
        let chars = u64x2_splat(u64::from_le_bytes(*block));
        let words = u16x8_extend_low_u8x16(chars);
        out.extend_from_slice(&u64x2_extract_lane::<0>(words).to_le_bytes());
        out.extend_from_slice(&u64x2_extract_lane::<1>(words).to_le_bytes());
    }
    for &ch in tail {
        out.extend_from_slice(&[ch, 0]);
    }
    out.extend_from_slice(&[0, 0]);
    true
}

#[cfg(all(test, feature = "compress"))]
mod tests {
    #[test]
    fn ascii_writer_matches_utf16le() {
        for len in 8..=80 {
            let name: String = (1..=127)
                .map(char::from)
                .cycle()
                .skip(len)
                .take(len)
                .collect();
            let mut out = vec![0];
            assert!(super::write(&name, &mut out));
            let expected: Vec<_> = name
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            assert_eq!(&out[1..], expected);
            assert!(!super::write(&format!("{name}🚀"), &mut out));
            assert_eq!(&out[1..], expected);
        }
    }
}
