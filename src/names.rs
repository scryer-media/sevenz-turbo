//! SIMD fast paths for the 7z UTF-16LE names property.
use core::arch::wasm32::*;

#[inline]
fn load(block: &[u8; 16]) -> v128 {
    let (lo, hi) = block.split_at(8);
    u64x2(
        u64::from_le_bytes(lo.try_into().unwrap()),
        u64::from_le_bytes(hi.try_into().unwrap()),
    )
}

/// Return the first complete name and its length in bytes including the NUL.
/// The caller handles truncated, over-limit and invalid names.
pub(super) fn read(bytes: &[u8], cache: &mut Vec<u16>) -> Option<(String, usize)> {
    let (blocks, tail) = bytes.as_chunks::<16>();
    for (index, block) in blocks.iter().enumerate() {
        let words = load(block);
        // Subtraction wraps NUL to 65535. Only 1..=127 stay below 127.
        let stop = u16x8_bitmask(u16x8_gt(u16x8_sub(words, u16x8_splat(1)), u16x8_splat(126)));
        if stop != 0 {
            let end = index * 16 + 2 * stop.trailing_zeros() as usize;
            if bytes[end..end + 2] != [0, 0] {
                return unicode(bytes, index * 16, cache);
            }
            return pack(&bytes[..end]);
        }
    }
    for (index, pair) in tail.as_chunks::<2>().0.iter().enumerate() {
        match u16::from_le_bytes(*pair) {
            0 => return pack(&bytes[..blocks.len() * 16 + index * 2]),
            1..=127 => (),
            _ => return unicode(bytes, blocks.len() * 16, cache),
        }
    }
    None
}

// Only complete blocks before `start` are known to contain no terminator.
fn unicode(bytes: &[u8], start: usize, cache: &mut Vec<u16>) -> Option<(String, usize)> {
    let (blocks, tail) = bytes[start..].as_chunks::<16>();
    for (index, block) in blocks.iter().enumerate() {
        let stop = u16x8_bitmask(u16x8_eq(load(block), u16x8_splat(0)));
        if stop != 0 {
            let end = start + index * 16 + 2 * stop.trailing_zeros() as usize;
            return decode(&bytes[..end], cache);
        }
    }
    let offset = tail
        .as_chunks::<2>()
        .0
        .iter()
        .position(|pair| *pair == [0, 0])?
        * 2;
    decode(&bytes[..start + blocks.len() * 16 + offset], cache)
}

fn decode(bytes: &[u8], cache: &mut Vec<u16>) -> Option<(String, usize)> {
    cache.clear();
    cache.extend(
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes),
    );
    Some((String::from_utf16(cache).ok()?, bytes.len() + 2))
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
pub(super) fn write_prefix<'a>(mut name: &'a str, out: &mut Vec<u8>) -> &'a str {
    while let Some(block) = name.as_bytes().first_chunk::<8>() {
        if !block.is_ascii() {
            break;
        }
        let chars = u64x2_splat(u64::from_le_bytes(*block));
        let words = u16x8_extend_low_u8x16(chars);
        out.extend_from_slice(&u64x2_extract_lane::<0>(words).to_le_bytes());
        out.extend_from_slice(&u64x2_extract_lane::<1>(words).to_le_bytes());
        // Every byte consumed is ASCII, so the split is a UTF-8 boundary.
        name = &name[8..];
    }
    name
}

#[cfg(all(test, feature = "compress"))]
mod tests {
    #[test]
    fn writer_prefix_matches_utf16le() {
        for len in 0..=80 {
            let ascii: String = (1..=127)
                .map(char::from)
                .cycle()
                .skip(len)
                .take(len)
                .collect();
            for name in [ascii.clone(), format!("{ascii}é資料🚀/entry.txt")] {
                let mut out = vec![0];
                let rest = super::write_prefix(&name, &mut out);
                assert_eq!(rest, &name[len / 8 * 8..]);
                out.extend(rest.encode_utf16().flat_map(u16::to_le_bytes));
                let expected: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
                assert_eq!(&out[1..], expected);
            }
        }
    }

    #[test]
    fn unicode_terminators_are_bounded_by_the_property() {
        let mut cache = Vec::new();
        for len in 0..=32 {
            let name = format!("{}🚀東京{}", "a".repeat(len), "b".repeat(len));
            let data: Vec<_> = name
                .encode_utf16()
                .chain([0, 65, 0])
                .flat_map(u16::to_le_bytes)
                .collect();
            let used = data.len() - 4;
            assert_eq!(super::read(&data, &mut cache), Some((name, used)));
            assert_eq!(super::read(&data[..used - 2], &mut cache), None);
        }
    }
}
