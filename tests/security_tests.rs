//! Security regression tests for malicious-archive handling in the decode paths.

#![cfg(all(feature = "compress", feature = "util"))]

use std::io::Cursor;

use sevenz_turbo::{
    ArchiveEntry, ArchiveLimits, ArchiveReader, ArchiveWriter, Error, Limit, Password, decompress,
};
use tempfile::tempdir;

/// Builds a valid single-file archive whose only entry has the given (attacker-chosen) name.
fn archive_with_entry_name(name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    {
        let mut writer = ArchiveWriter::new(Cursor::new(&mut bytes)).unwrap();
        let entry = ArchiveEntry::new_file(name);
        writer
            .push_archive_entry(entry, Some(b"pwned" as &[u8]))
            .unwrap();
        writer.finish().unwrap();
    }
    bytes
}

/// A Windows-style backslash-traversal entry name must be rejected on every platform when
/// extracting through the public `decompress` API (the sibling tests in
/// `decompression_tests.rs` cover the `..` and absolute `/` vectors). This exercises the
/// backslash-normalization branch of the internal path guard end-to-end.
#[test]
fn decompress_rejects_backslash_traversal() {
    let temp = tempdir().unwrap();
    let dest = temp.path().join("out");

    // `..\..\sevenz_pwned_backslash` escapes up out of `dest` on a Windows-authored
    // archive; the target sits inside the sandbox so a stray write is detectable.
    let escaped = temp.path().join("sevenz_pwned_backslash");
    assert!(!escaped.exists());

    let bytes = archive_with_entry_name("..\\..\\sevenz_pwned_backslash");
    let result = decompress(Cursor::new(bytes.as_slice()), &dest);

    assert!(result.is_err(), "backslash traversal must be rejected");
    assert!(
        !escaped.exists(),
        "file must not be written outside the destination"
    );
}

const SEVEN_Z_SIGNATURE: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];

/// CRC-32/ISO-HDLC over the start/next headers, through `lzma-turbo`'s `crc-turbo`
/// checksum (available to integration tests) so the crafted archives pass verification.
fn crc32(data: &[u8]) -> u32 {
    lzma_turbo::crc::crc32(data)
}

// 7z structure IDs used by the crafted headers.
const K_END: u8 = 0x00;
const K_HEADER: u8 = 0x01;
const K_MAIN_STREAMS_INFO: u8 = 0x04;
const K_FILES_INFO: u8 = 0x05;
const K_PACK_INFO: u8 = 0x06;
const K_UNPACK_INFO: u8 = 0x07;
const K_SUB_STREAMS_INFO: u8 = 0x08;
const K_SIZE: u8 = 0x09;
const K_FOLDER: u8 = 0x0B;
const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
const K_NUM_UNPACK_STREAM: u8 = 0x0D;
const K_NAME: u8 = 0x11;
const K_DUMMY: u8 = 0x19;

/// Encodes a value using the 7z NUMBER varint format, matching the reader's decoder.
fn write_number(out: &mut Vec<u8>, value: u64) {
    let mut first: u8 = 0;
    let mut mask: u8 = 0x80;
    let mut low = Vec::new();
    let mut i = 0u32;
    while i < 8 {
        if value < (1u64 << (7 * (i + 1))) {
            first |= (value >> (8 * i)) as u8;
            break;
        }
        first |= mask;
        mask >>= 1;
        low.push((value >> (8 * i)) as u8);
        i += 1;
    }
    out.push(first);
    out.extend_from_slice(&low);
}

/// Reference decoder mirroring `reader::read_variable_u64`, used only to prove the
/// `write_number` encoder above round-trips (so the crafted headers are well-formed).
fn read_number(bytes: &[u8]) -> u64 {
    let first = bytes[0] as u64;
    let mut mask = 0x80u64;
    let mut value = 0u64;
    let mut rest = bytes[1..].iter();
    for i in 0..8 {
        if (first & mask) == 0 {
            return value | ((first & (mask - 1)) << (8 * i));
        }
        value |= (*rest.next().unwrap() as u64) << (8 * i);
        mask >>= 1;
    }
    value
}

#[test]
fn number_codec_roundtrips() {
    for v in [
        0u64,
        1,
        127,
        128,
        0x1234,
        0xFFFF,
        1 << 32,
        1 << 62,
        u64::MAX - 1,
    ] {
        let mut buf = Vec::new();
        write_number(&mut buf, v);
        assert_eq!(read_number(&buf), v, "roundtrip failed for {v:#x}");
    }
}

/// Assembles a raw 7z file: signature header + (empty pack area) + `next_header` placed
/// immediately after the signature header, with `declared_next_header_size` written into
/// the start header (normally the real length, but overridable to fake an oversized one).
fn raw_7z(next_header: &[u8], declared_next_header_size: u64) -> Vec<u8> {
    let mut start = [0u8; 20];
    start[0..8].copy_from_slice(&0u64.to_le_bytes()); // next_header_offset
    start[8..16].copy_from_slice(&declared_next_header_size.to_le_bytes());
    start[16..20].copy_from_slice(&crc32(next_header).to_le_bytes());
    let start_crc = crc32(&start);

    let mut out = Vec::new();
    out.extend_from_slice(&SEVEN_Z_SIGNATURE);
    out.extend_from_slice(&[0x00, 0x04]); // format version major.minor
    out.extend_from_slice(&start_crc.to_le_bytes());
    out.extend_from_slice(&start);
    out.extend_from_slice(next_header);
    out
}

/// Convenience: build a file whose start header truthfully describes `next_header`.
fn raw_7z_exact(next_header: &[u8]) -> Vec<u8> {
    raw_7z(next_header, next_header.len() as u64)
}

fn open_err(bytes: &[u8]) -> Result<(), String> {
    match ArchiveReader::new(Cursor::new(bytes.to_vec()), Password::empty()) {
        Ok(_) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// A tiny archive declaring a multi-exabyte next-header size must be rejected before
/// the `vec![0; next_header_size]` allocation.
#[test]
fn oversized_next_header_size_is_rejected() {
    let bytes = raw_7z(&[], 1u64 << 63);
    assert!(
        open_err(&bytes).is_err(),
        "an oversized next-header size must be rejected, not allocated"
    );
}

/// A start header whose `next_header_offset` is near `u64::MAX` must be rejected, not overflow
/// the `SIGNATURE_HEADER_SIZE + next_header_offset` addition (a panic under the overflow checks
/// enabled in debug/test builds; a wrap to a bogus seek in release).
#[test]
fn overflowing_next_header_offset_is_rejected() {
    let next_header: &[u8] = &[K_HEADER, K_END];
    let mut start = [0u8; 20];
    start[0..8].copy_from_slice(&u64::MAX.to_le_bytes()); // next_header_offset
    start[8..16].copy_from_slice(&(next_header.len() as u64).to_le_bytes());
    start[16..20].copy_from_slice(&crc32(next_header).to_le_bytes());
    let start_crc = crc32(&start);

    let mut out = Vec::new();
    out.extend_from_slice(&SEVEN_Z_SIGNATURE);
    out.extend_from_slice(&[0x00, 0x04]);
    out.extend_from_slice(&start_crc.to_le_bytes());
    out.extend_from_slice(&start);
    out.extend_from_slice(next_header);

    assert!(
        open_err(&out).is_err(),
        "an overflowing next_header_offset must be rejected, not panic"
    );
}

/// A tiny header declaring an astronomically large `num_files` must be rejected before
/// the `vec![Default::default(); num_files]` allocation.
#[test]
fn oversized_num_files_is_rejected() {
    let mut nh = vec![K_HEADER, K_FILES_INFO];
    write_number(&mut nh, 1u64 << 62); // num_files
    assert!(
        open_err(&raw_7z_exact(&nh)).is_err(),
        "an oversized num_files must be rejected"
    );
}

/// A coder declaring an astronomically large properties size must be rejected before the
/// `vec![0u8; properties_size]` allocation.
#[test]
fn oversized_properties_size_is_rejected() {
    let mut nh = vec![
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        K_UNPACK_INFO,
        K_FOLDER,
        0x01, // num_blocks = 1
        0x00, // external = 0
        0x01, // num_coders = 1
        0x21, // coder flags: id_size=1, has_attributes
        0x00, // coder id byte
    ];
    write_number(&mut nh, 1u64 << 62); // properties_size
    assert!(
        open_err(&raw_7z_exact(&nh)).is_err(),
        "an oversized properties size must be rejected"
    );
}

/// `num_files == 1` but the names blob encodes two (empty) names. The reader must not
/// index `files[1]` out of bounds.
#[test]
fn names_blob_longer_than_num_files_is_rejected() {
    let mut nh = vec![K_HEADER, K_FILES_INFO];
    write_number(&mut nh, 1); // num_files = 1
    nh.push(K_NAME);
    write_number(&mut nh, 5); // property size = external(1) + 4 name bytes
    nh.push(0x00); // external = 0
    nh.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // two empty UTF-16 names
    nh.push(K_END);
    assert!(
        open_err(&raw_7z_exact(&nh)).is_err(),
        "more names than files must be rejected, not panic"
    );
}

/// `num_files` streamed files but only one sub-stream. Indexing the per-sub-stream CRC /
/// size arrays by the file counter must be bounds-checked, not panic.
#[test]
fn more_streamed_files_than_substreams_is_rejected() {
    let nh: &[u8] = &[
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        0x06, // K_PACK_INFO
        0x00, // pack_pos
        0x01, // num_pack_streams
        0x09, // K_SIZE
        0x01, // pack_sizes[0] = 1
        K_END,
        K_UNPACK_INFO,
        K_FOLDER,
        0x01, // num_blocks
        0x00, // external
        0x01, // num_coders
        0x00, // coder flags: id_size=0, simple, no attributes
        0x0C, // K_CODERS_UNPACK_SIZE
        0x05, // unpack_sizes[0] = 5
        K_END,
        0x08,  // K_SUB_STREAMS_INFO
        K_END, // (empty -> total_unpack_streams stays 1)
        K_END, // streams_info end
        K_FILES_INFO,
        0x02,  // num_files = 2 (both streamed, no kEmptyStream)
        K_END, // files_info property list end
        K_END, // header end
    ];
    assert!(
        open_err(&raw_7z_exact(nh)).is_err(),
        "more streamed files than sub-streams must be rejected, not panic"
    );
}

/// The reverse of `more_streamed_files_than_substreams_is_rejected`: a block declaring more
/// sub-streams than the archive has files must not make `BlockDecoder` index `files` out of
/// bounds. Here `num_files = 1` but the single block sets `num_unpack_sub_streams = 2`, so the
/// decode-time iteration over `files[0..2]` panics at `files[1]` pre-fix.
#[test]
fn more_substreams_than_files_is_rejected() {
    let nh: &[u8] = &[
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        K_PACK_INFO,
        0x00, // pack_pos
        0x01, // num_pack_streams
        K_SIZE,
        0x05, // pack_sizes[0] = 5
        K_END,
        K_UNPACK_INFO,
        K_FOLDER,
        0x01, // num_blocks
        0x00, // external
        0x01, // num_coders
        0x01, // coder flags: id_size=1, simple, no attributes
        0x00, // coder id = COPY
        K_CODERS_UNPACK_SIZE,
        0x05, // unpack_sizes[0] = 5 (block total)
        K_END,
        K_SUB_STREAMS_INFO,
        K_NUM_UNPACK_STREAM,
        0x02, // block0 num_unpack_sub_streams = 2 (but only 1 file exists)
        K_SIZE,
        0x02,  // sub-stream 0 size = 2 (last one derived as 5 - 2 = 3)
        K_END, // sub_streams_info end
        K_END, // streams_info end
        K_FILES_INFO,
        0x01,  // num_files = 1
        K_END, // files_info props end
        K_END, // header end
    ];
    // COPY block with 5 bytes of packed data, so sub-stream 0 (size 2) decodes successfully.
    let bytes = raw_7z_with_packed(&[0xAA; 5], nh);
    assert!(
        decode_err(&bytes).is_err(),
        "more sub-streams than files must be rejected, not panic"
    );
}

/// A Delta filter with distance 256 encodes its distance as the property byte `0xFF`. Pre-fix
/// the decoder computed `0xFF_u8.wrapping_add(1) == 0`, decoding with a distance of 0 and
/// producing wrong output; the fix widens before the `+1` so the payload round-trips exactly.
/// The payload is longer than 256 bytes so the distance genuinely affects the transform.
#[test]
fn delta_distance_256_round_trips() {
    use sevenz_turbo::encoder_options::DeltaOptions;

    let original: Vec<u8> = (0..1024u32).map(|i| i.wrapping_mul(31) as u8).collect();

    let mut bytes = Vec::new();
    {
        let mut writer = ArchiveWriter::new(Cursor::new(&mut bytes)).unwrap();
        writer.set_content_methods(vec![DeltaOptions::from_distance(256).into()]);
        writer
            .push_archive_entry(ArchiveEntry::new_file("data"), Some(original.as_slice()))
            .unwrap();
        writer.finish().unwrap();
    }

    let mut reader = ArchiveReader::new(Cursor::new(bytes.as_slice()), Password::empty()).unwrap();
    let decoded = reader.read_file("data").unwrap();
    assert_eq!(
        decoded, original,
        "Delta distance-256 payload must round-trip exactly (distance not wrapped to 0)"
    );
}

/// A block whose packed-stream span runs past `pack_sizes` must not slice
/// `pack_stream_offsets`/`pack_sizes` out of bounds in `build_decode_stack2`. The block has a
/// single 2-in/1-out coder (so `total_input > total_output` routes to the multi-stream path)
/// declaring 2 packed streams, while only 1 pack stream exists. The existing guard validates
/// only the block's *first* pack index, so pre-fix the `offsets[..2]` slice panics.
#[test]
fn block_pack_stream_span_beyond_pack_sizes_is_rejected() {
    let block: &[u8] = &[
        0x01, // num_coders = 1
        0x11, 0x00, 0x02, 0x01, // coder: id_size=1, complex; id=COPY; num_in=2, num_out=1
        // num_bind_pairs = total_out - 1 = 0 (none)
        0x00, 0x01, // packed_streams = [0, 1] (2 streams, but only 1 pack size exists)
    ];
    let mut nh = vec![
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        K_PACK_INFO,
        0x00, // pack_pos
        0x01, // num_pack_streams = 1
        K_SIZE,
        0x05, // pack_sizes[0] = 5
        K_END,
        K_UNPACK_INFO,
        K_FOLDER,
        0x01, // num_blocks
        0x00, // external
    ];
    nh.extend_from_slice(block);
    nh.push(K_CODERS_UNPACK_SIZE);
    nh.push(0x05); // unpack_sizes[0] = 5 (one output stream)
    nh.push(K_END); // unpack_info end
    nh.push(K_SUB_STREAMS_INFO);
    nh.push(K_END); // empty -> num_unpack_sub_streams defaults to 1
    nh.push(K_END); // streams_info end
    nh.push(K_FILES_INFO);
    nh.push(0x01); // num_files = 1
    nh.push(K_END); // files_info props end
    nh.push(K_END); // header end

    assert!(
        decode_err(&raw_7z_with_packed(&[0xAA; 5], &nh)).is_err(),
        "a pack-stream span beyond pack_sizes must be rejected, not panic"
    );
}

/// A files-info property carrying an unbounded skip size must not seek the header cursor
/// backwards and loop forever. `K_DUMMY` (or any unknown property id) followed by a size of
/// `2^64 - 10` casts to `-10` as `i64`, seeking the in-memory cursor back to the `K_DUMMY`
/// byte and re-reading the same bytes indefinitely pre-fix.
#[test]
fn files_info_property_with_unbounded_skip_is_rejected() {
    let mut nh = vec![K_HEADER, K_FILES_INFO];
    write_number(&mut nh, 1); // num_files = 1
    nh.push(K_DUMMY);
    write_number(&mut nh, u64::MAX - 9); // size as i64 == -10 -> seeks back to K_DUMMY
    // No K_END: pre-fix the reader never reaches it (infinite loop).
    assert!(
        open_err(&raw_7z_exact(&nh)).is_err(),
        "an unbounded files-info skip size must be rejected, not loop forever"
    );
}

/// A BCJ2 coder declaring a number of input streams other than four must be rejected rather
/// than handing a mismatched input list to the BCJ2 decoder (which indexes exactly four).
/// Here the lone BCJ2 coder declares 2 inputs, routing to the multi-stream decode path.
#[test]
fn bcj2_coder_with_wrong_input_count_is_rejected() {
    let block: &[u8] = &[
        0x01, // num_coders = 1
        0x14, 0x03, 0x03, 0x01, 0x1B, // coder: id_size=4, complex; id = BCJ2
        0x02, 0x01, // num_in = 2 (should be 4), num_out = 1
        // num_bind_pairs = 0
        0x00, 0x01, // packed_streams = [0, 1]
    ];
    let mut nh = vec![
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        K_PACK_INFO,
        0x00, // pack_pos
        0x02, // num_pack_streams = 2
        K_SIZE,
        0x01,
        0x01, // pack_sizes = [1, 1]
        K_END,
        K_UNPACK_INFO,
        K_FOLDER,
        0x01, // num_blocks
        0x00, // external
    ];
    nh.extend_from_slice(block);
    nh.push(K_CODERS_UNPACK_SIZE);
    nh.push(0x01); // unpack_sizes[0] = 1
    nh.push(K_END); // unpack_info end
    nh.push(K_SUB_STREAMS_INFO);
    nh.push(K_END); // empty
    nh.push(K_END); // streams_info end
    nh.push(K_FILES_INFO);
    nh.push(0x01); // num_files = 1
    nh.push(K_END); // files_info props end
    nh.push(K_END); // header end

    assert!(
        decode_err(&raw_7z_with_packed(&[0xAA, 0xBB], &nh)).is_err(),
        "a BCJ2 coder with the wrong input-stream count must be rejected, not panic"
    );
}

/// A block whose bind pairs form a cycle among single-in/single-out coders must not make
/// `OrderedCoderIter` yield coders forever (nesting decoders until memory is exhausted).
///
/// Layout: three coders. A(1in/1out), B(1in/1out), C(3in/1out, only present so
/// `num_packed_streams > 1` and `packed_streams` is read raw) with bind pairs
/// (out=0,in=1) and (out=1,in=0) wiring A<->B into a cycle, and `packed_streams[0] = 0`
/// entering that cycle. Reached at open time through the encoded-header decode path.
#[test]
fn cyclic_coder_bind_pairs_are_rejected() {
    // read_block: num_coders, then per-coder [flags,id,...], bind pairs (in,out), packed streams.
    let block: &[u8] = &[
        0x03, // num_coders = 3
        0x01, 0x00, // coder A: id_size=1, simple, id=COPY
        0x01, 0x00, // coder B: id_size=1, simple, id=COPY
        0x11, 0x00, 0x03, 0x01, // coder C: id_size=1, complex; id=COPY; num_in=3, num_out=1
        0x01, 0x00, // bind pair 0: in_index=1, out_index=0
        0x00, 0x01, // bind pair 1: in_index=0, out_index=1
        0x00, 0x02, 0x03, // packed_streams = [0, 2, 3] (enter the cycle at stream 0)
    ];

    let mut streams_info = vec![
        K_PACK_INFO,
        0x00, // pack_pos = 0
        0x01, // num_pack_streams = 1
        K_SIZE,
        0x01, // pack_sizes[0] = 1
        K_END,
        K_UNPACK_INFO,
        K_FOLDER,
        0x01, // num_blocks = 1
        0x00, // external = 0
    ];
    streams_info.extend_from_slice(block);
    streams_info.push(K_CODERS_UNPACK_SIZE);
    streams_info.extend_from_slice(&[0x01, 0x01, 0x01]); // unpack_sizes for 3 output streams
    streams_info.push(K_END); // end unpack_info
    streams_info.push(K_END); // end streams_info

    let mut nh = vec![0x17]; // K_ENCODED_HEADER
    nh.extend_from_slice(&streams_info);

    assert!(
        open_err(&raw_7z_exact(&nh)).is_err(),
        "a cyclic coder bind-pair graph must be rejected, not loop forever"
    );
}

/// Drives full extraction so decode-path issues are exercised.
fn decode_err(bytes: &[u8]) -> Result<(), String> {
    let mut reader = ArchiveReader::new(Cursor::new(bytes.to_vec()), Password::empty())
        .map_err(|e| e.to_string())?;
    reader
        .for_each_entries(&mut |_e: &ArchiveEntry, rd: &mut dyn std::io::Read| {
            std::io::copy(rd, &mut std::io::sink())?;
            Ok(true)
        })
        .map_err(|e| e.to_string())
}

#[test]
fn lzma_coder_with_short_properties_is_rejected() {
    let nh: &[u8] = &[
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        0x06, // K_PACK_INFO
        0x00, // pack_pos
        0x01, // num_pack_streams
        0x09, // K_SIZE
        0x01, // pack_sizes[0] = 1
        K_END,
        K_UNPACK_INFO,
        K_FOLDER,
        0x01, // num_blocks
        0x00, // external
        0x01, // num_coders
        0x23, // coder flags: id_size=3, simple, has_attributes
        0x03,
        0x01,
        0x01, // coder id = LZMA
        0x02, // properties_size = 2 (too short: get_lzma_dic_size needs >= 5)
        0x00,
        0x00, // the 2 property bytes
        0x0C, // K_CODERS_UNPACK_SIZE
        0x05, // unpack_sizes[0] = 5
        K_END,
        0x08,  // K_SUB_STREAMS_INFO
        K_END, // empty
        K_END, // streams_info end
        K_FILES_INFO,
        0x01,  // num_files = 1
        K_END, // files_info props end
        K_END, // header end
    ];
    // Must be a clean error (parse or decode), never a panic.
    let parsed = ArchiveReader::new(Cursor::new(raw_7z_exact(nh)), Password::empty());
    match parsed {
        Err(_) => {} // rejected during parse, which is fine
        Ok(_) => assert!(decode_err(&raw_7z_exact(nh)).is_err()),
    }
}

/// Like `raw_7z_exact` but places `packed` bytes right after the signature header and puts
/// the next header after them (so coders have real packed data to read during decode).
fn raw_7z_with_packed(packed: &[u8], next_header: &[u8]) -> Vec<u8> {
    let mut start = [0u8; 20];
    start[0..8].copy_from_slice(&(packed.len() as u64).to_le_bytes()); // next_header_offset
    start[8..16].copy_from_slice(&(next_header.len() as u64).to_le_bytes());
    start[16..20].copy_from_slice(&crc32(next_header).to_le_bytes());
    let start_crc = crc32(&start);

    let mut out = Vec::new();
    out.extend_from_slice(&SEVEN_Z_SIGNATURE);
    out.extend_from_slice(&[0x00, 0x04]);
    out.extend_from_slice(&start_crc.to_le_bytes());
    out.extend_from_slice(&start);
    out.extend_from_slice(packed);
    out.extend_from_slice(next_header);
    out
}

/// A reader that yields at most one byte per `read` call, to emulate the short, non-16-aligned
/// reads an upstream coder can deliver to a layered AES decoder.
#[cfg(feature = "aes256")]
struct DripReader<R>(R);

#[cfg(feature = "aes256")]
impl<R: std::io::Read> std::io::Read for DripReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.0.read(&mut buf[..1])
    }
}

#[cfg(feature = "aes256")]
impl<R: std::io::Seek> std::io::Seek for DripReader<R> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.0.seek(pos)
    }
}

/// The AES CBC stream must tolerate short reads without panicking. When AES receives data one
/// byte at a time, a partial 16-byte block sits in `Cipher::buf` and the next call arrives with
/// `data.len() < 16 - buf.len()`; pre-fix, `Cipher::update` sliced `data[..end]` out of bounds.
/// Decoding must instead buffer the bytes and still recover the original content.
#[cfg(feature = "aes256")]
#[test]
fn aes_decode_survives_one_byte_reads() {
    use sevenz_turbo::encoder_options::AesEncoderOptions;

    let original: Vec<u8> = (0..200u32).map(|i| i as u8).collect();

    let mut bytes = Vec::new();
    {
        let mut writer = ArchiveWriter::new(Cursor::new(&mut bytes)).unwrap();
        writer.set_encrypt_header(false); // keep the header plaintext; only the content is AES
        writer.set_content_methods(vec![AesEncoderOptions::new(Password::from("pw")).into()]);
        writer
            .push_archive_entry(ArchiveEntry::new_file("data"), Some(original.as_slice()))
            .unwrap();
        writer.finish().unwrap();
    }

    // Read the content stream one byte per `read`, forcing AES to see partial blocks.
    let src = DripReader(Cursor::new(bytes.clone()));
    let mut reader = ArchiveReader::new(src, Password::from("pw")).unwrap();
    let decoded = reader.read_file("data").unwrap();
    assert_eq!(
        decoded, original,
        "AES content must decode correctly even with one-byte reads (no slice panic)"
    );
}

/// An AES coder whose `num_cycles_power` byte is `0x3F` (the "raw key" mode) used to make
/// `get_aes_key` run `aes_key.copy_from_slice(&salt)` with mismatched lengths. A guaranteed
/// panic for any password-protected archive. Decoding must not panic.
#[cfg(feature = "aes256")]
#[test]
fn aes_raw_key_mode_does_not_panic() {
    let nh: &[u8] = &[
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        0x06, // K_PACK_INFO
        0x00, // pack_pos
        0x01, // num_pack_streams
        0x09, // K_SIZE
        0x10, // pack_sizes[0] = 16
        K_END,
        K_UNPACK_INFO,
        K_FOLDER,
        0x01, // num_blocks
        0x00, // external
        0x01, // num_coders
        0x24, // coder flags: id_size=4, simple, has_attributes
        0x06,
        0xF1,
        0x07,
        0x01, // coder id = AES256-SHA256
        0x02, // properties_size = 2
        0x3F,
        0x00, // num_cycles_power = 0x3F, salt/iv sizes = 0
        0x0C, // K_CODERS_UNPACK_SIZE
        0x05, // unpack_sizes[0] = 5
        K_END,
        0x08,  // K_SUB_STREAMS_INFO
        K_END, // empty
        K_END, // streams_info end
        K_FILES_INFO,
        0x01,  // num_files = 1
        K_END, // files_info props end
        K_END, // header end
    ];
    let bytes = raw_7z_with_packed(&[0u8; 16], nh);

    // The assertion is simply that neither parsing nor decoding panics. A returned error
    // is a perfectly acceptable outcome; a panic (pre-fix) fails the test.
    if let Ok(mut reader) = ArchiveReader::new(Cursor::new(bytes), Password::from("x")) {
        let _ = reader.for_each_entries(&mut |_e: &ArchiveEntry, rd: &mut dyn std::io::Read| {
            let _ = std::io::copy(rd, &mut std::io::sink());
            Ok(true)
        });
    }
}

// ---------------------------------------------------------------------------
// One crafted archive per bound in `ArchiveLimits`.
//
// Each of these is the archive the limit exists for: the smallest header that
// asks for more than the limit allows, opened with the limits a caller would
// use. The assertion is always the same shape — the open fails, and it fails
// naming the bound that stopped it, not as a generic parse error.
// ---------------------------------------------------------------------------

/// Opens `bytes` with `limits`, returning the bound that refused it.
fn limit_hit(bytes: &[u8], limits: ArchiveLimits) -> Option<Limit> {
    match ArchiveReader::with_limits(Cursor::new(bytes.to_vec()), Password::empty(), limits) {
        Ok(_) => None,
        Err(e) => e.limit_hit(),
    }
}

/// A block chaining more coders than `max_coders_per_block` allows must be
/// refused before the coders are read, let alone built.
#[test]
fn too_many_coders_in_one_block_is_refused() {
    let mut nh = vec![
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        K_UNPACK_INFO,
        K_FOLDER,
        0x01, // num_blocks = 1
        0x00, // external = 0
    ];
    write_number(&mut nh, 9); // num_coders, one above the default of 8
    for _ in 0..9 {
        nh.extend_from_slice(&[0x01, 0x00]); // simple coder, one-byte id
    }
    assert_eq!(
        limit_hit(&raw_7z_exact(&nh), ArchiveLimits::default()),
        Some(Limit::CodersPerBlock)
    );
}

/// More entries than `max_entries`, in a header big enough that the byte bound
/// alone would let it through: eight names is sixteen bytes of header.
#[test]
fn more_entries_than_the_limit_allows_is_refused() {
    let mut nh = vec![K_HEADER, K_FILES_INFO];
    write_number(&mut nh, 8); // num_files
    nh.push(K_NAME);
    write_number(&mut nh, 1 + 8 * 2); // size: external byte + eight empty UTF-16 names
    nh.push(0x00); // external = 0
    nh.extend_from_slice(&[0u8; 16]);
    nh.push(K_END);
    nh.push(K_END);

    let limits = ArchiveLimits {
        max_entries: 4,
        ..ArchiveLimits::default()
    };
    assert_eq!(limit_hit(&raw_7z_exact(&nh), limits), Some(Limit::Entries));
    // The same archive is fine at the default limit.
    assert_eq!(
        limit_hit(&raw_7z_exact(&nh), ArchiveLimits::default()),
        None
    );
}

/// A coder whose own output feeds its own input. Following it builds a decoder
/// stack that never terminates, so the graph is rejected at parse time.
#[test]
fn a_cycle_in_the_coder_graph_is_rejected() {
    let nh = vec![
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        K_UNPACK_INFO,
        K_FOLDER,
        0x01, // num_blocks = 1
        0x00, // external = 0
        0x01, // num_coders = 1
        0x11, // coder flags: id_size=1, not simple (explicit stream counts)
        0x00, // coder id
        0x02, // num_in_streams = 2
        0x02, // num_out_streams = 2
        // one bind pair (total_out - 1): in stream 0 fed by out stream 1, which
        // is the same coder's own second output.
        0x00, // bind pair in_index = 0
        0x01, // bind pair out_index = 1
        0x01, // packed stream index = 1
        K_CODERS_UNPACK_SIZE,
        0x10,
        0x10, // unpack sizes
        K_END,
        K_END,
        K_END,
    ];
    assert!(
        open_err(&raw_7z_exact(&nh)).is_err(),
        "a coder graph with a cycle must be rejected"
    );
}

/// Pack streams that run past the end of the file: the sizes are header numbers
/// and the reader seeks by them, so they have to be inside the archive.
#[test]
fn pack_streams_past_the_end_of_the_file_are_rejected() {
    let mut nh = vec![
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        K_PACK_INFO,
        0x00, // pack_pos
        0x01, // num_pack_streams = 1
        K_SIZE,
    ];
    write_number(&mut nh, 1u64 << 40); // one terabyte of "packed" bytes
    nh.extend_from_slice(&[K_END, K_END, K_END]);
    assert!(
        open_err(&raw_7z_exact(&nh)).is_err(),
        "pack streams past the end of the archive must be rejected"
    );
}

/// The declared output is checked against `max_unpack_bytes` before any of it
/// is produced.
#[test]
fn a_declared_bomb_is_refused_before_decoding() {
    let bytes = archive_with_entry_name("payload.bin");
    assert_eq!(
        limit_hit(&bytes, ArchiveLimits::default().with_max_unpack_bytes(1)),
        Some(Limit::UnpackBytes)
    );
    assert_eq!(
        limit_hit(
            &bytes,
            ArchiveLimits::default().with_max_unpack_bytes(1 << 20)
        ),
        None
    );
}

/// A name that escapes the extraction directory is reported per entry, and
/// refused outright when the caller asks for that.
#[test]
fn unsafe_entry_names_are_reported_and_can_be_refused() {
    for name in [
        "../escape.txt",
        "..\\escape.txt",
        "/etc/passwd",
        "C:\\windows\\system32\\x",
    ] {
        let bytes = archive_with_entry_name(name);

        let reader = ArchiveReader::new(Cursor::new(bytes.clone()), Password::empty()).unwrap();
        let entries: Vec<_> = reader.archive().files.clone();
        assert!(
            entries[0].is_unsafe_path(),
            "{name} should be reported as unsafe"
        );
        assert!(entries[0].unsafe_path_reason().is_some());

        let refused = ArchiveReader::with_limits(
            Cursor::new(bytes),
            Password::empty(),
            ArchiveLimits::default().rejecting_unsafe_paths(),
        );
        assert!(
            matches!(refused, Err(Error::UnsafeEntryName { .. })),
            "{name} should make the archive unreadable when the caller asks"
        );
    }

    // An ordinary name is neither reported nor refused.
    let ok = archive_with_entry_name("dir/file.txt");
    let reader = ArchiveReader::new(Cursor::new(ok.clone()), Password::empty()).unwrap();
    assert!(!reader.archive().files[0].is_unsafe_path());
    assert!(
        ArchiveReader::with_limits(
            Cursor::new(ok),
            Password::empty(),
            ArchiveLimits::default().rejecting_unsafe_paths(),
        )
        .is_ok()
    );
}

/// A symlink is an ordinary entry whose content is the link target, so a
/// consumer has to be able to tell it apart from a small text file.
#[test]
fn symlink_entries_are_surfaced() {
    let mut bytes = Vec::new();
    {
        let mut writer = ArchiveWriter::new(Cursor::new(&mut bytes)).unwrap();
        let mut entry = ArchiveEntry::new_file("link");
        entry.has_windows_attributes = true;
        // Unix extension bit, with mode 0o120777 (S_IFLNK | rwxrwxrwx) above it.
        entry.windows_attributes = 0x8000 | (0o120777u32 << 16);
        writer
            .push_archive_entry(entry, Some(b"../outside" as &[u8]))
            .unwrap();
        writer.finish().unwrap();
    }
    let reader = ArchiveReader::new(Cursor::new(bytes), Password::empty()).unwrap();
    let entry = &reader.archive().files[0];
    assert!(entry.is_symlink(), "a symlink entry must say so");
    assert_eq!(entry.unix_mode(), Some(0o120777));
    assert!(
        !entry.is_unsafe_path(),
        "the entry's own name is safe; the target is what needs checking"
    );
}

/// A compressed header is buffered whole before it can be parsed, so the size
/// it declares is bounded; `solid.7z` has one, and a caller who will not spend
/// a kilobyte on a header is told which bound stopped it.
#[test]
fn an_encoded_header_larger_than_the_limit_is_refused() {
    let bytes = std::fs::read("tests/resources/solid.7z").unwrap();
    let limits = ArchiveLimits {
        max_header_unpacked_bytes: 1,
        ..ArchiveLimits::default()
    };
    assert_eq!(
        limit_hit(&bytes, limits),
        Some(Limit::HeaderUnpackedBytes),
        "an encoded header over the bound must be refused before it is buffered"
    );
    // The same archive opens at the default.
    assert_eq!(limit_hit(&bytes, ArchiveLimits::default()), None);
}

/// A nested compressed header — one that decodes to another — is refused as the
/// unbounded recursion it would be, whatever it claims to contain.
#[test]
fn a_header_nested_deeper_than_the_limit_is_refused() {
    let bytes = std::fs::read("tests/resources/solid.7z").unwrap();
    let limits = ArchiveLimits {
        max_header_depth: 1,
        ..ArchiveLimits::default()
    };
    assert_eq!(limit_hit(&bytes, limits), Some(Limit::HeaderDepth));
}

/// The AES key-derivation work factor is the caller's, and a header asking for
/// more is refused before a single SHA-256 round is run.
#[cfg(feature = "aes256")]
#[test]
fn an_aes_work_factor_over_the_limit_is_refused() {
    let nh = &[
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        K_PACK_INFO,
        0x00, // pack_pos
        0x01, // num_pack_streams
        K_SIZE,
        0x10, // pack_sizes[0] = 16
        K_END,
        K_UNPACK_INFO,
        K_FOLDER,
        0x01, // num_blocks
        0x00, // external
        0x01, // num_coders
        0x24, // coder flags: id_size=4, simple, has_attributes
        0x06,
        0xF1,
        0x07,
        0x01, // coder id = AES256-SHA256
        0x02, // properties_size = 2
        0x14, // num_cycles_power = 20
        0x00, // salt/iv sizes = 0
        K_CODERS_UNPACK_SIZE,
        0x05, // unpack_sizes[0] = 5
        K_END,
        K_SUB_STREAMS_INFO,
        K_END,
        K_END,
        K_FILES_INFO,
        0x01,  // num_files = 1
        K_END, // files_info props end
        K_END, // header end
    ];
    let bytes = raw_7z_with_packed(&[0u8; 16], nh);
    let limits = ArchiveLimits {
        max_aes_cycles_power: 4,
        ..ArchiveLimits::default()
    };
    let err = ArchiveReader::with_limits(Cursor::new(bytes), Password::from("x"), limits)
        .err()
        .expect("a work factor over the caller's limit must be refused while opening");
    assert_eq!(err.limit_hit(), Some(Limit::AesCyclesPower));
}

/// A single coder claiming a million streams: an allocation per stream, and a
/// coder graph that is walked with a linear search per stream, which is the
/// quadratic half of the same attack.
#[test]
fn a_coder_declaring_absurdly_many_streams_is_refused() {
    let mut nh = vec![
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        K_UNPACK_INFO,
        K_FOLDER,
        0x01, // num_blocks = 1
        0x00, // external = 0
        0x01, // num_coders = 1
        0x11, // coder flags: id_size=1, not simple
        0x00, // coder id
    ];
    write_number(&mut nh, 1_000_000); // num_in_streams
    write_number(&mut nh, 1); // num_out_streams
    assert_eq!(
        limit_hit(&raw_7z_exact(&nh), ArchiveLimits::default()),
        Some(Limit::StreamsPerCoder)
    );
}

/// A header with blocks but no files info. The stream map used to be built while
/// files info was read, so without one it stayed empty while `blocks` did not —
/// and the first decode indexed a zero-length `block_first_pack_stream_index`.
/// Found by the `folder_graph` fuzz target; this is its input.
#[test]
fn a_header_with_blocks_but_no_files_does_not_panic() {
    let mut nh = vec![K_HEADER, K_MAIN_STREAMS_INFO, K_UNPACK_INFO, K_FOLDER];
    nh.extend_from_slice(&[
        0x02, 0x00, 0x02, 0x41, 0x0b, 0x01, 0x0b, 0x00, 0x00, 0x02, 0x41, 0x0b, 0x41, 0x00, 0x00,
        0x00, 0x0c, 0x0a, 0x43, 0x00, 0x00, 0x00, 0x00,
    ]);
    nh.push(K_END);

    // Parsing may succeed or fail; decoding must not panic either way.
    if let Ok(mut reader) = ArchiveReader::new(Cursor::new(raw_7z_exact(&nh)), Password::empty()) {
        let _ = reader.for_each_entries(&mut |_e: &ArchiveEntry, rd: &mut dyn std::io::Read| {
            let _ = std::io::copy(rd, &mut std::io::sink());
            Ok(true)
        });
    }
}

#[test]
fn plain_and_encoded_headers_finish_maps_without_files_info() {
    let mut header = vec![
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        K_PACK_INFO,
        0,
        1,
        K_SIZE,
        1,
        K_END,
        K_UNPACK_INFO,
        K_FOLDER,
        1,
        0,
        1,
        1,
        0,
        K_CODERS_UNPACK_SIZE,
        1,
        K_END,
        K_SUB_STREAMS_INFO,
        K_NUM_UNPACK_STREAM,
        0,
        K_END,
        K_END,
        K_END,
    ];
    // One COPY folder with no sub-streams or FilesInfo. The final maps must
    // exist even though the file parser was never called.
    let wrap = |header: &[u8], encoded: bool| {
        if encoded {
            let (mut info, packed_header) = chained_lzma2_streams_info(header, 1);
            info[1] = 1; // encoded header follows the one-byte data pack stream
            let mut packed = vec![0xAA];
            packed.extend_from_slice(&packed_header);
            let mut next = vec![0x17]; // K_ENCODED_HEADER
            next.extend_from_slice(&info);
            next.push(K_END); // streams info end
            raw_7z_with_packed(&packed, &next)
        } else {
            raw_7z_with_packed(&[0xAA], header)
        }
    };
    for encoded in [false, true] {
        let reader =
            ArchiveReader::new(Cursor::new(wrap(&header, encoded)), Password::empty()).unwrap();
        let archive = reader.archive();
        assert!(archive.files.is_empty());
        assert_eq!(archive.stream_map.block_first_pack_stream_index(), &[0]);
        assert_eq!(archive.stream_map.pack_stream_offsets(), &[0]);
        assert_eq!(archive.stream_map.block_first_file_index, [0]);
        let ranges = archive.block_pack_streams(0);
        assert_eq!((ranges[0].offset, ranges[0].size), (32, 1));

        let mut invalid_map = header.clone();
        invalid_map[20] = 1; // a sub-stream without a file
        let error = ArchiveReader::with_limits(
            Cursor::new(wrap(&invalid_map, encoded)),
            Password::empty(),
            ArchiveLimits::default().with_max_unpack_bytes(0),
        )
        .err()
        .expect("map validation precedes output admission");
        assert!(error.to_string().contains("more sub-streams"), "{error}");

        let last = header.len() - 1;
        header[last] = K_DUMMY;
        let error = ArchiveReader::new(Cursor::new(wrap(&header, encoded)), Password::empty())
            .err()
            .expect("the header terminator is still checked");
        assert!(matches!(error, Error::BadTerminatedHeader(K_DUMMY)));
        header[last] = K_END;
    }
}

// ---------------------------------------------------------------------------
// Decoder memory is bounded per chain, not per coder
//
// Each coder is checked against `memory_limit_bytes` as it is built, which on
// its own lets a block chain several coders that are each just under the
// limit. The crafted blocks below chain LZMA2 coders over stored LZMA2 chunks,
// so every layer is real and decodes; each coder's dictionary clamps to the
// 4 KiB minimum and is charged, with its LZ state, about a megabyte.
// ---------------------------------------------------------------------------

const ID_LZMA2: u8 = 0x21;
const MIB: u64 = 1 << 20;

/// `data` as one stored (uncompressed) LZMA2 chunk with a dictionary reset,
/// then the end marker.
fn lzma2_stored(data: &[u8]) -> Vec<u8> {
    assert!(!data.is_empty() && data.len() <= 1 << 16);
    let size = (data.len() - 1) as u16;
    let mut out = vec![0x01];
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(data);
    out.push(0x00);
    out
}

/// A pack info plus an unpack info whose one block chains `coders` LZMA2
/// coders over `plain`, and the packed bytes that block decodes from.
///
/// Coder 0 reads the packed stream and each coder's output feeds the next, so
/// the packed bytes are `plain` wrapped once per coder.
fn chained_lzma2_streams_info(plain: &[u8], coders: usize) -> (Vec<u8>, Vec<u8>) {
    // layers[k] is `plain` wrapped k times; coder i outputs layers[coders-1-i].
    let mut layers = vec![plain.to_vec()];
    for _ in 0..coders {
        let next = lzma2_stored(layers.last().unwrap());
        layers.push(next);
    }
    let packed = layers[coders].clone();

    let mut info = vec![K_PACK_INFO, 0x00, 0x01, K_SIZE];
    write_number(&mut info, packed.len() as u64);
    info.push(K_END);
    info.extend_from_slice(&[K_UNPACK_INFO, K_FOLDER, 0x01, 0x00]);
    write_number(&mut info, coders as u64);
    for _ in 0..coders {
        // id_size = 1, simple, has attributes; one property byte: the
        // smallest LZMA2 dictionary.
        info.extend_from_slice(&[0x21, ID_LZMA2, 0x01, 0x00]);
    }
    for k in 0..coders - 1 {
        // Coder k's output (out stream k) is coder k+1's input (in stream k+1).
        write_number(&mut info, k as u64 + 1);
        write_number(&mut info, k as u64);
    }
    info.push(K_CODERS_UNPACK_SIZE);
    for i in 0..coders {
        write_number(&mut info, layers[coders - 1 - i].len() as u64);
    }
    info.push(K_END);
    (info, packed)
}

/// An archive whose header is encoded through `coders` chained LZMA2 coders
/// and decodes to an empty header.
fn archive_with_chained_header_coders(coders: usize) -> Vec<u8> {
    let (info, packed) = chained_lzma2_streams_info(&[K_HEADER, K_END], coders);
    let mut nh = vec![0x17]; // K_ENCODED_HEADER
    nh.extend_from_slice(&info);
    nh.push(K_END);
    raw_7z_with_packed(&packed, &nh)
}

fn read_header_with_memory_limit(bytes: &[u8], memory_limit_bytes: u64) -> Result<(), Error> {
    sevenz_turbo::Archive::read_with_limits(
        &mut Cursor::new(bytes),
        &Password::empty(),
        &ArchiveLimits::memory(memory_limit_bytes),
    )
    .map(|_| ())
}

/// Two header coders that each fit the limit alone but not together are
/// refused before either is built, with the error the per-coder check raises.
#[test]
fn header_coders_over_the_memory_limit_together_are_refused() {
    let limit = MIB + MIB / 2;
    // Each coder alone is within the limit: one of them reads.
    read_header_with_memory_limit(&archive_with_chained_header_coders(1), limit)
        .expect("one header coder fits the limit on its own");

    match read_header_with_memory_limit(&archive_with_chained_header_coders(2), limit) {
        Err(Error::MaxMemLimited { max_kb, actaul_kb }) => {
            assert_eq!(max_kb as u64, limit / 1024);
            assert!(
                actaul_kb > max_kb,
                "the refusal reports the chain's total, {actaul_kb} KiB"
            );
        }
        other => panic!("a header chain over the limit in total must be refused, got {other:?}"),
    }
}

/// An encoded header through zstd over LZMA2, with an LZMA2 coder that makes
/// more than it declares: a skippable frame the header's own size says
/// nothing about. Declared for what it is, the header reads; declared as one
/// byte, it is refused where the second byte comes out.
#[cfg(any(feature = "zstd", feature = "mzstd"))]
#[test]
fn a_header_coder_may_not_make_more_than_it_declares() {
    let mut middle = 0x184D_2A50u32.to_le_bytes().to_vec();
    middle.extend_from_slice(&1000u32.to_le_bytes());
    middle.resize(middle.len() + 1000, 0);
    // A zstd frame of one raw block: an empty header.
    middle.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x02, 0x11, 0x00, 0x00]);
    middle.extend_from_slice(&[K_HEADER, K_END]);
    let packed = lzma2_stored(&middle);
    let read = |declared: u64| {
        let mut nh = vec![0x17, K_PACK_INFO, 0x00, 0x01, K_SIZE];
        write_number(&mut nh, packed.len() as u64);
        nh.extend_from_slice(&[
            K_END,
            K_UNPACK_INFO,
            K_FOLDER,
            0x01, // one block
            0x00, // not external
            0x02, // two coders
            0x04,
            0x04,
            0xf7,
            0x11,
            0x01, // zstd
            0x21,
            0x21,
            0x01,
            0x10, // LZMA2, one property byte
            0x00,
            0x01, // zstd reads what LZMA2 makes
            K_CODERS_UNPACK_SIZE,
            0x02, // the header
        ]);
        write_number(&mut nh, declared);
        nh.extend_from_slice(&[K_END, K_END]);
        let bytes = raw_7z_with_packed(&packed, &nh);
        sevenz_turbo::Archive::read(&mut Cursor::new(bytes.as_slice()), &Password::empty())
    };
    read(middle.len() as u64).expect("an honest declaration reads");
    let error = read(1).expect_err("output past the declared size is refused");
    assert!(
        format!("{error:?}").contains("past its declared size"),
        "{error:?}"
    );
}

/// The same chain reads when the limit covers the coders together, and when
/// there is no limit at all.
#[test]
fn header_coders_within_the_memory_limit_together_still_read() {
    let bytes = archive_with_chained_header_coders(2);
    read_header_with_memory_limit(&bytes, 3 * MIB).expect("two coders fit three megabytes");
    sevenz_turbo::Archive::read(&mut Cursor::new(bytes.as_slice()), &Password::empty())
        .expect("no limit, no refusal");
}

/// The same bound holds for a data block decoded through a `BlockDecoder`
/// built with limits of its own, which the archive-wide estimate in
/// `ArchiveReader::with_limits` does not reach.
#[test]
fn block_coders_over_the_memory_limit_together_are_refused() {
    let plain = b"invented fixture contents for a chained block";
    let (info, packed) = chained_lzma2_streams_info(plain, 2);
    let mut nh = vec![K_HEADER, K_MAIN_STREAMS_INFO];
    nh.extend_from_slice(&info);
    nh.extend_from_slice(&[
        K_SUB_STREAMS_INFO,
        K_END, // one stream in the one block
        K_END, // streams info end
        K_FILES_INFO,
        0x01,  // num_files = 1
        K_END, // files info properties end
        K_END, // header end
    ]);
    let bytes = raw_7z_with_packed(&packed, &nh);
    let archive =
        sevenz_turbo::Archive::read(&mut Cursor::new(bytes.as_slice()), &Password::empty())
            .unwrap();
    let password = Password::empty();

    let decode = |limit: u64| {
        let mut source = Cursor::new(bytes.as_slice());
        let mut out = Vec::new();
        sevenz_turbo::BlockDecoder::with_limits(
            1,
            0,
            &archive,
            &password,
            &mut source,
            ArchiveLimits::memory(limit),
        )
        .for_each_entries(&mut |_e: &ArchiveEntry, rd: &mut dyn std::io::Read| {
            rd.read_to_end(&mut out)?;
            Ok(true)
        })
        .map(|_| out)
    };

    assert_eq!(decode(3 * MIB).unwrap(), plain);
    // A block decode reports its failures located in the block; the refusal
    // inside is the same `MaxMemLimited` a single coder over the limit gives.
    match decode(MIB + MIB / 2) {
        Err(Error::BlockDecode {
            block_index: 0,
            ref cause,
            ..
        }) if matches!(**cause, Error::MaxMemLimited { .. }) => {}
        other => panic!("a block chain over the limit in total must be refused, got {other:?}"),
    }
}

/// Deterministic text-like bytes: words over a small alphabet, so PPMd and
/// LZMA both have something to model.
#[cfg(feature = "ppmd")]
fn wordy(len: usize) -> Vec<u8> {
    let words: [&[u8]; 8] = [
        b"amber ",
        b"basalt ",
        b"cobalt ",
        b"dune ",
        b"ember ",
        b"fjord ",
        b"glacier\n",
        b"heron ",
    ];
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.extend_from_slice(words[(state >> 61) as usize]);
    }
    out.truncate(len);
    out
}

/// The packed stream this crate's writer produces for `data` in a one-file
/// archive coded with `method`: the bytes between the signature header and
/// the next header.
#[cfg(feature = "ppmd")]
fn packed_stream_of(method: sevenz_turbo::EncoderConfiguration, data: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    {
        let mut writer = ArchiveWriter::new(Cursor::new(&mut bytes)).unwrap();
        writer.set_content_methods(vec![method]);
        writer
            .push_archive_entry(ArchiveEntry::new_file("member.txt"), Some(data))
            .unwrap();
        writer.finish().unwrap();
    }
    let next_header_offset = u64::from_le_bytes(bytes[12..20].try_into().unwrap()) as usize;
    bytes[32..32 + next_header_offset].to_vec()
}

/// A one-file archive of one folder of one coder, with no CRC anywhere: what
/// the coder produces from `packed` is all that decides the outcome.
#[cfg(feature = "ppmd")]
fn single_coder_archive(packed: &[u8], coder_id: [u8; 3], props: &[u8], unpacked: u64) -> Vec<u8> {
    let mut nh = vec![
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        K_PACK_INFO,
        0x00,
        0x01,
        K_SIZE,
    ];
    write_number(&mut nh, packed.len() as u64);
    nh.extend_from_slice(&[K_END, K_UNPACK_INFO, K_FOLDER, 0x01, 0x00, 0x01, 0x23]);
    nh.extend_from_slice(&coder_id);
    nh.push(props.len() as u8);
    nh.extend_from_slice(props);
    nh.push(K_CODERS_UNPACK_SIZE);
    write_number(&mut nh, unpacked);
    nh.extend_from_slice(&[
        K_END,
        K_SUB_STREAMS_INFO,
        K_END,
        K_END,
        K_FILES_INFO,
        0x01,
        K_END,
        K_END,
    ]);
    raw_7z_with_packed(packed, &nh)
}

/// Extracts every entry, returning the bytes or the crate's error.
#[cfg(feature = "ppmd")]
fn extract_all(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut reader = ArchiveReader::new(Cursor::new(bytes.to_vec()), Password::empty())?;
    let mut out = Vec::new();
    reader.for_each_entries(&mut |_e: &ArchiveEntry, rd: &mut dyn std::io::Read| {
        rd.read_to_end(&mut out)?;
        Ok(true)
    })?;
    Ok(out)
}

/// A PPMd stream cut short is refused with the same error the LZMA decoder
/// gives for a cut stream: an I/O error of kind `UnexpectedEof`, located in
/// its block. It used to decode, without complaint, to whatever the coder made
/// of the zeros past the end, so with no CRC to catch it the damage went
/// unreported.
#[cfg(feature = "ppmd")]
#[test]
fn a_truncated_ppmd_stream_is_refused_like_a_truncated_lzma_stream() {
    use sevenz_turbo::{BlockErrorKind, EncoderMethod};

    let data = wordy(64 << 10);
    let ppmd_props = [6u8, 0x00, 0x00, 0x00, 0x01]; // order 6, 16 MiB
    let lzma_props = [0x5Du8, 0x00, 0x00, 0x10, 0x00]; // lc3 lp0 pb2, 1 MiB
    let cases = [
        (
            "PPMd",
            [0x03, 0x04, 0x01],
            &ppmd_props[..],
            packed_stream_of(
                sevenz_turbo::encoder_options::PpmdOptions::from_order_memory_size(6, 1 << 24)
                    .into(),
                &data,
            ),
        ),
        (
            "LZMA",
            [0x03, 0x01, 0x01],
            &lzma_props[..],
            packed_stream_of(EncoderMethod::LZMA.into(), &data),
        ),
    ];

    let mut kinds = Vec::new();
    for (name, id, props, packed) in &cases {
        // The crafted container is right: the whole stream decodes.
        let whole = single_coder_archive(packed, *id, props, data.len() as u64);
        assert_eq!(
            extract_all(&whole).expect(name),
            data,
            "{name}: intact stream"
        );

        let cut = single_coder_archive(&packed[..packed.len() / 2], *id, props, data.len() as u64);
        let err = extract_all(&cut).expect_err(name);
        let kind = match &err {
            Error::BlockDecode { kind, .. } => {
                assert_eq!(
                    err.io_error().map(std::io::Error::kind),
                    Some(std::io::ErrorKind::UnexpectedEof),
                    "{name}: {err:?}"
                );
                *kind
            }
            other => panic!("{name}: a cut stream gave {other:?}"),
        };
        kinds.push(kind);
    }
    assert_eq!(kinds[0], BlockErrorKind::Io);
    assert_eq!(
        kinds[0], kinds[1],
        "PPMd and LZMA report a cut stream alike"
    );
}

/// A PPMd stream whose first byte is not the zero 7-Zip's encoder writes is
/// refused on its first read, as an I/O error of kind `InvalidData` located
/// in its block, the way the LZMA decoder refuses a corrupt stream.
#[cfg(feature = "ppmd")]
#[test]
fn a_ppmd_stream_with_a_bad_first_byte_is_refused() {
    let packed = [0x01u8, 0, 0, 0, 0, 0, 0, 0];
    let bytes = single_coder_archive(&packed, [0x03, 0x04, 0x01], &[6, 0, 0, 0, 1], 16);
    match extract_all(&bytes).expect_err("a corrupt PPMd stream") {
        error @ Error::BlockDecode {
            block_index: 0,
            kind: sevenz_turbo::BlockErrorKind::Io,
            ..
        } => {
            assert_eq!(
                error.io_error().map(std::io::Error::kind),
                Some(std::io::ErrorKind::InvalidData),
                "{error:?}"
            )
        }
        other => panic!("a corrupt PPMd stream gave {other:?}"),
    }
}

/// A PPMd coder that declares a model larger than the memory limit is refused
/// with the limit's `MaxMemLimited` before its decoder is built, so the model
/// is never allocated; the same coder decodes under a limit that covers it.
#[cfg(feature = "ppmd")]
#[test]
fn a_ppmd_model_over_the_memory_limit_is_refused() {
    let data = wordy(4 << 10);
    let packed = packed_stream_of(
        sevenz_turbo::encoder_options::PpmdOptions::from_order_memory_size(6, 1 << 30).into(),
        &data,
    );
    let props = [6u8, 0x00, 0x00, 0x00, 0x40]; // order 6, 1 GiB
    let bytes = single_coder_archive(&packed, [0x03, 0x04, 0x01], &props, data.len() as u64);
    let archive =
        sevenz_turbo::Archive::read(&mut Cursor::new(bytes.as_slice()), &Password::empty())
            .unwrap();
    let password = Password::empty();
    let decode = |limit: u64| {
        let mut source = Cursor::new(bytes.as_slice());
        let mut out = Vec::new();
        sevenz_turbo::BlockDecoder::with_limits(
            1,
            0,
            &archive,
            &password,
            &mut source,
            ArchiveLimits::memory(limit),
        )
        .for_each_entries(&mut |_e: &ArchiveEntry, rd: &mut dyn std::io::Read| {
            rd.read_to_end(&mut out)?;
            Ok(true)
        })
        .map(|_| out)
    };

    match decode(64 * MIB) {
        Err(Error::BlockDecode {
            block_index: 0,
            ref cause,
            ..
        }) if matches!(**cause, Error::MaxMemLimited { .. }) => {}
        other => panic!("a PPMd model over the limit must be refused, got {other:?}"),
    }
    assert_eq!(decode(2048 * MIB).unwrap(), data);
}

// ---------------------------------------------------------------------------
// Sub-stream and file counts, the stream map, empty headers, empty files
// ---------------------------------------------------------------------------

const K_CRC: u8 = 0x0A;

/// `names` as a kName property: external = 0, then each UTF-16LE name and its
/// terminator.
fn names_property(names: &[&str]) -> Vec<u8> {
    let mut blob = vec![0u8];
    for name in names {
        for unit in name.encode_utf16().chain([0]) {
            blob.extend_from_slice(&unit.to_le_bytes());
        }
    }
    let mut out = vec![K_NAME];
    write_number(&mut out, blob.len() as u64);
    out.extend_from_slice(&blob);
    out
}

/// One COPY coder per folder, the unpack size of each, and the folder CRCs
/// when `crcs` is given, as a kUnpackInfo body up to and including its kEnd.
fn copy_unpack_info(sizes: &[u64], crcs: Option<&[u32]>) -> Vec<u8> {
    let mut h = vec![K_UNPACK_INFO, K_FOLDER];
    write_number(&mut h, sizes.len() as u64);
    h.push(0); // external
    for _ in sizes {
        h.extend_from_slice(&[1, 1, 0]); // one coder, id size 1, COPY
    }
    h.push(K_CODERS_UNPACK_SIZE);
    for &size in sizes {
        write_number(&mut h, size);
    }
    if let Some(crcs) = crcs {
        h.extend_from_slice(&[K_CRC, 1]);
        for crc in crcs {
            h.extend_from_slice(&crc.to_le_bytes());
        }
    }
    h.push(K_END);
    h
}

fn pack_info(sizes: &[u64]) -> Vec<u8> {
    let mut h = vec![K_PACK_INFO, 0];
    write_number(&mut h, sizes.len() as u64);
    h.push(K_SIZE);
    for &size in sizes {
        write_number(&mut h, size);
    }
    h.push(K_END);
    h
}

/// Three COPY folders and so three sub-streams, but only two files: the third
/// folder's stream belongs to no file. 7-Zip refuses this
/// (`numFiles - numEmptyStreams != NumTotalSubStreams`); it used to open, map
/// the third folder to file 0, and panic slicing its files in `file_range`.
#[test]
fn fewer_streamed_files_than_substreams_is_rejected() {
    let folders: [&[u8]; 3] = [b"aaaa", b"bbbb", b"cccc"];
    let packed = folders.concat();
    let crcs: Vec<u32> = folders.iter().map(|f| crc32(f)).collect();
    let mut h = vec![K_HEADER, K_MAIN_STREAMS_INFO];
    h.extend(pack_info(&[4, 4, 4]));
    h.extend(copy_unpack_info(&[4, 4, 4], Some(&crcs)));
    h.push(K_END); // streams info
    h.push(K_FILES_INFO);
    write_number(&mut h, 2);
    h.extend(names_property(&["one", "two"]));
    h.extend_from_slice(&[K_END, K_END]);
    let bytes = raw_7z_with_packed(&packed, &h);

    let error = open_err(&bytes).expect_err("an unclaimed sub-stream must be refused at open");
    assert!(error.contains("fewer streamed files"), "{error}");
}

/// A trailing folder with no sub-streams starts after the last file, as
/// 7-Zip's `7zIn.cpp` maps it, not at file 0; and `BlockDecoder` over it has
/// no entries and decodes to nothing.
#[test]
fn a_trailing_folder_without_substreams_starts_after_the_last_file() {
    let mut h = vec![K_HEADER, K_MAIN_STREAMS_INFO];
    h.extend(pack_info(&[4, 4]));
    h.extend(copy_unpack_info(&[4, 4], None));
    h.extend_from_slice(&[K_SUB_STREAMS_INFO, K_NUM_UNPACK_STREAM, 1, 0, K_END]);
    h.push(K_END); // streams info
    h.push(K_FILES_INFO);
    write_number(&mut h, 1);
    h.extend(names_property(&["one"]));
    h.extend_from_slice(&[K_END, K_END]);
    let bytes = raw_7z_with_packed(b"aaaabbbb", &h);

    let archive = sevenz_turbo::Archive::read(&mut Cursor::new(&bytes), &Password::empty())
        .expect("a folder with no sub-streams is not an error");
    assert_eq!(archive.stream_map.block_first_file_index, [0, 1]);
    let password = Password::empty();
    let mut source = Cursor::new(&bytes);
    let decoder = sevenz_turbo::BlockDecoder::new(1, 1, &archive, &password, &mut source);
    assert!(decoder.entries().is_empty());
    let mut seen = 0;
    decoder
        .for_each_entries(&mut |_: &ArchiveEntry, _: &mut dyn std::io::Read| {
            seen += 1;
            Ok(true)
        })
        .unwrap();
    assert_eq!(seen, 0);
}

/// `Archive` and `StreamMap` are public, and `ArchiveReader::from_archive` and
/// `BlockDecoder::new` take one as given. A map the parser would never build
/// is an error or an empty span, never a panic.
#[test]
fn a_caller_supplied_stream_map_never_panics() {
    let mut bytes = Vec::new();
    {
        let mut writer = ArchiveWriter::new(Cursor::new(&mut bytes)).unwrap();
        for (name, data) in [("a", b"first file" as &[u8]), ("b", b"second file")] {
            writer
                .push_archive_entry(ArchiveEntry::new_file(name), Some(data))
                .unwrap();
        }
        writer.finish().unwrap();
    }
    let parsed = sevenz_turbo::Archive::read(&mut Cursor::new(&bytes), &Password::empty()).unwrap();
    assert_eq!(parsed.blocks.len(), 2);

    let read_all = |reader: &mut ArchiveReader<Cursor<&Vec<u8>>>| {
        reader.for_each_entries(|_, rd| {
            std::io::copy(rd, &mut std::io::sink())?;
            Ok(true)
        })
    };
    let password = Password::empty();

    // No map at all.
    let mut blank = parsed.clone();
    blank.stream_map = sevenz_turbo::StreamMap::default();
    let mut reader =
        ArchiveReader::from_archive(blank.clone(), Cursor::new(&bytes), password.clone());
    assert!(read_all(&mut reader).is_err());
    for block in 0..3 {
        let mut source = Cursor::new(&bytes);
        let decoder = sevenz_turbo::BlockDecoder::new(1, block, &blank, &password, &mut source);
        assert!(decoder.entries().is_empty());
        let result =
            decoder.for_each_entries(&mut |_: &ArchiveEntry, _: &mut dyn std::io::Read| Ok(true));
        assert!(result.is_err(), "block {block}");
    }

    // File spans that run backwards, past the files, or into another block.
    for firsts in [vec![1, 0], vec![5, 9], vec![usize::MAX, 0], vec![2, 2]] {
        let mut skewed = parsed.clone();
        skewed.stream_map.block_first_file_index = firsts.clone();
        for block in 0..2 {
            let mut source = Cursor::new(&bytes);
            let decoder =
                sevenz_turbo::BlockDecoder::new(1, block, &skewed, &password, &mut source);
            assert!(decoder.entries().len() <= skewed.files.len(), "{firsts:?}");
            let _ =
                decoder.for_each_entries(&mut |_: &ArchiveEntry, rd: &mut dyn std::io::Read| {
                    std::io::copy(rd, &mut std::io::sink())?;
                    Ok(true)
                });
        }
        let mut reader = ArchiveReader::from_archive(skewed, Cursor::new(&bytes), password.clone());
        let _ = read_all(&mut reader);
    }

    // A file mapped to a block the archive does not have.
    let mut stray = parsed.clone();
    stray.stream_map.file_block_index[0] = Some(7);
    let mut reader = ArchiveReader::from_archive(stray, Cursor::new(&bytes), password.clone());
    assert!(read_all(&mut reader).is_err());

    // The map as parsed still decodes.
    let mut reader = ArchiveReader::from_archive(parsed, Cursor::new(&bytes), password);
    read_all(&mut reader).unwrap();
}

/// An empty next header is an empty archive only where an empty archive puts
/// it, right after the start header: 7-Zip requires `nextHeaderOffset == 0`
/// (and a zero CRC, which crc32 of no bytes already is). Anywhere else there
/// are packed bytes no header describes.
#[test]
fn an_empty_header_must_sit_at_offset_zero() {
    let empty = raw_7z_exact(&[]);
    let reader = ArchiveReader::new(Cursor::new(empty), Password::empty())
        .expect("an empty archive still opens");
    assert!(reader.archive().files.is_empty());

    let displaced = raw_7z_with_packed(&[0u8; 4], &[]);
    let error = open_err(&displaced).expect_err("an empty header after packed bytes is corrupt");
    assert!(error.contains("non-zero offset"), "{error}");
}

/// A COPY folder of two sub-streams, the first of them zero bytes long with
/// the CRC `empty_crc`, and two files over them.
fn archive_with_zero_length_substream(empty_crc: u32) -> Vec<u8> {
    let data = b"payload";
    let mut h = vec![K_HEADER, K_MAIN_STREAMS_INFO];
    h.extend(pack_info(&[data.len() as u64]));
    h.extend(copy_unpack_info(&[data.len() as u64], None));
    h.extend_from_slice(&[K_SUB_STREAMS_INFO, K_NUM_UNPACK_STREAM, 2, K_SIZE, 0]);
    h.extend_from_slice(&[K_CRC, 1]);
    h.extend_from_slice(&empty_crc.to_le_bytes());
    h.extend_from_slice(&crc32(data).to_le_bytes());
    h.push(K_END); // sub-streams info
    h.push(K_END); // streams info
    h.push(K_FILES_INFO);
    write_number(&mut h, 2);
    h.extend(names_property(&["empty", "data"]));
    h.extend_from_slice(&[K_END, K_END]);
    raw_7z_with_packed(data, &h)
}

/// 7-Zip checks a zero-length file's CRC too, against crc32 of no bytes, which
/// is zero; a non-zero one is a checksum failure, located in the block, unless
/// verification is off.
#[test]
fn a_zero_length_file_with_a_non_zero_crc_fails_verification() {
    let extract = |bytes: &[u8], verify: bool| {
        let mut reader = ArchiveReader::new(Cursor::new(bytes.to_vec()), Password::empty())?;
        reader.set_verify_checksums(verify);
        let mut out = Vec::new();
        reader
            .for_each_entries(|_, rd| {
                rd.read_to_end(&mut out)?;
                Ok(true)
            })
            .map(|()| out)
    };

    let good = archive_with_zero_length_substream(0);
    assert_eq!(extract(&good, true).unwrap(), b"payload");

    let bad = archive_with_zero_length_substream(0xDEAD_BEEF);
    match extract(&bad, true) {
        Err(Error::BlockDecode {
            block_index: 0,
            kind: sevenz_turbo::BlockErrorKind::ChecksumMismatch,
            ..
        }) => {}
        other => panic!("expected a located checksum mismatch, got {other:?}"),
    }
    assert_eq!(extract(&bad, false).unwrap(), b"payload");
}

// Published advisories against other 7z readers, each as a crafted archive.
// Every one must open or fail with an error: never panic, loop or escape.

const K_EMPTY_STREAM: u8 = 0x0E;
const K_EMPTY_FILE: u8 = 0x0F;
const K_ENCODED_HEADER: u8 = 0x17;

/// Opens and, when that succeeds, extracts every entry to a sink.
fn open_and_drain(bytes: &[u8]) -> Result<(), String> {
    decode_err(bytes)
}

/// CVE-2024-11612 (7-Zip's CopyCoder looped forever): a COPY coder that
/// declares more output than its packed stream holds must end with an error.
#[test]
fn a_copy_coder_declaring_more_than_its_pack_stream_ends() {
    for (packed, unpacked) in [
        (&b"abc"[..], 10u64),
        (&b""[..], 1),
        (&b"abc"[..], u64::from(u32::MAX) + 7),
    ] {
        let mut h = vec![K_HEADER, K_MAIN_STREAMS_INFO];
        h.extend(pack_info(&[packed.len() as u64]));
        h.extend(copy_unpack_info(&[unpacked], None));
        h.push(K_END);
        h.push(K_FILES_INFO);
        write_number(&mut h, 1);
        h.extend(names_property(&["file"]));
        h.extend_from_slice(&[K_END, K_END]);
        assert!(
            open_and_drain(&raw_7z_with_packed(packed, &h)).is_err(),
            "{} packed bytes declared as {unpacked}",
            packed.len()
        );
    }
}

/// CVE-2016-9296 (p7zip dereferenced the absent PackPositions): an encoded
/// header whose streams info has no pack info.
#[test]
fn an_encoded_header_without_pack_info_is_rejected() {
    let mut nh = vec![K_ENCODED_HEADER];
    nh.extend(copy_unpack_info(&[4], None));
    nh.push(K_END);
    assert!(open_err(&raw_7z_exact(&nh)).is_err());
    // And with an empty pack info: no pack streams for the folder to read.
    let mut nh = vec![K_ENCODED_HEADER];
    nh.extend(pack_info(&[]));
    nh.extend(copy_unpack_info(&[4], None));
    nh.push(K_END);
    assert!(open_err(&raw_7z_exact(&nh)).is_err());
}

/// CVE-2015-8922 (libarchive dereferenced a folder with no streams): a coder
/// declaring zero input or zero output streams.
#[test]
fn a_coder_with_no_streams_is_rejected() {
    for (inputs, outputs) in [(0u8, 1u8), (1, 0), (0, 0)] {
        let mut h = vec![K_HEADER, K_MAIN_STREAMS_INFO];
        h.extend(pack_info(&[4]));
        h.extend_from_slice(&[K_UNPACK_INFO, K_FOLDER, 1, 0]);
        h.extend_from_slice(&[1, 0x11, 0x00, inputs, outputs]); // one complex COPY coder
        h.push(K_CODERS_UNPACK_SIZE);
        h.extend(std::iter::repeat_n(4, usize::from(outputs.max(1))));
        h.push(K_END);
        h.push(K_END);
        h.push(K_FILES_INFO);
        write_number(&mut h, 1);
        h.extend(names_property(&["file"]));
        h.extend_from_slice(&[K_END, K_END]);
        assert!(
            open_and_drain(&raw_7z_with_packed(b"data", &h)).is_err(),
            "{inputs} in, {outputs} out"
        );
    }
}

/// CVE-2016-8689 (libarchive read out of bounds on repeated kEmptyStream):
/// a second kEmptyStream after kEmptyFile, with a different number of empty
/// streams than the first.
#[test]
fn repeated_empty_stream_properties_do_not_panic() {
    for second in [0b1100_0000u8, 0b0000_0000, 0b1110_0000] {
        let mut h = vec![K_HEADER, K_MAIN_STREAMS_INFO];
        h.extend(pack_info(&[4]));
        h.extend(copy_unpack_info(&[4], None));
        h.push(K_END);
        h.push(K_FILES_INFO);
        write_number(&mut h, 3);
        h.extend_from_slice(&[K_EMPTY_STREAM, 1, 0b0110_0000]);
        h.extend_from_slice(&[K_EMPTY_FILE, 1, 0b1000_0000]);
        h.extend_from_slice(&[K_EMPTY_STREAM, 1, second]);
        h.extend(names_property(&["a", "b", "c"]));
        h.extend_from_slice(&[K_END, K_END]);
        let _ = open_and_drain(&raw_7z_with_packed(b"data", &h));
    }
}

/// CVE-2019-1000019 and CVE-2016-4300 (libarchive read past a short header
/// and overflowed on large counts): every prefix of a real header, and every
/// single-byte change to it, opens or fails without panicking.
#[test]
fn every_cut_and_flipped_header_byte_is_survived() {
    let mut h = vec![K_HEADER, K_MAIN_STREAMS_INFO];
    h.extend(pack_info(&[4, 4]));
    h.extend(copy_unpack_info(&[4, 4], None));
    h.extend_from_slice(&[K_SUB_STREAMS_INFO, K_NUM_UNPACK_STREAM, 1, 1, K_END]);
    h.push(K_END);
    h.push(K_FILES_INFO);
    write_number(&mut h, 3);
    h.extend_from_slice(&[K_EMPTY_STREAM, 1, 0b0010_0000]);
    h.extend_from_slice(&[K_EMPTY_FILE, 1, 0b1000_0000]);
    h.extend(names_property(&["one", "two", "three"]));
    h.extend_from_slice(&[K_END, K_END]);
    open_and_drain(&raw_7z_with_packed(b"aaaabbbb", &h)).expect("the base archive is valid");
    for cut in 0..h.len() {
        let _ = open_and_drain(&raw_7z_with_packed(b"aaaabbbb", &h[..cut]));
    }
    for index in 0..h.len() {
        for value in [0x00, 0x01, 0x7F, 0x80, 0xFF] {
            let mut flipped = h.clone();
            flipped[index] = value;
            let _ = open_and_drain(&raw_7z_with_packed(b"aaaabbbb", &flipped));
        }
    }
}

/// CVE-2025-11001 and CVE-2025-11002 (7-Zip wrote outside the destination
/// through a drive path): a drive later in a name is as unsafe as one at its
/// start, because a Windows path component with a drive replaces the path
/// it is pushed onto.
#[test]
fn a_drive_anywhere_in_a_name_is_unsafe() {
    for name in ["a/C:/x", "a\\C:\\x", "a/c:x", "a/\\\\?\\C:\\x", "dir/D:"] {
        let entry = ArchiveEntry::new_file(name);
        assert_eq!(
            entry.unsafe_path_reason(),
            Some("the name names a drive"),
            "{name}"
        );
        let dir = tempdir().unwrap();
        assert!(
            decompress(Cursor::new(archive_with_entry_name(name)), dir.path()).is_err(),
            "{name}"
        );
    }
    assert!(!ArchiveEntry::new_file("C/x").is_unsafe_path());
    for name in ["a/12:30", "a/ab:c", "a/:b"] {
        // These are not drives, but Windows also reserves stream separators.
        assert_eq!(
            ArchiveEntry::new_file(name).is_unsafe_path(),
            cfg!(any(windows, target_arch = "wasm32")),
            "{name}"
        );
    }
}

/// CVE-2026-14966 (a symlink stored with DOS attributes below the Unix mode,
/// as legacy p7zip writes it, passed a symlink guard): it is still a symlink.
#[test]
fn a_symlink_with_dos_attributes_below_its_mode_is_surfaced() {
    let mut entry = ArchiveEntry::new_file("link");
    entry.has_windows_attributes = true;
    // FILE_ATTRIBUTE_ARCHIVE and the Unix extension bit, mode 0o120777 above.
    entry.windows_attributes = 0x8000 | 0x20 | (0o120777u32 << 16);
    assert!(entry.is_symlink());
}

/// CVE-2026-61725 (sevenz-rust2 before 0.21.1), CVE-2022-44900 (py7zr):
/// the convenience extractors join names onto the destination unchecked.
#[test]
fn the_convenience_extractors_refuse_traversal() {
    for name in [
        "../escape",
        "a/../../escape",
        "/abs",
        "\\abs",
        "a\\..\\..\\escape",
    ] {
        let dir = tempdir().unwrap();
        let target = dir.path().join("inner");
        assert!(
            decompress(Cursor::new(archive_with_entry_name(name)), &target).is_err(),
            "{name}"
        );
        assert!(!dir.path().join("escape").exists(), "{name}");
    }
}

/// Refuses every window and counts the asks, so a test can show the
/// allocator was never reached.
struct CountingAllocator(std::sync::atomic::AtomicUsize);

impl sevenz_turbo::WindowAllocator for CountingAllocator {
    fn allocate(&self, _: usize) -> std::io::Result<Box<dyn sevenz_turbo::WindowMemory>> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(std::io::ErrorKind::OutOfMemory.into())
    }
}

/// A one-block archive whose block is one LZMA2 coder of `dict_prop`,
/// declaring `unpack_size` bytes of output over a single packed byte, the
/// LZMA2 end marker.
fn one_lzma2_block(dict_prop: u8, unpack_size: u64) -> Vec<u8> {
    let mut nh = vec![
        K_HEADER,
        K_MAIN_STREAMS_INFO,
        K_PACK_INFO,
        0x00, // pack_pos
        0x01, // num_pack_streams
        K_SIZE,
        0x01, // pack_sizes[0] = 1
        K_END,
        K_UNPACK_INFO,
        K_FOLDER,
        0x01, // num_blocks
        0x00, // external
        0x01, // num_coders
        0x21, // coder flags: id_size=1, simple, has_attributes
        0x21, // coder id = LZMA2
        0x01, // properties_size
        dict_prop,
        K_CODERS_UNPACK_SIZE,
    ];
    write_number(&mut nh, unpack_size);
    nh.extend_from_slice(&[
        K_END,
        K_SUB_STREAMS_INFO,
        K_END,
        K_END, // streams_info end
        K_FILES_INFO,
        0x01, // num_files = 1
        K_END,
        K_END, // header end
    ]);
    raw_7z_with_packed(&[0x00], &nh)
}

/// A few dozen bytes declaring an LZMA2 coder with the 4 GiB dictionary and
/// eight gibibytes of output, so the dictionary is not clamped: without a
/// ceiling, a caller's window allocator would be asked for 4 GiB of disk.
/// `max_lent_window_bytes` refuses it as a limit before the allocator is
/// asked; the default ceiling, which admits 4 GiB, asks once and reports the
/// allocator's refusal. A 32-bit target cannot be asked for that window.
#[test]
fn a_huge_declared_window_is_refused_before_the_allocator_is_asked() {
    let bytes = one_lzma2_block(40, 8 << 30);

    let decode = |limits: ArchiveLimits| -> Error {
        let mut reader =
            ArchiveReader::with_limits(Cursor::new(bytes.clone()), Password::empty(), limits)
                .unwrap();
        reader
            .for_each_entries(&mut |_e: &ArchiveEntry, rd: &mut dyn std::io::Read| {
                std::io::copy(rd, &mut std::io::sink())?;
                Ok(true)
            })
            .unwrap_err()
    };

    let allocator = std::sync::Arc::new(CountingAllocator(Default::default()));
    let lending = ArchiveLimits::default().with_window_allocator(allocator.clone(), 1 << 20);
    let error = decode(ArchiveLimits {
        max_lent_window_bytes: 1 << 30,
        ..lending.clone()
    });
    let window = lzma_turbo::Lzma2Decoder::window_len(40).unwrap() as u64;
    assert!(
        matches!(
            error,
            Error::LimitExceeded {
                what: Limit::LentWindowBytes,
                limit: 0x4000_0000,
                requested,
            } if requested == window
        ),
        "{error:?}"
    );
    assert_eq!(allocator.0.load(std::sync::atomic::Ordering::SeqCst), 0);
    if usize::BITS < 64 {
        return;
    }

    let error = decode(lending);
    assert!(
        matches!(
            error,
            Error::WindowAllocatorFailed {
                bytes: 0x1_0000_0000,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(allocator.0.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// A 768 MiB LZMA2 dictionary on one thread is decided by `ArchiveLimits`
/// alone. `lzma-turbo`'s own 512 MiB default is not applied: unlimited, the
/// block gets past the dictionary and fails on its cut-short stream; under a
/// 512 MiB `memory_limit_bytes`, sevenz-turbo's own limit refuses it; lent,
/// the allocator is asked for the whole dictionary. Unlimited, a 32-bit
/// target is not asked to hold the dictionary in RAM.
#[test]
fn an_lzma2_dictionary_over_512_mib_is_sevenz_turbos_to_refuse() {
    // Property 35: 3 << 28 bytes. 1 GiB of output keeps it unclamped.
    let bytes = one_lzma2_block(35, 1 << 30);
    let decode = |limits: ArchiveLimits| -> Error {
        let mut reader =
            match ArchiveReader::with_limits(Cursor::new(bytes.clone()), Password::empty(), limits)
            {
                Ok(reader) => reader,
                Err(error) => return error,
            };
        reader.set_threads(1);
        reader
            .for_each_entries(&mut |_e: &ArchiveEntry, rd: &mut dyn std::io::Read| {
                std::io::copy(rd, &mut std::io::sink())?;
                Ok(true)
            })
            .unwrap_err()
    };
    let is_memory_limit = |error: &Error| {
        let mut current = Some(error as &dyn std::error::Error);
        while let Some(error) = current {
            if error.to_string().contains("limit") {
                return true;
            }
            current = error.source();
        }
        false
    };

    if usize::BITS == 64 {
        let error = decode(ArchiveLimits::default());
        assert!(
            !is_memory_limit(&error),
            "refused by a memory limit: {:?}",
            error.limit_hit()
        );
        assert!(error.io_error().is_some());
    }

    let error = decode(ArchiveLimits::memory(512 << 20));
    assert_eq!(error.limit_hit(), Some(Limit::MemoryBytes), "{error:?}");

    let allocator = std::sync::Arc::new(CountingAllocator(Default::default()));
    let error = decode(ArchiveLimits::default().with_window_allocator(allocator.clone(), 1 << 20));
    assert!(
        matches!(
            error,
            Error::WindowAllocatorFailed {
                bytes: 0x3000_0000,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(allocator.0.load(std::sync::atomic::Ordering::SeqCst), 1);
}

// A coder chain is admitted as a whole, the coders no property sizes included.

/// A pack info and an unpack info whose one block chains the coder `id`
/// `coders` times, with no properties, every stream `len` bytes long.
fn chained_streams_info(id: &[u8], coders: usize, len: u64) -> Vec<u8> {
    let mut info = pack_info(&[len]);
    info.extend_from_slice(&[K_UNPACK_INFO, K_FOLDER, 1, 0]);
    write_number(&mut info, coders as u64);
    for _ in 0..coders {
        info.push(id.len() as u8);
        info.extend_from_slice(id);
    }
    for k in 1..coders as u64 {
        write_number(&mut info, k);
        write_number(&mut info, k - 1);
    }
    info.push(K_CODERS_UNPACK_SIZE);
    for _ in 0..coders {
        write_number(&mut info, len);
    }
    info.push(K_END);
    info
}

const ID_BCJ_X86: &[u8] = &[3, 3, 1, 3];

/// An encoded header's filters and fixed-size codecs count against the memory
/// limit, before any of them is built.
#[test]
fn a_header_coder_of_fixed_size_over_the_memory_limit_is_refused() {
    let plain = [K_HEADER, K_END];
    let header_of = |id: &[u8]| {
        let mut nh = vec![K_ENCODED_HEADER];
        nh.extend(chained_streams_info(id, 1, plain.len() as u64));
        nh.push(K_END);
        raw_7z_with_packed(&plain, &nh)
    };
    for (id, limit, needs_kb) in [
        (ID_BCJ_X86, 4 << 10, 1 << 10),
        (&[4, 2, 2][..], 128 << 10, 8 << 10),          // BZip2
        (&[4, 0xF7, 0x11, 2][..], 16 * MIB, 32 << 10), // Brotli
    ] {
        match read_header_with_memory_limit(&header_of(id), limit) {
            Err(Error::MaxMemLimited { max_kb, actaul_kb }) => {
                assert_eq!(
                    (max_kb as u64, actaul_kb),
                    (limit >> 10, needs_kb),
                    "{id:x?}"
                );
            }
            other => panic!("{id:x?} under {limit} bytes: {other:?}"),
        }
    }
    read_header_with_memory_limit(&header_of(ID_BCJ_X86), MIB).expect("the filter fits");
}

/// So do a block's, for the decoders that take limits of their own.
#[test]
fn block_filters_over_the_memory_limit_together_are_refused() {
    use std::sync::Arc;

    let plain = b"no branch opcodes here";
    let mut nh = vec![K_HEADER, K_MAIN_STREAMS_INFO];
    nh.extend(chained_streams_info(ID_BCJ_X86, 8, plain.len() as u64));
    nh.extend_from_slice(&[K_SUB_STREAMS_INFO, K_END, K_END, K_FILES_INFO, 1]);
    nh.extend(names_property(&["file"]));
    nh.extend_from_slice(&[K_END, K_END]);
    let bytes = raw_7z_with_packed(plain, &nh);
    let archive = Arc::new(
        sevenz_turbo::Archive::read(&mut Cursor::new(bytes.as_slice()), &Password::empty())
            .unwrap(),
    );
    let password = Arc::new(Password::empty());

    let sequential = |limit: u64| {
        let mut out = Vec::new();
        sevenz_turbo::BlockDecoder::with_limits(
            1,
            0,
            &archive,
            &password,
            &mut Cursor::new(bytes.as_slice()),
            ArchiveLimits::memory(limit),
        )
        .for_each_entries(&mut |_e: &ArchiveEntry, rd: &mut dyn std::io::Read| {
            rd.read_to_end(&mut out)?;
            Ok(true)
        })
        .map(|_| out)
    };
    let positional = |limit: u64| {
        let mut out = Vec::new();
        sevenz_turbo::PositionalBlockDecoder::with_limits(
            archive.clone(),
            password.clone(),
            Arc::new(bytes.clone()),
            0,
            ArchiveLimits::memory(limit),
        )?
        .for_each_entries(&mut |_e: &ArchiveEntry, rd: &mut dyn std::io::Read| {
            rd.read_to_end(&mut out)?;
            Ok(true)
        })
        .map(|_| out)
    };

    // Eight filters and the pack stream's buffer.
    for decode in [
        &sequential as &dyn Fn(u64) -> Result<Vec<u8>, Error>,
        &positional,
    ] {
        assert_eq!(decode(9 * MIB).unwrap(), plain);
        for limit in [128 << 10, 2 * MIB, 8 * MIB] {
            match decode(limit) {
                Err(Error::BlockDecode { ref cause, .. })
                    if matches!(**cause, Error::MaxMemLimited { .. }) => {}
                other => panic!("under {limit} bytes: {other:?}"),
            }
        }
    }
}

/// A block of several sub-streams gives the size of each but the last.
/// 7-Zip refuses a header without them; these used to open, and the sizes
/// that were missing overflowed the sum of the block's files.
#[test]
fn several_substreams_without_their_sizes_are_rejected() {
    for (sizes, counts, files) in [
        (&[u64::MAX, 1][..], &[2u8, 1][..], &["a", "b", "c"][..]),
        (&[2, 1], &[2, 1], &["a", "b", "c"]),
        (&[2], &[3], &["a", "b", "c"]),
    ] {
        let packed = vec![b'x'; sizes.len()];
        let mut h = vec![K_HEADER, K_MAIN_STREAMS_INFO];
        h.extend(pack_info(&vec![1; sizes.len()]));
        h.extend(copy_unpack_info(sizes, None));
        h.extend_from_slice(&[K_SUB_STREAMS_INFO, K_NUM_UNPACK_STREAM]);
        h.extend_from_slice(counts);
        h.extend_from_slice(&[K_END, K_END, K_FILES_INFO]);
        write_number(&mut h, files.len() as u64);
        h.extend(names_property(files));
        h.extend_from_slice(&[K_END, K_END]);
        let error = open_err(&raw_7z_with_packed(&packed, &h)).expect_err("sizes are missing");
        assert!(error.contains("no sub-stream sizes"), "{error}");
    }
}

// The search for a lost end header spends one budget over all its candidates.

/// Opens `packed` and then `tail` behind a zeroed start header.
fn recover(packed: &[u8], tail: &[u8]) -> Error {
    let mut bytes = raw_7z_with_packed(packed, tail);
    bytes[8..32].fill(0);
    sevenz_turbo::Archive::read(&mut Cursor::new(bytes), &Password::empty())
        .map(|_| ())
        .expect_err("no candidate holds an entry")
}

/// Asserts the budget ran out, and was overrun by no more than `candidate`.
fn assert_recovery_work(error: Error, candidate: u64) {
    match error {
        Error::LimitExceeded {
            what: Limit::RecoveryWork,
            limit,
            requested,
        } => assert!(
            requested > limit && requested <= limit + candidate,
            "{requested} of {limit}, at most {candidate} at a time"
        ),
        other => panic!("expected the recovery budget, got {other:?}"),
    }
}

/// Plain candidates that each parse every one after them.
#[test]
fn nested_plain_recovery_candidates_share_one_budget() {
    // Header, archive properties, then properties of no bytes and of two.
    let tail = |count: usize| {
        let mut tail = [1, 2, 1, 0].repeat(count);
        tail.extend_from_slice(&[0, 0]);
        tail
    };
    let many = tail(16 << 10);
    // At most the header and as much again in tables.
    assert_recovery_work(recover(&[], &many), 2 * many.len() as u64);
    // A few of them are passed over as before.
    let error = recover(&[], &tail(16));
    assert_eq!(error.limit_hit(), None, "{error:?}");
}

/// Encoded candidates that each decode the same packed stream.
#[test]
fn encoded_recovery_candidates_share_one_budget() {
    // An empty header, padded: every candidate decodes all of it.
    const SIZE: u64 = 256 << 10;
    let mut packed = Vec::new();
    for chunk in 0..SIZE >> 16 {
        let mut data = vec![0; 1 << 16];
        if chunk == 0 {
            data[0] = K_HEADER;
        }
        let stored = lzma2_stored(&data);
        packed.extend_from_slice(&stored[..stored.len() - 1]);
    }
    packed.push(0);

    // Every number in its longest form, so that no byte inside a candidate
    // begins another that fails to parse, which would end the search.
    let number = |value: u64| {
        let mut out = vec![0xFF];
        out.extend_from_slice(&value.to_le_bytes());
        out
    };
    let candidate = [
        vec![K_ENCODED_HEADER, K_PACK_INFO, 0],
        number(1),
        vec![K_SIZE],
        number(packed.len() as u64),
        vec![K_END, K_UNPACK_INFO, K_FOLDER],
        number(1),
        vec![0],
        number(1),
        vec![0x21, ID_LZMA2],
        number(1),
        vec![0, K_CODERS_UNPACK_SIZE],
        number(SIZE),
        vec![K_END, K_END],
    ]
    .concat();
    let error = recover(&packed, &candidate.repeat(200));
    // The packed stream, the coder's output and the buffer that takes it, and
    // the descriptor and its tables.
    assert_recovery_work(error, packed.len() as u64 + 2 * SIZE + 4096);
    let error = recover(&packed, &candidate.repeat(2));
    assert_eq!(error.limit_hit(), None, "{error:?}");
}
