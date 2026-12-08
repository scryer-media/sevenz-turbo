//! An encoded header may hold its CRC in the SubStreamsInfo and none in its block. The reader
//! checks that CRC too: it is the only thing that tells a wrong password from a right one when the
//! wrongly decrypted header still decodes, and it detects a damaged compressed header.
//! Fixtures and cases from sevenz-rust2 #172.

use std::io::Cursor;

use sevenz_turbo::{Archive, ArchiveReader, Error, Password};

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// The range of the archive's next header.
fn next_header_range(bytes: &[u8]) -> std::ops::Range<usize> {
    let offset = u64::from_le_bytes(bytes[12..20].try_into().unwrap()) as usize;
    let size = u64::from_le_bytes(bytes[20..28].try_into().unwrap()) as usize;
    32 + offset..32 + offset + size
}

/// Flips one bit at `index`, then rewrites the next header CRC and the start header CRC so only
/// the changed byte is wrong.
fn flip_bit_in_next_header(bytes: &mut [u8], index: usize) {
    let next_header = next_header_range(bytes);
    bytes[index] ^= 0x01;
    let next_header_crc = crc32(&bytes[next_header]);
    bytes[28..32].copy_from_slice(&next_header_crc.to_le_bytes());
    let start_header_crc = crc32(&bytes[12..32]);
    bytes[8..12].copy_from_slice(&start_header_crc.to_le_bytes());
}

#[test]
fn compressed_header_with_a_wrong_crc_in_the_sub_streams_info_is_rejected() {
    let mut bytes = std::fs::read("tests/resources/header_crc_in_sub_streams.7z").unwrap();
    Archive::read(&mut Cursor::new(bytes.as_slice()), &Password::empty()).unwrap();

    // The encoded header ends: UnpackInfo end, kSubStreamsInfo, kCRC, all-defined, the header
    // CRC, SubStreamsInfo end, StreamsInfo end.
    let next_header = next_header_range(&bytes);
    assert_eq!(bytes[next_header.start], 0x17, "the header must be encoded");
    assert_eq!(
        bytes[next_header.end - 10..next_header.end - 6],
        [0x00, 0x08, 0x0A, 0x01]
    );
    assert_eq!(bytes[next_header.end - 2..next_header.end], [0x00, 0x00]);

    flip_bit_in_next_header(&mut bytes, next_header.end - 6);
    let error = Archive::read(&mut Cursor::new(bytes.as_slice()), &Password::empty())
        .expect_err("a header whose stored CRC is wrong must not be accepted");
    let text = format!("{error:?}");
    assert!(
        text.contains("ChecksumVerificationFailed"),
        "expected a checksum error, got {text}"
    );
}

#[cfg(feature = "aes256")]
#[test]
fn wrong_password_with_the_header_crc_in_the_sub_streams_info() {
    // The wrong password "wrong" decrypts this header to bytes that LZMA decodes to the declared
    // size without an error. Only the header CRC tells.
    let path = "tests/resources/header_crc_in_sub_streams_encrypted.bin";
    match ArchiveReader::open(path, Password::from("wrong")) {
        Err(Error::MaybeBadPassword(_)) => {}
        other => panic!("expected MaybeBadPassword, got {:?}", other.err()),
    }

    let mut reader = ArchiveReader::open(path, "s3cr3t".into()).unwrap();
    assert_eq!(reader.read_file("otelcol").unwrap(), b"the-program");
}
