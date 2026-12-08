//! [`ArchiveWriter::set_store_header`]: the end header written stored.

use std::io::Cursor;

use super::*;
use crate::{ArchiveReader, Password};

const NAMES: [&str; 3] = ["one.bin", "two.bin", "three.bin"];
const SIZES: [usize; 3] = [10, 300, 4097];

fn contents(fill: u8) -> Vec<Vec<u8>> {
    SIZES
        .iter()
        .enumerate()
        .map(|(n, &len)| {
            (0..len)
                .map(|i| (i as u8).wrapping_mul(fill).wrapping_add(n as u8))
                .collect()
        })
        .collect()
}

fn write(data: &[Vec<u8>], methods: Vec<EncoderConfiguration>, store: bool) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_content_methods(methods);
    writer.set_store_header(store);
    writer.set_aes_iv_seed(Some([3; 32]));
    for (name, bytes) in NAMES.iter().zip(data) {
        let mut entry = ArchiveEntry::new_file(name);
        entry.size = bytes.len() as u64;
        writer
            .push_archive_entry(entry, Some(Cursor::new(bytes.clone())))
            .unwrap();
    }
    writer
        .push_archive_entry::<&[u8]>(ArchiveEntry::new_directory("dir"), None)
        .unwrap();
    writer.finish().unwrap().into_inner()
}

/// The end header's offset and size, from the signature header.
fn end_header(bytes: &[u8]) -> (usize, usize) {
    let offset = u64::from_le_bytes(bytes[12..20].try_into().unwrap()) as usize;
    let size = u64::from_le_bytes(bytes[20..28].try_into().unwrap()) as usize;
    (SIGNATURE_HEADER_SIZE as usize + offset, size)
}

fn assert_opens(bytes: &[u8], data: &[Vec<u8>], password: Password) {
    let mut reader = ArchiveReader::new(Cursor::new(bytes.to_vec()), password).unwrap();
    for (name, expected) in NAMES.iter().zip(data) {
        assert_eq!(&reader.read_file(name).unwrap(), expected, "{name}");
    }
}

fn copy() -> Vec<EncoderConfiguration> {
    vec![EncoderConfiguration::new(EncoderMethod::COPY)]
}

#[test]
fn a_stored_header_is_the_plain_header_and_opens() {
    let data = contents(7);
    let bytes = write(&data, copy(), true);
    let (offset, size) = end_header(&bytes);
    assert_eq!(offset + size, bytes.len());
    assert_eq!(bytes[offset], K_HEADER);
    assert_opens(&bytes, &data, Password::empty());
}

#[test]
fn a_stored_header_has_one_size_whatever_the_files_hold() {
    let one = write(&contents(7), copy(), true);
    let two = write(&contents(131), copy(), true);
    assert_ne!(one, two);
    assert_eq!(one.len(), two.len());
    assert_eq!(end_header(&one), end_header(&two));
}

#[test]
fn without_the_option_the_header_is_still_compressed_when_that_is_smaller() {
    let data = contents(7);
    let plain = write(&data, copy(), false);
    let stored = write(&data, copy(), true);
    let (plain_at, plain_size) = end_header(&plain);
    let (_, stored_size) = end_header(&stored);
    assert_eq!(plain[plain_at], K_ENCODED_HEADER);
    assert!(plain_size < stored_size);
    assert_opens(&plain, &data, Password::empty());
}

#[cfg(feature = "aes256")]
mod encrypted {
    use super::*;
    use crate::encoder_options::AesEncoderOptions;

    const PASSWORD: &str = "stored-header-fixture";

    fn methods() -> Vec<EncoderConfiguration> {
        let mut aes = AesEncoderOptions::new(Password::new(PASSWORD)).with_num_cycles_power(4);
        aes.salt = [9; 16];
        vec![
            EncoderConfiguration::from(aes),
            EncoderConfiguration::new(EncoderMethod::COPY),
        ]
    }

    #[test]
    fn a_stored_header_is_still_encrypted_and_opens_with_the_password() {
        let data = contents(7);
        let bytes = write(&data, methods(), true);
        let (offset, size) = end_header(&bytes);
        assert_eq!(offset + size, bytes.len());
        assert_eq!(bytes[offset], K_ENCODED_HEADER);
        for name in NAMES.iter().chain(&["dir"]) {
            let utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert!(!bytes.windows(utf16.len()).any(|w| w == utf16), "{name}");
        }
        assert_opens(&bytes, &data, Password::new(PASSWORD));
        assert!(ArchiveReader::new(Cursor::new(bytes), Password::new("wrong")).is_err());
    }

    #[test]
    fn an_encrypted_stored_header_has_one_size_whatever_the_files_hold() {
        let one = write(&contents(7), methods(), true);
        let two = write(&contents(131), methods(), true);
        assert_ne!(one, two);
        assert_eq!(one.len(), two.len());
        assert_eq!(end_header(&one), end_header(&two));
    }
}
