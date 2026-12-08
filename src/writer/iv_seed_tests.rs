//! [`ArchiveWriter::set_aes_iv_seed`]: seeded IVs make a write repeatable.

use std::io::Cursor;

use super::*;
use crate::{Archive, ArchiveReader, Password, encoder_options::AesEncoderOptions};

const PASSWORD: &str = "seeded-iv-fixture";
const SALT: [u8; 16] = [0x5A; 16];
const SEED: [u8; 32] = [0x11; 32];
const OTHER_SEED: [u8; 32] = [0x22; 32];

/// Names and contents, with a directory and an empty file among them.
fn inputs() -> Vec<(String, Option<Vec<u8>>)> {
    vec![
        (
            "a.bin".into(),
            Some((0..700u32).map(|i| (i * 7) as u8).collect()),
        ),
        ("dir".into(), None),
        ("empty.txt".into(), Some(Vec::new())),
        ("b.bin".into(), Some(vec![0x42; 33])),
        (
            "c.bin".into(),
            Some((0..5000u32).map(|i| (i ^ (i >> 3)) as u8).collect()),
        ),
    ]
}

fn entry(name: &str, data: &Option<Vec<u8>>) -> ArchiveEntry {
    match data {
        None => ArchiveEntry::new_directory(name),
        Some(bytes) => {
            let mut entry = ArchiveEntry::new_file(name);
            entry.size = bytes.len() as u64;
            entry
        }
    }
}

fn methods(salt: [u8; 16]) -> Vec<EncoderConfiguration> {
    let mut aes = AesEncoderOptions::new(Password::new(PASSWORD)).with_num_cycles_power(4);
    aes.salt = salt;
    vec![
        EncoderConfiguration::from(aes),
        EncoderConfiguration::new(EncoderMethod::COPY),
    ]
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Route {
    Solid,
    /// `push_archive_entry`, one entry at a time.
    Serial,
    /// `push_archive_entries_non_solid` on worker threads.
    Threaded,
}

fn write(seed: Option<[u8; 32]>, route: Route, encrypt_header: bool) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_content_methods(methods(SALT));
    writer.set_encrypt_header(encrypt_header);
    writer.set_aes_iv_seed(seed);
    let inputs = inputs();
    match route {
        Route::Solid => {
            let entries: Vec<_> = inputs.iter().map(|(n, d)| entry(n, d)).collect();
            let readers: Vec<SourceReader<Cursor<Vec<u8>>>> = inputs
                .iter()
                .map(|(_, d)| SourceReader::new(Cursor::new(d.clone().unwrap_or_default())))
                .collect();
            writer.push_archive_entries(entries, readers).unwrap();
        }
        Route::Serial => {
            for (name, data) in &inputs {
                let reader = data.clone().map(Cursor::new);
                writer
                    .push_archive_entry(entry(name, data), reader)
                    .unwrap();
            }
        }
        Route::Threaded => {
            let entries: Vec<_> = inputs.iter().map(|(n, d)| entry(n, d)).collect();
            writer
                .push_archive_entries_non_solid(
                    entries,
                    |index, _| Ok(inputs[index].1.clone().map(Cursor::new)),
                    4,
                )
                .unwrap();
        }
    }
    writer.finish().unwrap().into_inner()
}

fn derived(seed: [u8; 32], domain: u8, index: u64) -> [u8; 16] {
    let mut iv = [0; 16];
    FolderIv::Seeded {
        seed,
        domain,
        index,
    }
    .fill(&mut iv)
    .unwrap();
    iv
}

fn folder_ivs(bytes: &[u8]) -> Vec<[u8; 16]> {
    let archive = Archive::read(&mut Cursor::new(bytes), &Password::new(PASSWORD)).unwrap();
    (0..archive.blocks.len())
        .map(|block| {
            let facts = archive.block_aes_properties(block).unwrap();
            assert_eq!(facts.len(), 1);
            *facts[0].iv()
        })
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_opens(bytes: &[u8]) {
    let mut reader =
        ArchiveReader::new(Cursor::new(bytes.to_vec()), Password::new(PASSWORD)).unwrap();
    for (name, data) in inputs() {
        if let Some(data) = data {
            assert_eq!(reader.read_file(&name).unwrap(), data, "{name}");
        }
    }
}

#[test]
fn same_seed_salt_password_and_inputs_write_the_same_bytes() {
    for route in [Route::Solid, Route::Serial, Route::Threaded] {
        for encrypt_header in [false, true] {
            let first = write(Some(SEED), route, encrypt_header);
            let second = write(Some(SEED), route, encrypt_header);
            assert_eq!(
                first, second,
                "{route:?}, header encrypted: {encrypt_header}"
            );
            assert_opens(&first);
        }
    }
}

#[test]
fn the_threaded_and_serial_routes_write_one_archive_under_a_seed() {
    for encrypt_header in [false, true] {
        assert_eq!(
            write(Some(SEED), Route::Serial, encrypt_header),
            write(Some(SEED), Route::Threaded, encrypt_header),
        );
    }
}

#[test]
fn folder_and_header_ivs_are_derived_from_the_seed_and_distinct() {
    for route in [Route::Solid, Route::Serial, Route::Threaded] {
        let bytes = write(Some(SEED), route, true);
        let ivs = folder_ivs(&bytes);
        // The folders' first entries, as the archive lists every entry: the
        // empty file was given a reader, so it is a folder of no bytes.
        let firsts: Vec<u64> = match route {
            Route::Solid => vec![0],
            _ => vec![0, 2, 3, 4],
        };
        let expected: Vec<_> = firsts
            .iter()
            .map(|&index| derived(SEED, IV_DOMAIN_FOLDER, index))
            .collect();
        assert_eq!(ivs, expected, "{route:?}");
        let header = derived(SEED, IV_DOMAIN_HEADER, 0);
        assert!(contains(&bytes, &header), "{route:?}: header IV");
        let mut all = ivs.clone();
        all.push(header);
        all.sort();
        all.dedup();
        assert_eq!(all.len(), ivs.len() + 1, "{route:?}: every IV distinct");
    }
}

#[test]
fn another_seed_changes_every_iv() {
    for route in [Route::Solid, Route::Serial, Route::Threaded] {
        let one = write(Some(SEED), route, true);
        let other = write(Some(OTHER_SEED), route, true);
        for (a, b) in folder_ivs(&one).iter().zip(folder_ivs(&other).iter()) {
            assert_ne!(a, b, "{route:?}");
        }
        let header = derived(OTHER_SEED, IV_DOMAIN_HEADER, 0);
        assert!(contains(&other, &header), "{route:?}");
        assert!(!contains(&one, &header), "{route:?}");
        assert_opens(&other);
    }
}

#[test]
fn without_a_seed_ivs_are_drawn() {
    for route in [Route::Solid, Route::Serial, Route::Threaded] {
        let one = write(None, route, true);
        let two = write(None, route, true);
        assert_ne!(one, two, "{route:?}");
        for (a, b) in folder_ivs(&one).iter().zip(folder_ivs(&two).iter()) {
            assert_ne!(a, b, "{route:?}");
        }
        assert_opens(&one);
    }
}
