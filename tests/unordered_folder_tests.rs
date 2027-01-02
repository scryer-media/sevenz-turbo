//! `ArchiveReader::for_each_entries_unordered`: the folders of a non-solid
//! archive decoded side by side whatever their size, each entry handed over as
//! it is decoded; and `for_each_entries_unordered_in`, the same over chosen
//! folders only.
//!
//! Every case holds the unordered walk to the ordered one: the same entries,
//! byte for byte, every checksum verified, and the same error from the same
//! folder. Concurrency is shown by a source on which the first read of every
//! large folder waits until every one of them has been read, which a walk that
//! decodes them one after another can never get past.
#![cfg(feature = "compress")]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use sevenz_turbo::encoder_options::Lzma2Options;
use sevenz_turbo::*;

/// Compressible bytes, different for every seed.
fn payload(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let word = b'a' + (x >> 40) as u8 % 26;
        out.extend(std::iter::repeat_n(word, 1 + (x % 7) as usize));
        out.push((x >> 8) as u8);
    }
    out.truncate(len);
    out
}

/// One member: a name, and its bytes or none for a directory.
type Member = (String, Option<Vec<u8>>);

/// A non-solid archive, one folder per member with bytes.
fn write(methods: &[EncoderConfiguration], members: &[Member]) -> Vec<u8> {
    write_with(methods, members, true)
}

/// As [`write`], with the header encrypted or in the clear.
fn write_with(
    methods: &[EncoderConfiguration],
    members: &[Member],
    encrypt_header: bool,
) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).expect("writer");
    writer.set_content_methods(methods.to_vec());
    writer.set_encrypt_header(encrypt_header);
    for (name, data) in members {
        let mut entry = match data {
            None => ArchiveEntry::new_directory(name),
            Some(_) => ArchiveEntry::new_file(name),
        };
        entry.size = data.as_ref().map_or(0, |d| d.len() as u64);
        writer
            .push_archive_entry(entry, data.as_deref().map(Cursor::new))
            .expect("push");
    }
    writer.finish().expect("finish").into_inner()
}

/// A solid archive of `members`, all in one folder.
fn write_solid(methods: &[EncoderConfiguration], members: &[Member]) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).expect("writer");
    writer.set_content_methods(methods.to_vec());
    let entries: Vec<ArchiveEntry> = members
        .iter()
        .map(|(name, data)| {
            let mut entry = ArchiveEntry::new_file(name);
            entry.size = data.as_ref().map_or(0, |d| d.len() as u64);
            entry
        })
        .collect();
    let readers = members
        .iter()
        .map(|(_, data)| SourceReader::new(Cursor::new(data.clone().unwrap_or_default())))
        .collect();
    writer
        .push_archive_entries(entries, readers)
        .expect("push solid");
    writer.finish().expect("finish").into_inner()
}

/// A tree with directories, empty files, small files and `large` members of
/// `large_len` bytes spread through it.
fn tree(small: usize, large: usize, large_len: usize) -> Vec<Member> {
    let mut out = Vec::new();
    for i in 0..small {
        let name = format!("quartz_lane/part-{i:03}.bin");
        out.push(match i % 7 {
            2 => (format!("quartz_lane/dir-{i:03}"), None),
            4 => (name, Some(Vec::new())),
            _ => (name, Some(payload(300 + (i * 7919) % 60_000, i as u64))),
        });
        if i % 3 == 1 && out.iter().filter(|(n, _)| n.contains("large")).count() < large {
            out.push((
                format!("quartz_lane/large-{i:03}.bin"),
                Some(payload(large_len, 0xABC0 + i as u64)),
            ));
        }
    }
    out
}

/// What the ordered walk hands over: each entry's index and bytes, in order.
fn ordered(archive: &[u8], password: &Password) -> Result<Vec<(usize, Vec<u8>)>, Error> {
    let mut reader = ArchiveReader::new(Cursor::new(archive.to_vec()), password.clone())?;
    let files: Vec<String> = reader
        .archive()
        .files
        .iter()
        .map(|f| f.name().to_string())
        .collect();
    let mut seen: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut taken = BTreeSet::new();
    let result = reader.for_each_entries(|entry, rd| {
        let mut bytes = Vec::new();
        rd.read_to_end(&mut bytes)?;
        // Names are unique in these trees.
        let index = files.iter().position(|n| n == entry.name()).unwrap();
        assert!(taken.insert(index));
        seen.push((index, bytes));
        Ok(true)
    });
    result.map(|()| seen)
}

/// What an unordered walk handed over, checked as it came: each entry begun
/// once, its bytes contiguous from offset zero, then ended once, and no event
/// for an entry outside that.
#[derive(Default, Debug)]
struct Heard {
    begun: Vec<usize>,
    bytes: BTreeMap<usize, Vec<u8>>,
    ended: Vec<usize>,
    /// Whether entries of different folders interleaved.
    interleaved: bool,
}

fn unordered_with(
    reader: &mut ArchiveReader<impl Read + std::io::Seek>,
    stop_after: Option<usize>,
) -> (Result<(), Error>, Heard) {
    unordered_over(reader, None, stop_after)
}

/// [`unordered_with`] over `folders` only, where some are named.
fn unordered_over(
    reader: &mut ArchiveReader<impl Read + std::io::Seek>,
    folders: Option<&[usize]>,
    stop_after: Option<usize>,
) -> (Result<(), Error>, Heard) {
    let mut heard = Heard::default();
    let mut open: BTreeSet<usize> = BTreeSet::new();
    let mut events = 0usize;
    let hear = |event: UnorderedEntry<'_>| {
        events += 1;
        match event {
            UnorderedEntry::Begin { file_index, .. } => {
                assert!(!heard.begun.contains(&file_index), "begun twice");
                if !open.is_empty() {
                    heard.interleaved = true;
                }
                open.insert(file_index);
                heard.begun.push(file_index);
                heard.bytes.insert(file_index, Vec::new());
            }
            UnorderedEntry::Data {
                file_index,
                offset,
                bytes,
            } => {
                assert!(open.contains(&file_index), "bytes of an entry not open");
                let got = heard.bytes.get_mut(&file_index).unwrap();
                assert_eq!(offset, got.len() as u64, "bytes out of order");
                got.extend_from_slice(bytes);
            }
            UnorderedEntry::End { file_index } => {
                assert!(open.remove(&file_index), "ended an entry not open");
                heard.ended.push(file_index);
            }
            _ => unreachable!(),
        }
        Ok(stop_after.is_none_or(|at| events < at))
    };
    let result = match folders {
        None => reader.for_each_entries_unordered(hear),
        Some(folders) => reader.for_each_entries_unordered_in(folders, hear),
    };
    (result, heard)
}

fn unordered(
    archive: &[u8],
    password: &Password,
    threads: u32,
    limits: ArchiveLimits,
) -> (Result<(), Error>, Heard) {
    let mut reader =
        ArchiveReader::from_read_at(archive.to_vec(), password.clone(), limits).expect("header");
    reader.set_threads(threads);
    unordered_with(&mut reader, None)
}

/// Every thread count and limit decodes `archive` to what the ordered walk
/// decodes it to, entry for entry.
fn assert_like_ordered(archive: &[u8], password: &Password) -> Heard {
    let reference = ordered(archive, password).expect("ordered decode");
    let order: Vec<usize> = reference.iter().map(|(index, _)| *index).collect();
    let reader =
        ArchiveReader::from_read_at(archive.to_vec(), password.clone(), ArchiveLimits::default())
            .expect("header");
    assert_eq!(reader.entry_order(), order, "entry order");
    let mut last = Heard::default();
    for threads in [1, 2, 3, 8] {
        for limits in [ArchiveLimits::default(), ArchiveLimits::memory(256 << 20)] {
            let (result, heard) = unordered(archive, password, threads, limits);
            result.unwrap_or_else(|e| panic!("{threads} threads: {e}"));
            let mut begun = heard.begun.clone();
            begun.sort_unstable();
            let mut expected = order.clone();
            expected.sort_unstable();
            assert_eq!(begun, expected, "{threads} threads: entries");
            assert_eq!(heard.ended.len(), order.len(), "{threads} threads: ends");
            for (index, bytes) in &reference {
                assert!(
                    heard.bytes[index] == *bytes,
                    "{threads} threads: entry {index} differs"
                );
            }
            if threads == 1 {
                assert_eq!(heard.begun, order, "one thread walks in order");
                assert!(!heard.interleaved);
            }
            last = heard;
        }
    }
    last
}

#[test]
fn small_and_large_members_decode_like_the_ordered_walk() {
    let methods = vec![Lzma2Options::from_level(3).into()];
    let members = tree(40, 3, 9 << 20);
    let archive = write(&methods, &members);
    assert_like_ordered(&archive, &Password::empty());
}

#[test]
fn members_of_several_lzma2_runs_decode_like_the_ordered_walk() {
    // A 1 MiB dictionary cut into 1 MiB runs: each 9 MiB folder is longer
    // than one encoder run, so its coder keeps the threads the plan gives it.
    let mut options = Lzma2Options::from_level_mt(3, 2, 1 << 20);
    options.set_dictionary_size(1 << 20);
    let members = tree(9, 3, 9 << 20);
    let archive = write(&[options.into()], &members);
    assert_like_ordered(&archive, &Password::empty());
}

#[test]
fn bcj2_and_filtered_members_decode_like_the_ordered_walk() {
    for methods in [
        vec![
            Lzma2Options::from_level(3).into(),
            EncoderMethod::BCJ2_FILTER.into(),
        ],
        vec![
            Lzma2Options::from_level(3).into(),
            EncoderMethod::BCJ_X86_FILTER.into(),
        ],
        vec![EncoderMethod::COPY.into()],
    ] {
        let archive = write(&methods, &tree(30, 0, 0));
        assert_like_ordered(&archive, &Password::empty());
    }
}

#[cfg(feature = "aes256")]
#[test]
fn encrypted_members_decode_like_the_ordered_walk() {
    use sevenz_turbo::encoder_options::AesEncoderOptions;
    let password = Password::from("cobalt-ridge-passphrase");
    let methods = vec![
        AesEncoderOptions {
            password: password.clone(),
            iv: [5; 16],
            salt: [9; 16],
            num_cycles_power: 10,
        }
        .into(),
        Lzma2Options::from_level(3).into(),
    ];
    let archive = write(&methods, &tree(24, 0, 0));
    assert_like_ordered(&archive, &password);
    // With the header in the clear, a wrong password fails as the ordered
    // walk fails, in the same folder.
    let archive = write_with(&methods, &tree(24, 0, 0), false);
    assert_like_ordered(&archive, &password);
    let wrong = Password::from("not-the-passphrase");
    let expected = ordered(&archive, &wrong).expect_err("wrong password");
    let (result, _) = unordered(&archive, &wrong, 8, ArchiveLimits::default());
    let error = result.expect_err("wrong password");
    assert_eq!(error.to_string(), expected.to_string());
    assert_eq!(
        error.is_password_required(),
        expected.is_password_required()
    );
}

#[test]
fn a_solid_archive_decodes_as_the_ordered_walk_does() {
    let methods = vec![Lzma2Options::from_level(3).into()];
    let members: Vec<Member> = (0..12)
        .map(|i| (format!("basalt/solid-{i:02}.bin"), Some(payload(70_000, i))))
        .collect();
    let archive = write_solid(&methods, &members);
    let heard = assert_like_ordered(&archive, &Password::empty());
    // One folder: nothing to interleave with.
    assert!(!heard.interleaved);
}

/// A source on which the first read inside each of `ranges` waits until
/// every range has been read once.
struct Rendezvous {
    bytes: Vec<u8>,
    ranges: Vec<(u64, u64)>,
    armed: AtomicBool,
    arrived: Mutex<BTreeSet<usize>>,
    all: Condvar,
}

impl ReadAt for Rendezvous {
    fn read_at(&self, into: &mut [u8], offset: u64) -> std::io::Result<usize> {
        if self.armed.load(Ordering::Acquire)
            && let Some(range) = self
                .ranges
                .iter()
                .position(|&(start, len)| offset >= start && offset < start + len)
        {
            let mut arrived = self.arrived.lock().unwrap();
            if arrived.insert(range) {
                self.all.notify_all();
            }
            while arrived.len() < self.ranges.len() {
                arrived = self.all.wait(arrived).unwrap();
            }
        }
        self.bytes.as_slice().read_at(into, offset)
    }

    fn size(&self) -> std::io::Result<u64> {
        Ok(self.bytes.len() as u64)
    }
}

#[test]
fn large_folders_decode_side_by_side() {
    // Four members far over the 8 MiB the ordered walk stages, one LZMA2
    // block each. Each one's first read waits for the other three's.
    let methods = vec![Lzma2Options::from_level(1).into()];
    let members: Vec<Member> = (0..4)
        .map(|i| {
            (
                format!("onyx/large-{i}.bin"),
                Some(payload(10 << 20, 77 + i)),
            )
        })
        .collect();
    let archive = write(&methods, &members);
    let parsed = Archive::read(&mut Cursor::new(&archive), &Password::empty()).expect("header");
    let ranges = (0..parsed.blocks.len())
        .map(|block| {
            let range = parsed.block_pack_streams(block)[0];
            (range.offset, range.size)
        })
        .collect();
    let source = Arc::new(Rendezvous {
        bytes: archive.clone(),
        ranges,
        armed: AtomicBool::new(false),
        arrived: Mutex::default(),
        all: Condvar::new(),
    });
    let mut reader = ArchiveReader::from_read_at(
        Arc::clone(&source),
        Password::empty(),
        ArchiveLimits::memory(1 << 30),
    )
    .expect("header");
    reader.set_threads(4);
    source.armed.store(true, Ordering::Release);
    let (result, heard) = unordered_with(&mut reader, None);
    result.expect("unordered decode");
    assert!(heard.interleaved, "the four folders interleave");
    let reference = ordered(&archive, &Password::empty()).expect("ordered decode");
    for (index, bytes) in &reference {
        assert!(heard.bytes[index] == *bytes, "entry {index} differs");
    }
    assert_eq!(heard.ended.len(), 4);
}

#[test]
fn chosen_folders_decode_side_by_side_across_the_ones_between() {
    // Four large LZMA2 folders with a stored one before each: each one's
    // first read waits for the other three's, and no stored byte is read.
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).expect("writer");
    for i in 0..8u64 {
        let (methods, len) = if i % 2 == 0 {
            (vec![EncoderMethod::COPY.into()], 50_000)
        } else {
            (vec![Lzma2Options::from_level(1).into()], 10 << 20)
        };
        writer.set_content_methods(methods);
        writer
            .push_archive_entry(
                ArchiveEntry::new_file(&format!("onyx/part-{i}.bin")),
                Some(Cursor::new(payload(len, 177 + i))),
            )
            .expect("push");
    }
    let archive = writer.finish().expect("finish").into_inner();
    let parsed = Archive::read(&mut Cursor::new(&archive), &Password::empty()).expect("header");
    let range = |block: usize| {
        let range = parsed.block_pack_streams(block)[0];
        (range.offset, range.size)
    };
    let chosen = [1, 3, 5, 7];
    let source = Arc::new(Rendezvous {
        bytes: archive.clone(),
        ranges: chosen.iter().map(|&block| range(block)).collect(),
        armed: AtomicBool::new(false),
        arrived: Mutex::default(),
        all: Condvar::new(),
    });
    let mut reader = ArchiveReader::from_read_at(
        Arc::clone(&source),
        Password::empty(),
        ArchiveLimits::memory(1 << 30),
    )
    .expect("header");
    reader.set_threads(4);
    source.armed.store(true, Ordering::Release);
    let (result, heard) = unordered_over(&mut reader, Some(&chosen), None);
    result.expect("chosen folders");
    assert!(heard.interleaved, "the four folders interleave");
    let reference = ordered(&archive, &Password::empty()).expect("ordered decode");
    assert_eq!(heard.bytes.len(), 4);
    for (index, bytes) in &reference {
        if index % 2 == 1 {
            assert!(heard.bytes[index] == *bytes, "entry {index} differs");
        }
    }
}

/// An archive whose folders differ in their coders, with directories and
/// empty files between them: stored, LZMA2, BCJ2, and with `aes256` stored
/// and LZMA2 encrypted.
fn write_mixed(password: &Password) -> Vec<u8> {
    #[allow(unused_mut)]
    let mut chains: Vec<Vec<EncoderConfiguration>> = vec![
        vec![EncoderMethod::COPY.into()],
        vec![Lzma2Options::from_level(3).into()],
        vec![
            Lzma2Options::from_level(3).into(),
            EncoderMethod::BCJ2_FILTER.into(),
        ],
    ];
    #[cfg(feature = "aes256")]
    {
        let aes = || {
            sevenz_turbo::encoder_options::AesEncoderOptions {
                password: password.clone(),
                iv: [5; 16],
                salt: [9; 16],
                num_cycles_power: 10,
            }
            .into()
        };
        chains.push(vec![aes(), EncoderMethod::COPY.into()]);
        chains.push(vec![aes(), Lzma2Options::from_level(3).into()]);
    }
    let _ = password;
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).expect("writer");
    writer.set_encrypt_header(false);
    for i in 0..23usize {
        writer.set_content_methods(chains[i % chains.len()].clone());
        let (entry, data) = match i {
            6 => (ArchiveEntry::new_directory("slate/dir"), None),
            // Pushed with a reader, an empty file has a folder of its own.
            14 => (ArchiveEntry::new_file("slate/empty"), Some(Vec::new())),
            20 => (ArchiveEntry::new_file("slate/bare"), None),
            _ => {
                // Two large enough that the ordered plan would not stage them.
                let len = if i == 7 || i == 16 {
                    9 << 20
                } else {
                    3_000 + i * 4_111
                };
                (
                    ArchiveEntry::new_file(&format!("slate/part-{i:02}")),
                    Some(payload(len, 0x51A7 + i as u64)),
                )
            }
        };
        writer
            .push_archive_entry(entry, data.map(Cursor::new))
            .expect("push");
    }
    writer.finish().expect("finish").into_inner()
}

/// What `block_decoder` makes of each folder in `folders`, by entry index.
fn one_by_one(archive: &[u8], password: &Password, folders: &[usize]) -> BTreeMap<usize, Vec<u8>> {
    let mut reader =
        ArchiveReader::from_read_at(archive.to_vec(), password.clone(), ArchiveLimits::default())
            .expect("header");
    let first = reader.archive().stream_map.block_first_file_index.clone();
    let mut out = BTreeMap::new();
    for &folder in folders {
        let mut next = first[folder];
        reader
            .block_decoder(folder)
            .expect("folder")
            .for_each_entries(&mut |_: &ArchiveEntry, rd: &mut dyn Read| {
                let mut bytes = Vec::new();
                rd.read_to_end(&mut bytes)?;
                assert!(out.insert(next, bytes).is_none());
                next += 1;
                Ok(true)
            })
            .expect("decode");
    }
    out
}

#[test]
fn chosen_folders_decode_to_what_each_decodes_to_alone() {
    let password = Password::from("cobalt-ridge-passphrase");
    let archive = write_mixed(&password);
    let count = Archive::read(&mut Cursor::new(&archive), &password)
        .expect("header")
        .blocks
        .len();
    assert_eq!(count, 21);
    let all: Vec<usize> = (0..count).collect();
    let sets: [Vec<usize>; 5] = [
        all.iter().copied().filter(|i| i % 3 != 0).collect(),
        all.iter().copied().step_by(2).collect(),
        vec![count - 1],
        // Order and repeats do not matter.
        vec![9, 2, 2, 17, 9, 4],
        all.clone(),
    ];
    for chosen in &sets {
        let expected = one_by_one(
            &archive,
            &password,
            &chosen
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>(),
        );
        for threads in [1, 2, 4] {
            for limits in [ArchiveLimits::default(), ArchiveLimits::memory(256 << 20)] {
                let mut reader =
                    ArchiveReader::from_read_at(archive.clone(), password.clone(), limits)
                        .expect("header");
                reader.set_threads(threads);
                let (result, heard) = unordered_over(&mut reader, Some(chosen), None);
                result.unwrap_or_else(|e| panic!("{threads} threads, {chosen:?}: {e}"));
                assert!(heard.bytes == expected, "{threads} threads, {chosen:?}");
                assert_eq!(heard.ended.len(), expected.len());
                if threads == 1 {
                    let order: Vec<usize> = expected.keys().copied().collect();
                    assert_eq!(heard.begun, order, "one thread walks in archive order");
                }
                if *chosen == all {
                    // The whole walk adds the entries of no folder.
                    let (result, whole) = unordered_with(&mut reader, None);
                    result.expect("whole walk");
                    assert_eq!(whole.bytes.len(), heard.bytes.len() + 2);
                    for (index, bytes) in &whole.bytes {
                        match heard.bytes.get(index) {
                            Some(chosen) => assert!(chosen == bytes, "entry {index}"),
                            None => assert!(bytes.is_empty()),
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn no_folders_decode_nothing_and_a_folder_past_the_last_is_refused() {
    let password = Password::from("cobalt-ridge-passphrase");
    let archive = write_mixed(&password);
    for threads in [1, 4] {
        let mut reader = ArchiveReader::from_read_at(
            archive.clone(),
            password.clone(),
            ArchiveLimits::default(),
        )
        .expect("header");
        reader.set_threads(threads);
        let (result, heard) = unordered_over(&mut reader, Some(&[]), None);
        result.expect("nothing to decode");
        assert!(heard.begun.is_empty());
        let count = reader.archive().blocks.len();
        for past in [count, usize::MAX] {
            let (result, heard) = unordered_over(&mut reader, Some(&[0, past, 1]), None);
            assert!(matches!(result, Err(Error::FileNotFound)), "{result:?}");
            assert!(heard.begun.is_empty(), "nothing is decoded first");
        }
    }
}

#[test]
fn a_damaged_folder_fails_the_walk_only_where_it_is_chosen() {
    let methods = vec![Lzma2Options::from_level(3).into()];
    let members: Vec<Member> = (0..16)
        .map(|i| {
            (
                format!("jade/record-{i:02}.dat"),
                Some(payload(40_000 + i * 97, i as u64)),
            )
        })
        .collect();
    let mut archive = write(&methods, &members);
    let parsed = Archive::read(&mut Cursor::new(&archive), &Password::empty()).expect("header");
    let damaged = 9;
    let range = parsed.block_pack_streams(damaged)[0];
    for at in [range.offset + 2, range.offset + range.size / 2] {
        archive[at as usize] ^= 0xFF;
    }
    let without: Vec<usize> = (0..16).filter(|&block| block != damaged).collect();
    let with: Vec<usize> = (0..16).filter(|block| block % 2 == 1).collect();
    for threads in [1, 2, 4] {
        let open = || {
            let mut reader = ArchiveReader::from_read_at(
                archive.clone(),
                Password::empty(),
                ArchiveLimits::default(),
            )
            .expect("header");
            reader.set_threads(threads);
            reader
        };
        let (result, heard) = unordered_over(&mut open(), Some(&without), None);
        result.unwrap_or_else(|e| panic!("{threads} threads: {e}"));
        assert_eq!(heard.ended.len(), 15);

        let (whole, _) = unordered_with(&mut open(), None);
        let whole = whole.expect_err("damaged");
        let (result, heard) = unordered_over(&mut open(), Some(&with), None);
        let error = result.expect_err("damaged");
        assert_eq!(error.to_string(), whole.to_string(), "{threads} threads");
        assert!(
            matches!(&error, Error::BlockDecode { block_index, .. } if *block_index == damaged),
            "{error:?}"
        );
        let file = |block: usize| parsed.stream_map.block_first_file_index[block];
        for &block in with.iter().filter(|&&block| block < damaged) {
            assert!(heard.ended.contains(&file(block)), "{block} ended");
        }
        assert!(!heard.ended.contains(&file(damaged)));
    }
}

#[test]
fn a_corrupt_folder_fails_where_the_ordered_walk_fails() {
    let methods = vec![Lzma2Options::from_level(3).into()];
    let members: Vec<Member> = (0..24)
        .map(|i| {
            (
                format!("jade/record-{i:02}.dat"),
                Some(payload(40_000 + i * 97, i as u64)),
            )
        })
        .collect();
    let mut archive = write(&methods, &members);
    let parsed = Archive::read(&mut Cursor::new(&archive), &Password::empty()).expect("header");
    let damaged = 13;
    let range = parsed.block_pack_streams(damaged)[0];
    for at in [range.offset + 2, range.offset + range.size / 2] {
        archive[at as usize] ^= 0xFF;
    }
    let expected = ordered(&archive, &Password::empty()).expect_err("damaged");
    let Error::BlockDecode { block_index, .. } = &expected else {
        panic!("not located: {expected:?}");
    };
    assert_eq!(*block_index, damaged);
    for threads in [2, 3, 8] {
        let (result, heard) = unordered(
            &archive,
            &Password::empty(),
            threads,
            ArchiveLimits::default(),
        );
        let error = result.expect_err("damaged");
        assert_eq!(error.to_string(), expected.to_string(), "{threads} threads");
        // Every folder before the damaged one ran to its end; the damaged
        // one never ended.
        for block in 0..damaged {
            let file = parsed.stream_map.block_first_file_index[block];
            assert!(
                heard.ended.contains(&file),
                "{threads} threads: {block} ended"
            );
        }
        let file = parsed.stream_map.block_first_file_index[damaged];
        assert!(!heard.ended.contains(&file));
    }
}

#[test]
fn a_callback_that_stops_ends_the_decode() {
    let methods = vec![Lzma2Options::from_level(3).into()];
    let archive = write(&methods, &tree(40, 2, 9 << 20));
    for stop_after in [1, 2, 5, 40] {
        let mut reader = ArchiveReader::from_read_at(
            archive.clone(),
            Password::empty(),
            ArchiveLimits::default(),
        )
        .expect("header");
        reader.set_threads(4);
        let (result, heard) = unordered_with(&mut reader, Some(stop_after));
        result.expect("a stop is not an error");
        let events = heard.begun.len()
            + heard.ended.len()
            + heard.bytes.values().filter(|b| !b.is_empty()).count();
        assert!(events <= stop_after, "{stop_after}: nothing after the stop");
    }
}

#[test]
fn a_callback_error_is_returned_as_it_is() {
    let methods = vec![Lzma2Options::from_level(3).into()];
    let archive = write(&methods, &tree(20, 1, 9 << 20));
    let mut reader =
        ArchiveReader::from_read_at(archive, Password::empty(), ArchiveLimits::default())
            .expect("header");
    reader.set_threads(4);
    let mut calls = 0;
    let result = reader.for_each_entries_unordered(|_| {
        calls += 1;
        if calls == 3 {
            Err(Error::Other("granite callback refused".into()))
        } else {
            Ok(true)
        }
    });
    let error = result.expect_err("the callback's error");
    assert!(
        error.to_string().contains("granite callback refused"),
        "{error}"
    );
}

#[test]
fn hooks_hear_every_folder_and_member() {
    let methods = vec![Lzma2Options::from_level(3).into()];
    let archive = write(&methods, &tree(30, 2, 9 << 20));
    let collect = |threads: u32, unordered_walk: bool| {
        let mut reader = ArchiveReader::from_read_at(
            archive.clone(),
            Password::empty(),
            ArchiveLimits::default(),
        )
        .expect("header");
        reader.set_threads(threads);
        let blocks = Arc::new(Mutex::new(BTreeSet::new()));
        let subs = Arc::new(Mutex::new(BTreeSet::new()));
        let (b, s) = (Arc::clone(&blocks), Arc::clone(&subs));
        reader.set_block_complete_hook(move |done| {
            b.lock()
                .unwrap()
                .insert((done.block_index, done.crc_verified));
        });
        reader.set_sub_stream_complete_hook(move |done| {
            s.lock().unwrap().insert((done.file_index, done.crc32));
        });
        if unordered_walk {
            reader
                .for_each_entries_unordered(|_| Ok(true))
                .expect("unordered");
        } else {
            reader
                .for_each_entries(|_, rd| {
                    std::io::copy(rd, &mut std::io::sink())?;
                    Ok(true)
                })
                .expect("ordered");
        }
        let blocks = std::mem::take(&mut *blocks.lock().unwrap());
        let subs = std::mem::take(&mut *subs.lock().unwrap());
        (blocks, subs)
    };
    let reference = collect(1, false);
    assert!(!reference.0.is_empty() && !reference.1.is_empty());
    for threads in [1, 4, 8] {
        assert_eq!(collect(threads, true), reference, "{threads} threads");
    }
}

/// Bytes that shrink by about a quarter and no further, so that a member's
/// packed stream is nearly as long as the member is.
fn dense(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            b' ' + ((x >> 24) as u8 & 0x3F)
        })
        .collect()
}

/// Two solid folders of three files each, every folder one LZMA2 run, as
/// one thread writes it. A parallel coder decodes such a run on the calling
/// thread as it arrives and reports its checksums only at the end of the
/// stream, so every file of the folder is handed over before it is compared.
/// Each folder is at most the 8 MiB the ordered walk stages, so with a
/// positional source and threads to spare the two decode on workers.
static RUNS: std::sync::LazyLock<(Vec<u8>, Vec<Vec<u8>>)> = std::sync::LazyLock::new(|| {
    let files: Vec<Vec<u8>> = [3 << 20, 2 << 20, 2 << 20, 3 << 20, 2 << 20, 2 << 20]
        .into_iter()
        .zip(31..)
        .map(|(len, seed)| dense(len, seed))
        .collect();
    let mut options = Lzma2Options::from_level(1);
    options.set_dictionary_size(1 << 16);
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).expect("writer");
    writer.set_content_methods(vec![options.into()]);
    for (folder, members) in files.chunks(3).enumerate() {
        let entries = (0..members.len())
            .map(|i| ArchiveEntry::new_file(&format!("slate/{folder}-{i}.bin")))
            .collect();
        let readers = members
            .iter()
            .map(|member| SourceReader::new(Cursor::new(member.clone())))
            .collect();
        writer
            .push_archive_entries(entries, readers)
            .expect("push solid");
    }
    (writer.finish().expect("finish").into_inner(), files)
});

/// One event of an unordered walk, with how far into its entry a piece ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    Begin(usize),
    Data(usize, u64),
    End(usize),
}

/// What one unordered walk showed its caller.
struct Walked {
    result: Result<(), Error>,
    events: Vec<Event>,
    bytes: BTreeMap<usize, Vec<u8>>,
    /// The most worker threads a folder's parallel LZMA2 coder was seen
    /// with, or `None` when none reported.
    workers: Option<u32>,
    /// Whether the positional source was read off the calling thread.
    on_workers: bool,
}

/// A positional source that notes a read made off the thread that built it.
struct NotesThreads {
    bytes: Vec<u8>,
    caller: std::thread::ThreadId,
    elsewhere: AtomicBool,
}

impl ReadAt for NotesThreads {
    fn read_at(&self, into: &mut [u8], offset: u64) -> std::io::Result<usize> {
        if std::thread::current().id() != self.caller {
            self.elsewhere.store(true, Ordering::Relaxed);
        }
        self.bytes.as_slice().read_at(into, offset)
    }

    fn size(&self) -> std::io::Result<u64> {
        Ok(self.bytes.len() as u64)
    }
}

/// Walks `bytes` as `archive` describes them. The callback answers `false`
/// to the `End` of `stop_at`.
fn walk(
    bytes: &[u8],
    archive: Archive,
    threads: u32,
    positional: bool,
    stop_at: Option<usize>,
) -> Walked {
    let mut reader =
        ArchiveReader::from_archive(archive, Cursor::new(bytes.to_vec()), Password::empty());
    let source = Arc::new(NotesThreads {
        bytes: bytes.to_vec(),
        caller: std::thread::current().id(),
        elsewhere: AtomicBool::new(false),
    });
    if positional {
        reader.set_positional_source(Arc::clone(&source));
    }
    reader.set_threads(threads);
    let handle = reader.lzma2_handle();
    let mut events = Vec::new();
    let mut bytes = BTreeMap::<usize, Vec<u8>>::new();
    let mut workers = None;
    let result = reader.for_each_entries_unordered(|event| {
        if let Some(progress) = handle.progress() {
            workers = Some(workers.unwrap_or(0).max(progress.spawned_threads));
        }
        match event {
            UnorderedEntry::Begin { file_index, .. } => events.push(Event::Begin(file_index)),
            UnorderedEntry::Data {
                file_index,
                offset,
                bytes: piece,
            } => {
                let held = bytes.entry(file_index).or_default();
                assert_eq!(offset, held.len() as u64, "bytes out of order");
                held.extend_from_slice(piece);
                events.push(Event::Data(file_index, held.len() as u64));
            }
            UnorderedEntry::End { file_index } => {
                events.push(Event::End(file_index));
                return Ok(stop_at != Some(file_index));
            }
            _ => unreachable!(),
        }
        Ok(true)
    });
    Walked {
        result,
        events,
        bytes,
        workers,
        on_workers: source.elsewhere.load(Ordering::Relaxed),
    }
}

fn ended(events: &[Event]) -> Vec<usize> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::End(file) => Some(*file),
            _ => None,
        })
        .collect()
}

fn position(events: &[Event], wanted: impl Fn(&Event) -> bool) -> Option<usize> {
    events.iter().rposition(wanted)
}

/// Every file was handed over whole, and ended once, after its last byte.
#[track_caller]
fn assert_each_ended_once_after_its_bytes(walked: &Walked, files: &[Vec<u8>], what: &str) {
    if let Err(error) = &walked.result {
        panic!("{what}: {error}");
    }
    for (index, file) in files.iter().enumerate() {
        assert!(
            walked.bytes[&index] == *file,
            "{what}: file {index} differs"
        );
        let ends = ended(&walked.events);
        assert_eq!(
            ends.iter().filter(|&&end| end == index).count(),
            1,
            "{what}: file {index} ended once"
        );
        let end = position(&walked.events, |e| *e == Event::End(index)).unwrap();
        let last = position(
            &walked.events,
            |e| matches!(e, Event::Data(f, _) if *f == index),
        )
        .unwrap();
        assert_eq!(
            walked.events[last],
            Event::Data(index, file.len() as u64),
            "{what}: file {index}'s last piece is its end"
        );
        assert!(last < end, "{what}: file {index} ended after its bytes");
    }
}

#[track_caller]
fn assert_checksum_mismatch(result: &Result<(), Error>, block: usize) {
    match result {
        Err(Error::BlockDecode {
            block_index,
            kind: BlockErrorKind::ChecksumMismatch,
            ..
        }) => assert_eq!(*block_index, block),
        other => panic!("expected a located checksum mismatch, got {other:?}"),
    }
}

/// Folders decoded on the calling thread: a file with a CRC ends once the
/// walk has compared it, which inside a run the coder decodes as it arrives
/// is at the end of the folder's stream, after the files behind it began.
#[test]
fn a_file_with_a_crc_ends_after_its_crc_matched_on_the_calling_thread() {
    let (bytes, files) = &*RUNS;
    let parsed = Archive::read(&mut Cursor::new(bytes), &Password::empty()).expect("header");
    assert_eq!(parsed.blocks.len(), 2);
    for threads in [1, 2, 8] {
        let walked = walk(bytes, parsed.clone(), threads, false, None);
        assert_each_ended_once_after_its_bytes(&walked, files, &format!("{threads} threads"));
        assert!(!walked.on_workers);
        if threads == 1 {
            // Compared by its reader as its last byte is read: it ends
            // before the next file begins.
            for index in 1..files.len() {
                let end = position(&walked.events, |e| *e == Event::End(index - 1)).unwrap();
                let begin = position(&walked.events, |e| *e == Event::Begin(index)).unwrap();
                assert!(end < begin, "file {} ended before {index} began", index - 1);
            }
        } else {
            assert_eq!(
                walked.workers,
                Some(0),
                "{threads} threads: a run went to a worker, so the checksums \
                 were not owed to the end of the stream"
            );
            // The folder's checksums arrive with its last byte, so each of
            // its files ends after the last file's bytes.
            for folder in [0..3, 3..6] {
                let last = folder.end - 1;
                let bytes_out = position(&walked.events, |e| {
                    *e == Event::Data(last, files[last].len() as u64)
                })
                .unwrap();
                for index in folder {
                    let end = position(&walked.events, |e| *e == Event::End(index)).unwrap();
                    assert!(
                        bytes_out < end,
                        "{threads} threads: file {index} ended late"
                    );
                }
            }
        }
    }
}

/// Small solid folders decoded on workers and replayed in order: a file with
/// a CRC ends when its worker's comparison of it arrives.
#[test]
fn a_file_with_a_crc_ends_after_its_crc_matched_on_a_worker() {
    let (bytes, files) = &*RUNS;
    let parsed = Archive::read(&mut Cursor::new(bytes), &Password::empty()).expect("header");
    let walked = walk(bytes, parsed, 8, true, None);
    assert_each_ended_once_after_its_bytes(&walked, files, "on workers");
    assert!(walked.on_workers, "the folders did not decode on workers");
}

/// A wrong CRC on the middle file of a folder: that file never ends, nor
/// does any file after it, and the call returns the located mismatch. The
/// file before it was compared first, and ended.
#[test]
fn a_file_whose_crc_does_not_match_never_ends() {
    let (bytes, _) = &*RUNS;
    let mut wrong = Archive::read(&mut Cursor::new(bytes), &Password::empty()).expect("header");
    wrong.files[1].crc ^= 1;
    for (threads, positional) in [(1, false), (2, false), (8, false), (8, true)] {
        let what = format!("{threads} threads, positional {positional}");
        let walked = walk(bytes, wrong.clone(), threads, positional, None);
        assert_checksum_mismatch(&walked.result, 0);
        assert_eq!(ended(&walked.events), [0], "{what}");
        assert_eq!(walked.on_workers, positional, "{what}");
        if threads == 2 {
            assert_eq!(walked.workers, Some(0), "{what}");
        }
    }
}

/// A callback that answers `false` to an `End` that came late stops the
/// call there: nothing follows it.
#[test]
fn stopping_at_a_late_end_stops_the_call() {
    let (bytes, _) = &*RUNS;
    let parsed = Archive::read(&mut Cursor::new(bytes), &Password::empty()).expect("header");
    for positional in [false, true] {
        let walked = walk(bytes, parsed.clone(), 8, positional, Some(0));
        walked.result.expect("a stop is not an error");
        assert_eq!(walked.events.last(), Some(&Event::End(0)), "{positional}");
        assert_eq!(ended(&walked.events), [0], "{positional}");
    }
}

/// A file with no CRC is ended as soon as its bytes are out, as before.
#[test]
fn a_file_without_a_crc_ends_after_its_bytes() {
    let (bytes, files) = &*RUNS;
    let mut parsed = Archive::read(&mut Cursor::new(bytes), &Password::empty()).expect("header");
    for file in &mut parsed.files {
        file.has_crc = false;
    }
    for (threads, positional) in [(1, false), (8, false), (8, true)] {
        let what = format!("{threads} threads, positional {positional}");
        let walked = walk(bytes, parsed.clone(), threads, positional, None);
        assert_each_ended_once_after_its_bytes(&walked, files, &what);
        for (index, file) in files.iter().enumerate() {
            let last = position(&walked.events, |e| {
                *e == Event::Data(index, file.len() as u64)
            })
            .unwrap();
            assert_eq!(walked.events[last + 1], Event::End(index), "{what}");
        }
    }
}

/// A complete archive in memory that notes, for each folder, the threads its
/// packed bytes were read on.
struct Readers {
    bytes: Vec<u8>,
    folders: Vec<std::ops::Range<u64>>,
    threads: Vec<Mutex<std::collections::HashSet<std::thread::ThreadId>>>,
}

impl ReadAt for Readers {
    fn read_at(&self, into: &mut [u8], offset: u64) -> std::io::Result<usize> {
        if let Some(folder) = self.folders.iter().position(|f| f.contains(&offset)) {
            let thread = std::thread::current().id();
            self.threads[folder].lock().unwrap().insert(thread);
        }
        self.bytes.as_slice().read_at(into, offset)
    }

    fn size(&self) -> std::io::Result<u64> {
        Ok(self.bytes.len() as u64)
    }
}

/// Folders of several LZMA2 runs each.
fn lzma2_runs(run: u64) -> EncoderConfiguration {
    let mut options = Lzma2Options::from_level_mt(1, 2, run);
    options.set_dictionary_size(64 << 10);
    options.into()
}

fn packed_folders(archive: &Archive) -> Vec<std::ops::Range<u64>> {
    (0..archive.blocks.len())
        .map(|block| {
            let range = archive.block_pack_streams(block)[0];
            range.offset..range.offset + range.size
        })
        .collect()
}

/// Walks `bytes`, as `archive` describes them, saying whether they are
/// `complete`. Returns how many threads read each folder from the positional
/// source, and what the parallel decode held.
fn walk_complete(
    bytes: &[u8],
    archive: &Archive,
    password: &Password,
    (threads, limits): (u32, ArchiveLimits),
    complete: bool,
) -> (Result<(), Error>, Heard, Vec<usize>, Lzma2Ledger) {
    let folders = packed_folders(archive);
    let source = Arc::new(Readers {
        bytes: bytes.to_vec(),
        threads: folders.iter().map(|_| Mutex::default()).collect(),
        folders,
    });
    let mut reader = ArchiveReader::from_archive_with_limits(
        archive.clone(),
        Cursor::new(bytes.to_vec()),
        password.clone(),
        limits,
    )
    .expect("reader");
    reader.set_positional_source(Arc::clone(&source));
    reader.set_threads(threads);
    reader.set_input_complete(complete);
    let handle = reader.lzma2_handle();
    handle.keep_ledger();
    let (result, heard) = unordered_with(&mut reader, None);
    drop(reader);
    assert_eq!(
        Arc::strong_count(&source),
        1,
        "a thread still has the source"
    );
    let read_on = source
        .threads
        .iter()
        .map(|threads| threads.lock().unwrap().len())
        .collect();
    (result, heard, read_on, handle.ledger().expect("kept"))
}

/// The chains whose LZMA2 input is in the archive, or is under AES alone.
fn run_chains(run: u64) -> Vec<(Password, Vec<EncoderConfiguration>)> {
    #[allow(unused_mut)]
    let mut chains = vec![(Password::empty(), vec![lzma2_runs(run)])];
    #[cfg(feature = "aes256")]
    {
        let password = Password::from("heron-slate");
        let aes = encoder_options::AesEncoderOptions::new(password.clone());
        chains.push((password, vec![aes.into(), lzma2_runs(run)]));
    }
    chains
}

/// Folders of several runs decoded side by side: the workers of each folder's
/// coder read the runs themselves once the input is said to be complete, and
/// the folder's own worker reads all of it until then. The walk is the same.
#[test]
fn folders_side_by_side_read_their_runs_only_from_a_complete_input() {
    let members: Vec<Member> = (0..3)
        .map(|i| {
            let bytes = payload((9 << 20) + i * 1234, 500 + i as u64);
            (format!("fennel/runs-{i}.bin"), Some(bytes))
        })
        .collect();
    for (password, methods) in run_chains(1 << 20) {
        let bytes = write(&methods, &members);
        let archive = Archive::read(&mut Cursor::new(&bytes), &password).expect("header");
        assert_eq!(archive.blocks.len(), 3);
        for threads in [2, 3, 6, 9] {
            for limits in [
                ArchiveLimits::default(),
                ArchiveLimits::memory(256 << 20),
                ArchiveLimits::memory(128 << 20),
                ArchiveLimits::memory(40 << 20),
            ] {
                let limit = limits.memory_limit_bytes;
                for complete in [false, true] {
                    let what = format!("{threads} threads, {limit}, complete: {complete}");
                    let (result, heard, read_on, _) = walk_complete(
                        &bytes,
                        &archive,
                        &password,
                        (threads, limits.clone()),
                        complete,
                    );
                    result.unwrap_or_else(|e| panic!("{what}: {e}"));
                    let mut ended = heard.ended.clone();
                    ended.sort_unstable();
                    assert_eq!(ended, [0, 1, 2], "{what}");
                    for (index, (_, data)) in members.iter().enumerate() {
                        assert!(
                            heard.bytes[&index] == *data.as_ref().unwrap(),
                            "{what}: entry {index}"
                        );
                    }
                    // Two threads for each of three folders, and room.
                    if threads >= 6 && limit >= 128 << 20 {
                        if complete && cfg!(not(sevenz_turbo_unthreaded)) {
                            assert!(read_on.iter().all(|&n| n >= 2), "{what}: {read_on:?}");
                        } else {
                            assert_eq!(read_on, [1, 1, 1], "{what}");
                        }
                    }
                }
            }
        }
    }
}

/// A folder of several files and runs is decoded alone: its workers read the
/// runs themselves only from a complete input, what they hold is within the
/// limit, and the entries come as they did.
#[test]
fn a_solid_folder_reads_its_runs_only_from_a_complete_input() {
    const RUN: u64 = 8 << 20;
    let members: Vec<Member> = [(12 << 20) + 5, 9 << 20, 19 << 20]
        .into_iter()
        .zip(900..)
        .map(|(len, seed)| (format!("fennel/solid-{seed}.bin"), Some(payload(len, seed))))
        .collect();
    for (password, methods) in run_chains(RUN) {
        let bytes = write_solid(&methods, &members);
        let archive = Archive::read(&mut Cursor::new(&bytes), &password).expect("header");
        assert_eq!(archive.blocks.len(), 1);
        for threads in [2, 5] {
            // Five runs out at once are over the smaller limit.
            for limits in [ArchiveLimits::default(), ArchiveLimits::memory(36 << 20)] {
                let limit = limits.memory_limit_bytes;
                for complete in [false, true] {
                    let what = format!("{threads} threads, {limit}, complete: {complete}");
                    let (result, heard, read_on, ledger) = walk_complete(
                        &bytes,
                        &archive,
                        &password,
                        (threads, limits.clone()),
                        complete,
                    );
                    result.unwrap_or_else(|e| panic!("{what}: {e}"));
                    assert_eq!(heard.begun, [0, 1, 2], "{what}");
                    assert_eq!(heard.ended, [0, 1, 2], "{what}");
                    for (index, (_, data)) in members.iter().enumerate() {
                        assert!(
                            heard.bytes[&index] == *data.as_ref().unwrap(),
                            "{what}: entry {index}"
                        );
                    }
                    assert!(ledger.peak_total_bytes <= limit, "{what}: {ledger:?}");
                    if cfg!(not(sevenz_turbo_unthreaded)) {
                        assert!(ledger.worker_threads > 0, "{what}: {ledger:?}");
                        assert_eq!(read_on[0] > 0, complete, "{what}: {read_on:?}");
                    }
                }
            }
        }
    }
}

/// Where the first chunk of the LZMA2 stream in `range` that starts past its
/// middle does.
fn a_chunk_past_the_middle(bytes: &[u8], range: &std::ops::Range<u64>) -> usize {
    let middle = ((range.start + range.end) / 2) as usize;
    let mut at = range.start as usize;
    while at <= middle {
        let size =
            |i: usize| (usize::from(bytes[at + i]) << 8 | usize::from(bytes[at + i + 1])) + 1;
        at += match bytes[at] {
            0 => panic!("the stream ended before its middle"),
            1 | 2 => 3 + size(1),
            control => 5 + usize::from(control >= 0xC0) + size(3),
        };
    }
    at
}

/// Damage is the same located error whoever reads the runs, and every folder
/// before it in the archive still ends.
#[test]
fn damage_is_the_same_error_whoever_reads_the_runs() {
    let methods = [lzma2_runs(1 << 20)];
    let members: Vec<Member> = (0..3)
        .map(|i| {
            (
                format!("fennel/hurt-{i}.bin"),
                Some(payload(10 << 20, 700 + i)),
            )
        })
        .collect();
    for (solid, whole) in [
        (false, write(&methods, &members)),
        (true, write_solid(&methods, &members)),
    ] {
        let archive = Archive::read(&mut Cursor::new(&whole), &Password::empty()).expect("header");
        let hurt = if solid { 0 } else { 1 };
        let chunk = a_chunk_past_the_middle(&whole, &packed_folders(&archive)[hurt]);
        let flipped = |at: usize, to: u8| {
            let mut bytes = whole.clone();
            assert_ne!(bytes[at], to);
            bytes[at] = to;
            bytes
        };
        for (name, bytes) in [
            ("a header that is none", flipped(chunk, 0x7F)),
            ("a flipped byte", flipped(chunk + 900, !whole[chunk + 900])),
            ("cut in a chunk", whole[..chunk + 900].to_vec()),
            ("cut in a header", whole[..chunk + 2].to_vec()),
        ] {
            for threads in [2, 6] {
                for limits in [ArchiveLimits::default(), ArchiveLimits::memory(256 << 20)] {
                    let [fed, read] = [false, true].map(|complete| {
                        let what = format!("{name}, solid: {solid}, {threads}, {complete}");
                        let (result, heard, ..) = walk_complete(
                            &bytes,
                            &archive,
                            &Password::empty(),
                            (threads, limits.clone()),
                            complete,
                        );
                        let Err(Error::BlockDecode {
                            block_index,
                            packed_offset,
                            kind,
                            ..
                        }) = result
                        else {
                            panic!("{what}: {result:?}");
                        };
                        assert_eq!(block_index, hurt, "{what}");
                        for (index, got) in &heard.bytes {
                            let data = members[*index].1.as_ref().unwrap();
                            if heard.ended.contains(index) {
                                assert!(got == data, "{what}: entry {index}");
                            }
                        }
                        if !solid {
                            assert!(heard.ended.contains(&0), "{what}");
                            assert!(!heard.ended.contains(&1), "{what}");
                        }
                        (packed_offset, format!("{kind:?}"))
                    });
                    assert_eq!(read, fed, "{name}, solid: {solid}, {threads} threads");
                }
            }
        }
    }
}
