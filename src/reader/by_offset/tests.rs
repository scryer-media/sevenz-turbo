use super::*;
use crate::encoder_options::{DeltaOptions, Lzma2Options};
use crate::{ArchiveWriter, BlockErrorKind, EncoderConfiguration, SourceReader};
use std::io::Cursor;

const MIB: usize = 1 << 20;

type Reader = ArchiveReader<Cursor<Vec<u8>>>;
type Setting = (&'static str, fn(&mut Reader));

/// Bytes that compress, different for every seed.
fn sample(len: usize, seed: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 29) ^ (i >> 7) ^ (i >> 19) ^ (seed * 77)) as u8)
        .collect()
}

fn open(bytes: &[u8], threads: u32, limit: u64) -> Reader {
    let mut reader = ArchiveReader::new(Cursor::new(bytes.to_vec()), Password::empty()).unwrap();
    reader.set_positional_source(bytes.to_vec());
    reader.set_input_complete(true);
    reader.set_threads(threads);
    reader.limits.memory_limit_bytes = limit;
    reader
}

/// Files of one folder: within a run, across several, and ending where a
/// run does.
fn members() -> Vec<(&'static str, Vec<u8>)> {
    [
        ("a", 10),
        ("b", 300_000),
        ("c", 2 * MIB + 5),
        ("d", MIB - 300_015),
        ("e", 1),
        ("f", 4 * MIB + 77),
    ]
    .into_iter()
    .enumerate()
    .map(|(seed, (name, len))| (name, sample(len, seed)))
    .collect()
}

fn one_folder(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let members: Vec<(&str, &[u8])> = members
        .iter()
        .map(|(name, bytes)| (*name, &bytes[..]))
        .collect();
    multirun::archive(&members)
}

/// What a walk handed over, put together as its contract says it may be.
#[derive(Default, PartialEq)]
struct Heard {
    /// The bytes of each entry begun, and how many of them came.
    files: std::collections::BTreeMap<usize, (Vec<u8>, usize)>,
    begun: Vec<usize>,
    ended: Vec<usize>,
}

fn take(heard: &mut Heard, event: UnorderedEntry<'_>) {
    match event {
        UnorderedEntry::Begin { file_index, entry } => {
            let bytes = vec![0; entry.size as usize];
            assert!(heard.files.insert(file_index, (bytes, 0)).is_none());
            heard.begun.push(file_index);
        }
        UnorderedEntry::Data {
            file_index,
            offset,
            bytes,
        } => {
            assert!(!heard.ended.contains(&file_index), "bytes after an end");
            let (file, got) = heard.files.get_mut(&file_index).expect("begun");
            let at = offset as usize;
            file[at..at + bytes.len()].copy_from_slice(bytes);
            *got += bytes.len();
        }
        UnorderedEntry::End { file_index } => {
            let (file, got) = &heard.files[&file_index];
            assert_eq!(*got, file.len(), "file {file_index} ended early");
            assert!(!heard.ended.contains(&file_index));
            heard.ended.push(file_index);
        }
    }
}

fn by_offset(reader: &mut Reader) -> (Heard, Result<(), Error>) {
    let mut heard = Heard::default();
    let result = reader.for_each_entries_by_offset(|event| {
        take(&mut heard, event);
        Ok(true)
    });
    (heard, result)
}

fn in_order(reader: &mut Reader) -> (Heard, Result<(), Error>) {
    let mut heard = Heard::default();
    let result = reader.for_each_entries_unordered(|event| {
        take(&mut heard, event);
        Ok(true)
    });
    (heard, result)
}

/// Both walks of `reader`, which must succeed and give the same files.
fn assert_same(reader: &mut Reader, what: &str) -> Heard {
    let (got, result) = by_offset(reader);
    result.unwrap_or_else(|error| panic!("{what}: {error:?}"));
    let (want, result) = in_order(reader);
    result.unwrap();
    assert!(got.files == want.files, "{what}");
    let sorted = |ended: &[usize]| {
        let mut ended = ended.to_vec();
        ended.sort_unstable();
        ended
    };
    assert_eq!(sorted(&got.ended), sorted(&want.ended), "{what}");
    assert_eq!(got.ended.len(), reader.archive.files.len(), "{what}");
    got
}

fn place(error: &Error) -> (usize, u64, BlockErrorKind) {
    match error {
        Error::BlockDecode {
            block_index,
            packed_offset,
            kind,
            ..
        } => (*block_index, *packed_offset, *kind),
        other => panic!("{other:?}"),
    }
}

#[test]
fn several_files_of_one_folder_match_the_walk_in_order() {
    let members = members();
    let bytes = one_folder(&members);
    for threads in [1, 2, 3, 16] {
        for limit in [u64::MAX, 1 << 30, 16 << 20, 6 << 20] {
            let mut reader = open(&bytes, threads, limit);
            let what = format!("threads={threads} limit={limit}");
            if threads > 1 && limit >= 1 << 30 {
                let ring = reader.ring_folder(0).expect(&what);
                assert_eq!(ring.workers, ring.runs.len().min(threads as usize));
            }
            let heard = assert_same(&mut reader, &what);
            assert_eq!(heard.begun, [0, 1, 2, 3, 4, 5], "{what}");
            assert_eq!(heard.ended, [0, 1, 2, 3, 4, 5], "{what}");
            for (index, (_, bytes)) in members.iter().enumerate() {
                assert!(heard.files[&index].0 == *bytes, "{what}");
            }
        }
    }
}

#[test]
fn a_limit_sets_the_workers_and_covers_what_they_hold() {
    use lzma_turbo::{LzmaEncProps, encode_lzma2};

    let data = vec![7u8; 36 * MIB];
    let props = LzmaEncProps::new().with_level(1).with_dict_size(1 << 16);
    let mut packed = Vec::new();
    let mut property = 0;
    for run in data.chunks(6 * MIB) {
        let (prop, mut bytes) = encode_lzma2(run, &props).unwrap();
        assert_eq!(bytes.pop(), Some(0));
        packed.extend(bytes);
        property = prop;
    }
    packed.push(0);
    let bytes = multirun::archive_of(&[("member", &data)], property, &packed);

    // Two decoded runs fit 16 MiB in order, and four windows with theirs.
    for (limit, workers) in [(64usize, Some(6)), (16, Some(4)), (4, None)] {
        let limit = (limit * MIB) as u64;
        let mut reader = open(&bytes, 8, limit);
        let ring = reader.ring_folder(0);
        assert_eq!(ring.as_ref().map(|ring| ring.workers), workers);
        if let Some(ring) = ring {
            let window = ring
                .runs
                .iter()
                .map(|run| run.memory_required().unwrap())
                .max()
                .unwrap();
            let each = window + (queue_bytes(ring.piece) + ring.piece) as u64;
            assert!(ring.workers as u64 * each + ring.piece as u64 <= limit);
        }
        assert_same(&mut reader, &format!("limit={limit}"));
    }
}

/// An archive with a folder of each kind: several files with empty ones
/// between them, stored, one large file, and two small ones; then
/// entries of no folder.
fn mixed() -> Vec<u8> {
    let mut lzma2 = Lzma2Options::from_level_mt(1, 2, MIB as u64);
    lzma2.set_dictionary_size(1 << 16);
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_content_methods(vec![lzma2.into()]);
    let solid = [3 * MIB, 0, 100, 0, 2 * MIB + 9];
    writer
        .push_archive_entries(
            (0..solid.len())
                .map(|n| ArchiveEntry::new_file(&format!("solid/{n}")))
                .collect(),
            solid
                .iter()
                .enumerate()
                .map(|(n, &len)| SourceReader::new(Cursor::new(sample(len, n))))
                .collect(),
        )
        .unwrap();
    for (name, method, len) in [
        ("stored", EncoderMethod::COPY, MIB + 3),
        ("large", EncoderMethod::LZMA2, 5 * MIB + 1),
        ("small-1", EncoderMethod::LZMA2, 1000),
        ("small-2", EncoderMethod::LZMA2, 2000),
    ] {
        if method == EncoderMethod::COPY {
            writer.set_content_methods(vec![method.into()]);
        } else {
            let mut lzma2 = Lzma2Options::from_level_mt(1, 2, MIB as u64);
            lzma2.set_dictionary_size(1 << 16);
            writer.set_content_methods(vec![lzma2.into()]);
        }
        writer
            .push_archive_entry(
                ArchiveEntry::new_file(name),
                Some(Cursor::new(sample(len, name.len()))),
            )
            .unwrap();
    }
    writer
        .push_archive_entry(ArchiveEntry::new_directory("dir"), None::<&[u8]>)
        .unwrap();
    writer
        .push_archive_entry(ArchiveEntry::new_file("empty"), None::<&[u8]>)
        .unwrap();
    writer.finish().unwrap().into_inner()
}

#[test]
fn a_whole_archive_is_walked_whatever_its_folders_are() {
    let bytes = mixed();
    for threads in [1, 4] {
        for limit in [u64::MAX, 64 << 20, 8 << 20] {
            let mut reader = open(&bytes, threads, limit);
            if limit == u64::MAX {
                let rings: Vec<bool> = (0..reader.archive.blocks.len())
                    .map(|block| reader.ring_folder(block).is_some())
                    .collect();
                // Built unthreaded, the writer makes one solid LZMA2
                // stream, which has one run and nothing to share.
                let runs = !cfg!(sevenz_turbo_unthreaded);
                assert_eq!(rings, [runs, false, runs, false, false]);
            }
            assert_same(&mut reader, &format!("threads={threads} limit={limit}"));
        }
    }
}

/// The two walks take turns, so each has the limit to itself: a decoder's
/// buffers that the one in order keeps between its folders are gone before
/// a ring is allocated.
#[test]
fn nothing_of_the_walk_in_order_is_held_beside_the_rings() {
    let mut lzma2 = Lzma2Options::from_level_mt(1, 2, MIB as u64);
    lzma2.set_dictionary_size(1 << 16);
    let delta = EncoderConfiguration::from(DeltaOptions::from_distance(4));
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    for (n, (filtered, len)) in [
        (false, 9 * MIB),
        (true, 3 * MIB + 7),
        (false, 1000),
        (false, 8 * MIB + 1),
    ]
    .into_iter()
    .enumerate()
    {
        let mut methods = vec![EncoderConfiguration::from(lzma2.clone())];
        if filtered {
            methods.push(delta.clone());
        }
        writer.set_content_methods(methods);
        writer
            .push_archive_entry(
                ArchiveEntry::new_file(&n.to_string()),
                Some(Cursor::new(sample(len, n))),
            )
            .unwrap();
    }
    let bytes = writer.finish().unwrap().into_inner();
    // Fewer folders than threads, so that none is decoded beside another,
    // and every limit holds the eight windows.
    for limit in [u64::MAX, 64 << 20, 32 << 20] {
        let mut reader = open(&bytes, 8, limit);
        let rings: Vec<bool> = (0..4)
            .map(|block| reader.ring_folder(block).is_some())
            .collect();
        // A build without threads plans no rings, and walks in order.
        let runs = !cfg!(sevenz_turbo_unthreaded);
        assert_eq!(rings, [runs, false, false, runs], "{limit}");
        let slot = Arc::clone(&reader.reader_slot);
        let mut ringed = 0;
        reader
            .for_each_entries_by_offset(|event| {
                if let UnorderedEntry::Data { file_index, .. } = event
                    && rings[file_index]
                {
                    ringed += 1;
                    assert_eq!(slot.parked_bytes(), 0);
                }
                Ok(true)
            })
            .unwrap();
        assert_eq!(ringed > 0, runs);
        assert_same(&mut reader, &format!("limit={limit}"));
    }
}

#[test]
fn chosen_folders_match_the_same_folders_in_order() {
    let mut reader = open(&mixed(), 4, u64::MAX);
    for folders in [&[][..], &[2], &[1, 0], &[4, 2, 1, 2], &[0, 1, 2, 3, 4]] {
        let mut got = Heard::default();
        reader
            .for_each_entries_by_offset_in(folders, |event| {
                take(&mut got, event);
                Ok(true)
            })
            .unwrap();
        let mut want = Heard::default();
        reader
            .for_each_entries_unordered_in(folders, |event| {
                take(&mut want, event);
                Ok(true)
            })
            .unwrap();
        assert!(got.files == want.files, "{folders:?}");
        assert_eq!(got.ended.len(), want.ended.len(), "{folders:?}");
    }
    let past = reader.for_each_entries_by_offset_in(&[0, 5], |_| panic!("decoded"));
    assert!(matches!(past, Err(Error::FileNotFound)));
}

#[test]
fn a_reader_that_cannot_hands_everything_over_in_order() {
    let bytes = one_folder(&members());
    let settings: [Setting; 5] = [
        ("input not complete", |reader| {
            reader.set_input_complete(false)
        }),
        ("no positional source", |reader| {
            reader.clear_positional_source()
        }),
        ("no checks", |reader| reader.set_verify_checksums(false)),
        ("a block hook", |reader| {
            reader.set_block_complete_hook(|_| {})
        }),
        ("one thread", |reader| reader.set_threads(1)),
    ];
    for (what, set) in settings {
        let mut reader = open(&bytes, 4, u64::MAX);
        set(&mut reader);
        assert!(!reader.rings_allowed(), "{what}");
        let mut next = std::collections::BTreeMap::<usize, u64>::new();
        reader
            .for_each_entries_by_offset(|event| {
                if let UnorderedEntry::Data {
                    file_index,
                    offset,
                    bytes,
                } = event
                {
                    let next = next.entry(file_index).or_default();
                    assert_eq!(*next, offset, "{what}");
                    *next += bytes.len() as u64;
                }
                Ok(true)
            })
            .unwrap();
        assert_eq!(next.len(), 6, "{what}");
    }
}

#[test]
fn a_corrupt_run_fails_as_in_order_after_the_files_before_it() {
    let mut bytes = one_folder(&members());
    let run = open(&bytes, 4, u64::MAX).ring_folder(0).unwrap().runs[5].packed_range();
    // A chunk's range coder starts with a zero byte, behind a header of
    // six; anything else is corrupt.
    let at = run.offset as usize + 6;
    assert_eq!(bytes[at], 0);
    bytes[at] = 1;
    for threads in [2, 16] {
        let mut reader = open(&bytes, threads, u64::MAX);
        assert!(reader.ring_folder(0).is_some());
        let (heard, got) = by_offset(&mut reader);
        let (_, want) = in_order(&mut reader);
        assert_eq!(place(&got.unwrap_err()), place(&want.unwrap_err()));
        // Run 5 is in the last file.
        assert_eq!(heard.ended, [0, 1, 2, 3, 4]);
    }
}

#[test]
fn a_truncated_or_unframed_folder_fails_as_in_order() {
    let bytes = one_folder(&members());
    let packed = open(&bytes, 4, u64::MAX)
        .archive
        .block_pack_streams(0)
        .remove(0);
    let mut short = bytes.clone();
    short.truncate((packed.offset + packed.size / 2) as usize);
    let mut unframed = bytes.clone();
    // The end marker, which no scan finds the end of the folder without.
    unframed[(packed.offset + packed.size - 1) as usize] = 0x7f;
    for source in [short, unframed] {
        let damaged = || {
            let mut reader = open(&bytes, 4, u64::MAX);
            reader.set_positional_source(source.clone());
            reader.source = Cursor::new(source.clone());
            reader
        };
        assert!(damaged().ring_folder(0).is_none());
        let (_, got) = by_offset(&mut damaged());
        let (_, want) = in_order(&mut damaged());
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
        assert!(got.is_err());
    }
}

#[test]
fn a_wrong_checksum_is_reported_and_its_file_never_ends() {
    let bytes = one_folder(&members());
    for wrong in 0..6 {
        let mut reader = open(&bytes, 4, u64::MAX);
        reader.archive.files[wrong].crc ^= 1;
        assert!(reader.ring_folder(0).is_some());
        let (heard, got) = by_offset(&mut reader);
        let (_, want) = in_order(&mut reader);
        let got = got.unwrap_err();
        assert_eq!(place(&got), place(&want.unwrap_err()));
        assert_eq!(place(&got).2, BlockErrorKind::ChecksumMismatch);
        assert_eq!(heard.ended, (0..wrong).collect::<Vec<_>>());
    }
    // The folder's own, which the last file waits for.
    let mut reader = open(&bytes, 4, u64::MAX);
    reader.archive.blocks[0].has_crc = true;
    reader.archive.blocks[0].crc = 1;
    let (heard, got) = by_offset(&mut reader);
    assert_eq!(place(&got.unwrap_err()).2, BlockErrorKind::ChecksumMismatch);
    assert_eq!(heard.ended, [0, 1, 2, 3, 4]);
}

#[test]
fn the_callback_stops_the_walk_with_its_own_answer() {
    let bytes = one_folder(&members());
    let mut total = 0;
    open(&bytes, 4, u64::MAX)
        .for_each_entries_by_offset(|_| {
            total += 1;
            Ok(true)
        })
        .unwrap();
    for at in [1, 2, 5, total / 2, total] {
        let mut reader = open(&bytes, 4, u64::MAX);
        let mut heard = 0;
        reader
            .for_each_entries_by_offset(|_| {
                heard += 1;
                Ok(heard < at)
            })
            .unwrap();
        assert_eq!(heard, at);
        let mut heard = 0;
        let error = reader
            .for_each_entries_by_offset(|_| {
                heard += 1;
                if heard < at {
                    Ok(true)
                } else {
                    Err(Error::FileNotFound)
                }
            })
            .unwrap_err();
        assert!(matches!(error, Error::FileNotFound));
        assert_eq!(heard, at);
    }
}

/// An encrypted folder of the files of [`members`]' sizes.
#[cfg(feature = "aes256")]
fn encrypted_folder() -> Vec<u8> {
    let files: Vec<(&str, Vec<u8>)> = members()
        .into_iter()
        .enumerate()
        .map(|(seed, (name, bytes))| (name, encrypted::sample(bytes.len(), seed as u32)))
        .collect();
    let files: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(name, bytes)| (*name, &bytes[..]))
        .collect();
    encrypted::write(&[(&files, vec![encrypted::aes(1), encrypted::runs()])])
}

#[cfg(feature = "aes256")]
fn open_as(bytes: &[u8], password: &str, threads: u32, limit: u64) -> Reader {
    let mut reader = open(bytes, threads, limit);
    reader.password = password.into();
    reader
}

/// Both walks of a folder no rings take fail, and the same way.
#[cfg(feature = "aes256")]
fn assert_refused_as_in_order(open: impl Fn() -> Reader, what: &str) {
    let mut reader = open();
    assert!(reader.ring_folder(0).is_none(), "{what}");
    let (_, got) = by_offset(&mut reader);
    assert_eq!(reader.folders_decoded_by_offset(), 0, "{what}");
    let (_, want) = in_order(&mut open());
    assert_eq!(format!("{got:?}"), format!("{want:?}"), "{what}");
    assert!(got.is_err(), "{what}");
}

// Built unthreaded, the writer makes one LZMA2 run, which nothing shares.
#[cfg(all(feature = "aes256", not(sevenz_turbo_unthreaded)))]
#[test]
fn encrypted_folders_match_the_walk_in_order() {
    let several = encrypted_folder();
    let one = encrypted::sample(5 * MIB + 9, 7);
    let one = encrypted::write(&[(&[("one", &one)], vec![encrypted::aes(1), encrypted::runs()])]);
    for (bytes, files) in [(&several, 6), (&one, 1)] {
        for threads in [1, 2, 3, 16] {
            for limit in [u64::MAX, 1 << 30, 16 << 20, 8 << 20] {
                let mut reader = open_as(bytes, "pass", threads, limit);
                let what = format!("files={files} threads={threads} limit={limit}");
                let ring = reader.ring_folder(0);
                if threads > 1 && limit >= 1 << 30 {
                    let ring = ring.as_ref().expect(&what);
                    assert_eq!(ring.workers, ring.runs.len().min(threads as usize));
                }
                if let Some(ring) = ring {
                    let window = ring
                        .runs
                        .iter()
                        .map(|run| run.memory_required().unwrap())
                        .max()
                        .unwrap();
                    let each =
                        window + CIPHER_BYTES + (queue_bytes(ring.piece) + ring.piece) as u64;
                    let held = ring.workers as u64 * each + ring.piece as u64;
                    assert!(held <= limit, "{what}");
                }
                let heard = assert_same(&mut reader, &what);
                assert_eq!(heard.ended, (0..files).collect::<Vec<_>>(), "{what}");
                let taken = reader.folders_decoded_by_offset();
                if threads == 1 {
                    assert_eq!(taken, 0, "{what}");
                } else if limit >= 1 << 30 {
                    assert_eq!(taken, 1, "{what}");
                }
                let keys = reader.password.key_cache.lock().unwrap().derivations;
                assert_eq!(keys, 1, "{what}");
            }
        }
    }
}

// Built unthreaded, the writer makes one LZMA2 run, which nothing shares.
#[cfg(all(feature = "aes256", not(sevenz_turbo_unthreaded)))]
#[test]
fn damaged_ciphertext_fails_as_in_order_after_the_files_before_it() {
    let bytes = encrypted_folder();
    let ring = open_as(&bytes, "pass", 4, u64::MAX).ring_folder(0).unwrap();
    assert_eq!(ring.packed_offset, 32);
    // Runs 5 and 0, which are in the last file and the first.
    for (run, ended) in [(5, 5), (0, 0)] {
        let mut bytes = bytes.clone();
        let inside = ring.runs[run].packed_range().offset + 1024;
        bytes[32 + inside as usize / 16 * 16] ^= 1;
        for threads in [2, 16] {
            let mut reader = open_as(&bytes, "pass", threads, u64::MAX);
            assert!(reader.ring_folder(0).is_some());
            let (heard, got) = by_offset(&mut reader);
            assert_eq!(reader.folders_decoded_by_offset(), 1);
            let (_, want) = in_order(&mut reader);
            let got = place(&got.unwrap_err());
            assert_eq!(got, place(&want.unwrap_err()));
            assert_eq!(got.2, BlockErrorKind::Password);
            assert!(heard.ended.len() <= ended, "{:?}", heard.ended);
        }
    }
    // A checksum that is not the files'.
    for wrong in [0, 2, 5] {
        let mut reader = open_as(&bytes, "pass", 4, u64::MAX);
        reader.archive.files[wrong].crc ^= 1;
        let (heard, got) = by_offset(&mut reader);
        let (_, want) = in_order(&mut reader);
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
        assert_eq!(place(&got.unwrap_err()).2, BlockErrorKind::Password);
        assert_eq!(heard.ended, (0..wrong).collect::<Vec<_>>());
    }
}

#[cfg(feature = "aes256")]
#[test]
fn encrypted_folders_no_rings_take_are_refused_as_in_order() {
    let bytes = encrypted_folder();
    for password in ["", "another"] {
        assert_refused_as_in_order(
            || open_as(&bytes, password, 4, u64::MAX),
            &format!("password {password:?}"),
        );
    }
    let whole = open_as(&bytes, "pass", 4, u64::MAX).archive.pack_sizes[0];
    let coder = |archive: &Archive| {
        archive.blocks[0]
            .coders
            .iter()
            .position(|coder| coder.encoder_method_id() == EncoderMethod::ID_AES256_SHA256)
            .unwrap()
    };
    for cut in [whole / 2, whole - 1] {
        let mut short = bytes.clone();
        short.truncate((32 + cut) as usize);
        assert_refused_as_in_order(
            || {
                let mut reader = open_as(&bytes, "pass", 4, u64::MAX);
                reader.set_positional_source(short.clone());
                reader.source = Cursor::new(short.clone());
                reader
            },
            &format!("source cut at {cut}"),
        );
        // The same declared by the header, which is whole blocks or not.
        assert_refused_as_in_order(
            || {
                let mut reader = open_as(&bytes, "pass", 4, u64::MAX);
                reader.archive.pack_sizes[0] = cut;
                reader
            },
            &format!("packed size {cut}"),
        );
    }
    type Tamper = fn(&mut Block, usize);
    let hostile: [(&str, Tamper); 3] = [
        ("a work factor past the ceiling", |block, aes| {
            let first = &mut block.coders[aes].properties_mut()[0];
            *first = *first & 0xc0 | 62;
        }),
        ("another work factor", |block, aes| {
            block.coders[aes].properties_mut()[0] ^= 1;
        }),
        ("half of the stream decrypted", |block, aes| {
            block.unpack_sizes_mut()[aes] /= 2;
        }),
    ];
    for (what, tamper) in hostile {
        assert_refused_as_in_order(
            || {
                let mut reader = open_as(&bytes, "pass", 4, u64::MAX);
                let aes = coder(&reader.archive);
                tamper(&mut reader.archive.blocks[0], aes);
                reader
            },
            what,
        );
    }
    // More decrypted than there is ciphertext, which the walk in order
    // need not mind: whatever it says is said here.
    let open = || {
        let mut reader = open_as(&bytes, "pass", 4, u64::MAX);
        let aes = coder(&reader.archive);
        reader.archive.blocks[0].unpack_sizes_mut()[aes] = u64::MAX;
        reader
    };
    assert!(open().ring_folder(0).is_none());
    let (got, result) = by_offset(&mut open());
    let (want, expected) = in_order(&mut open());
    assert_eq!(format!("{result:?}"), format!("{expected:?}"));
    assert!(got.files == want.files);
}

#[cfg(feature = "aes256")]
#[test]
fn encrypted_folders_of_other_shapes_come_in_order() {
    use crate::encoder_options::DeltaOptions;

    let data = encrypted::sample(4 * MIB + 3, 5);
    let (aes, runs) = (|| encrypted::aes(1), encrypted::runs);
    for (what, methods) in [
        (
            "a filter above",
            vec![aes(), runs(), DeltaOptions::from_distance(4).into()],
        ),
        ("AES above", vec![runs(), aes()]),
        ("AES alone", vec![aes()]),
        ("stored", vec![aes(), EncoderMethod::COPY.into()]),
    ] {
        let bytes = encrypted::write(&[(&[("file", &data)], methods)]);
        let mut reader = open_as(&bytes, "pass", 4, u64::MAX);
        assert!(reader.ring_folder(0).is_none(), "{what}");
        let heard = assert_same(&mut reader, what);
        assert!(heard.files[&0].0 == data, "{what}");
        assert_eq!(reader.folders_decoded_by_offset(), 0, "{what}");
    }
}

/// Planning ahead derives no key twice, which the caller's budget of
/// rounds would be charged for.
// Built unthreaded, the writer makes one LZMA2 run, which nothing shares.
#[cfg(all(feature = "aes256", not(sevenz_turbo_unthreaded)))]
#[test]
fn many_keys_are_each_derived_once() {
    let data = encrypted::sample(9 * MIB, 5);
    for (keys, rings) in [(4u8, 4), (5, 0)] {
        let files = [("file", &data[..])];
        let folders: Vec<_> = (0..keys)
            .map(|salt| (&files[..], vec![encrypted::aes(salt), encrypted::runs()]))
            .collect();
        let bytes = encrypted::write(&folders);
        // More threads than folders, which then go one by one.
        let mut reader = open_as(&bytes, "pass", 8, u64::MAX);
        reader.limits.max_aes_kdf_rounds = u64::from(keys) << encrypted::POWER;
        let (heard, result) = by_offset(&mut reader);
        result.unwrap();
        assert!(heard.files.values().all(|(file, _)| *file == data));
        assert_eq!(heard.ended.len(), usize::from(keys));
        assert_eq!(reader.folders_decoded_by_offset(), rings);
    }
}
