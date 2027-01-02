use super::*;
use crate::encoder_options::{DeltaOptions, Lzma2Options};
use crate::{ArchiveWriter, BlockErrorKind, EncoderConfiguration, NtTime, SourceReader};
use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::PathBuf;

const MIB: usize = 1 << 20;
/// Whether the writer cuts an LZMA2 stream into runs.
const RUNS: bool = !cfg!(sevenz_turbo_unthreaded);

type Reader = ArchiveReader<Cursor<Vec<u8>>>;
type Member = (ArchiveEntry, Vec<u8>);
type Folder = (Vec<Member>, Vec<EncoderConfiguration>);
/// A file's bytes, time and mode; `None` for a directory.
type Tree = BTreeMap<PathBuf, Option<(Vec<u8>, std::time::SystemTime, u32)>>;

/// Bytes that compress, different for every seed.
fn sample(len: usize, seed: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 29) ^ (i >> 7) ^ (i >> 19) ^ (seed * 77)) as u8)
        .collect()
}

/// A file with a time and a mode of its own.
fn member(name: &str, len: usize, seed: usize) -> Member {
    let mut entry = ArchiveEntry::new_file(name);
    entry.has_last_modified_date = true;
    entry.last_modified_date = NtTime::new(133_000_000_000_000_000 + seed as u64 * 10_000_000);
    entry.has_windows_attributes = true;
    let mode = [0o100_644, 0o100_444, 0o100_755, 0o100_600][seed % 4];
    entry.windows_attributes = mode << 16 | 0x8000;
    (entry, sample(len, seed))
}

/// LZMA2 in runs of 1 MiB behind a dictionary of 64 KiB.
fn runs() -> EncoderConfiguration {
    let mut lzma2 = Lzma2Options::from_level_mt(1, 2, MIB as u64);
    lzma2.set_dictionary_size(1 << 16);
    lzma2.into()
}

/// The coders of a folder, above AES if `encrypted`.
fn coders(encrypted: bool, above: Vec<EncoderConfiguration>) -> Vec<EncoderConfiguration> {
    #[cfg(feature = "aes256")]
    if encrypted {
        let mut methods = vec![super::super::super::by_offset::encrypted::aes(1)];
        methods.extend(above);
        return methods;
    }
    assert!(!encrypted);
    above
}

fn write(folders: &[Folder], loose: Vec<ArchiveEntry>) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    #[cfg(feature = "aes256")]
    writer.set_encrypt_header(false);
    for (members, methods) in folders {
        writer.set_content_methods(methods.clone());
        writer
            .push_archive_entries(
                members.iter().map(|(entry, _)| entry.clone()).collect(),
                members
                    .iter()
                    .map(|(_, bytes)| SourceReader::new(Cursor::new(bytes.clone())))
                    .collect(),
            )
            .unwrap();
    }
    for entry in loose {
        writer.push_archive_entry(entry, None::<&[u8]>).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn loose() -> Vec<ArchiveEntry> {
    vec![
        ArchiveEntry::new_directory("dir"),
        ArchiveEntry::new_directory("solid/below"),
        member("dir/empty", 0, 9).0,
    ]
}

fn open(bytes: &[u8], threads: u32, limit: u64) -> Reader {
    let mut reader = ArchiveReader::new(Cursor::new(bytes.to_vec()), "pass".into()).unwrap();
    reader.set_positional_source(bytes.to_vec());
    reader.set_input_complete(true);
    reader.set_threads(threads);
    reader.limits.memory_limit_bytes = limit;
    reader
}

fn tree(root: &Path) -> Tree {
    let mut found = Tree::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for item in std::fs::read_dir(dir).unwrap() {
            let path = item.unwrap().path();
            let name = path.strip_prefix(root).unwrap().to_path_buf();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                found.insert(name, None);
                dirs.push(path);
                continue;
            }
            #[cfg(unix)]
            let mode = std::os::unix::fs::MetadataExt::mode(&meta);
            #[cfg(not(unix))]
            let mode = 0;
            let bytes = std::fs::read(&path).unwrap();
            found.insert(name, Some((bytes, meta.modified().unwrap(), mode)));
        }
    }
    found
}

/// What one extraction came to, what it left, and how many folders went by
/// offset.
fn extract(reader: &mut Reader) -> (Result<(), Error>, Tree, u64) {
    let before = reader.folders_decoded_by_offset();
    let dest = tempfile::tempdir().unwrap();
    let result = reader.extract_to(dest.path());
    let taken = reader.folders_decoded_by_offset() - before;
    (result, tree(dest.path()), taken)
}

/// Extracts with `reader` twice, the second time in order.
fn both(reader: &mut Reader) -> [(Result<(), Error>, Tree, u64); 2] {
    let ring = extract(reader);
    reader.clear_positional_source();
    let ordered = extract(reader);
    assert_eq!(ordered.2, 0);
    [ring, ordered]
}

/// Both routes give one tree, and `rings` folders go by offset where no
/// limit says otherwise.
fn assert_same(bytes: &[u8], rings: u64, what: &str) {
    for threads in [1, 2, 4, 16] {
        for limit in [u64::MAX, 64 << 20, 12 << 20] {
            let what = format!("{what} threads={threads} limit={limit}");
            let [ring, ordered] = both(&mut open(bytes, threads, limit));
            ring.0.expect(&what);
            ordered.0.expect(&what);
            assert!(ring.1 == ordered.1, "{what}: the trees differ");
            let most = if threads > 1 && RUNS { rings } else { 0 };
            if limit == u64::MAX {
                assert_eq!(ring.2, most, "{what}");
            } else {
                assert!(ring.2 <= most, "{what}");
            }
        }
    }
}

fn encrypted_or_not() -> impl Iterator<Item = bool> {
    [false, cfg!(feature = "aes256")]
        .into_iter()
        .take(1 + usize::from(cfg!(feature = "aes256")))
}

/// Files smaller than a run, as long as one, ending where one does and
/// crossing several, with empty ones between them and more of them in one
/// run than are held open.
fn solid() -> Vec<Member> {
    let mut sizes = vec![10, 0, MIB - 10, MIB, 0, 2 * MIB + 5];
    sizes.extend((0..3 * MAX_OPEN_FILES).map(|n| if n % 7 == 0 { 0 } else { 5000 + n }));
    sizes.extend([3 * MIB, 1, 0, 2 * MIB]);
    sizes
        .into_iter()
        .enumerate()
        .map(|(n, len)| member(&format!("solid/{}/{n}", n / 50), len, n))
        .collect()
}

/// A folder of each kind, each too large to be decoded beside others but
/// for the stored one and the last two.
fn mixed(encrypted: bool) -> Vec<u8> {
    let large = |name: &str, seed| vec![member(name, 9 * MIB + seed, seed)];
    let coders = |above| coders(encrypted, above);
    write(
        &[
            (solid(), coders(vec![runs()])),
            (
                vec![member("stored", MIB, 1)],
                coders(vec![EncoderMethod::COPY.into()]),
            ),
            (large("large", 2), coders(vec![runs()])),
            (
                large("filtered", 3),
                coders(vec![runs(), DeltaOptions::from_distance(4).into()]),
            ),
            (
                vec![member("solid/0/0", 9 * MIB, 5), member("late/b", 100, 6)],
                coders(vec![runs()]),
            ),
            (vec![member("small-1", 1000, 7)], coders(vec![runs()])),
            (vec![member("small-2", 2000, 8)], coders(vec![runs()])),
        ],
        loose(),
    )
}

#[test]
fn one_file_beside_entries_of_no_folder_goes_by_offset() {
    for encrypted in encrypted_or_not() {
        let folder = (
            vec![member("nested/file", 5 * MIB + 9, 3)],
            coders(encrypted, vec![runs()]),
        );
        let bytes = write(&[folder], loose());
        assert_same(&bytes, 1, &format!("encrypted={encrypted}"));
    }
}

#[test]
fn a_folder_of_many_files_goes_by_offset() {
    for encrypted in encrypted_or_not() {
        let folder = (solid(), coders(encrypted, vec![runs()]));
        let bytes = write(&[folder], loose());
        let rings = u64::from(cfg!(unix));
        assert_same(&bytes, rings, &format!("encrypted={encrypted}"));
    }
}

#[test]
fn folders_of_every_kind_follow_each_other() {
    for encrypted in encrypted_or_not() {
        let bytes = mixed(encrypted);
        let rings = if cfg!(unix) { 3 } else { 2 };
        assert_same(&bytes, rings, &format!("encrypted={encrypted}"));
    }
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

/// Both routes fail at one place. Where the checksum of file `wrong` is
/// what fails, those before it are the same and it has all its bytes; its
/// time is set by the route, and the coders, that compare it afterwards.
fn assert_fails_alike(reader: &mut Reader, wrong: Option<usize>, what: &str) {
    let paths: Vec<PathBuf> = reader.archive.files[..wrong.map_or(0, |wrong| wrong + 1)]
        .iter()
        .map(|file| file.name().into())
        .collect();
    let [ring, ordered] = both(reader);
    assert_eq!(
        place(&ring.0.unwrap_err()),
        place(&ordered.0.unwrap_err()),
        "{what}"
    );
    let Some((wrong, before)) = paths.split_last() else {
        return;
    };
    for path in before {
        assert!(ring.1[path] == ordered.1[path], "{what} {path:?}");
    }
    let bytes = |tree: &Tree| tree[wrong].as_ref().unwrap().0.clone();
    assert!(bytes(&ring.1) == bytes(&ordered.1), "{what} {wrong:?}");
}

#[test]
fn a_wrong_checksum_fails_as_in_order_with_the_files_before_it_written() {
    for encrypted in encrypted_or_not() {
        let folder = (solid(), coders(encrypted, vec![runs()]));
        let bytes = write(&[folder], loose());
        let last = solid().len() - 1;
        for wrong in [0, 2, 5, 40, last] {
            for threads in [2, 16] {
                let mut reader = open(&bytes, threads, u64::MAX);
                reader.archive.files[wrong].crc ^= 1;
                let what = format!("encrypted={encrypted} wrong={wrong} threads={threads}");
                assert_fails_alike(&mut reader, Some(wrong), &what);
            }
        }
        let mut reader = open(&bytes, 4, u64::MAX);
        reader.archive.blocks[0].has_crc = true;
        reader.archive.blocks[0].crc = 1;
        assert_fails_alike(&mut reader, Some(last), &format!("encrypted={encrypted}"));
    }
    // In one folder among others, which the error names.
    let bytes = mixed(false);
    for block in [0, 2, 4] {
        let mut reader = open(&bytes, 4, u64::MAX);
        let file = reader.archive.stream_map.block_first_file_index[block];
        reader.archive.files[file].crc ^= 1;
        assert_fails_alike(&mut reader, None, &format!("block={block}"));
    }
}

#[test]
fn damaged_input_fails_as_in_order() {
    let bytes = mixed(false);
    for block in [0, 2] {
        let packed = open(&bytes, 4, u64::MAX)
            .archive
            .block_pack_streams(block)
            .remove(0);
        // The first chunk's range coder starts with a zero byte, behind a
        // header of six; anything else is corrupt.
        let mut corrupt = bytes.clone();
        let at = packed.offset as usize + 6;
        assert_eq!(corrupt[at], 0);
        corrupt[at] = 1;
        let mut short = bytes.clone();
        short.truncate((packed.offset + packed.size / 2) as usize);
        for (what, source) in [("corrupt", corrupt), ("short", short)] {
            let mut reader = open(&bytes, 4, u64::MAX);
            reader.source = Cursor::new(source.clone());
            reader.set_positional_source(source);
            assert_fails_alike(&mut reader, None, &format!("{what} block={block}"));
        }
    }
}

/// Directories where files are to go stop either route at the first of
/// them, with the error the file system gave and the files before it
/// written, whichever's bytes come first.
#[test]
fn a_destination_that_fails_partway_ends_the_extraction() {
    let members = solid();
    let bytes = write(&[(members.clone(), vec![runs()])], loose());
    for threads in [2, 16] {
        let mut reader = open(&bytes, threads, u64::MAX);
        let mut outcomes = Vec::new();
        for _ in 0..2 {
            let dest = tempfile::tempdir().unwrap();
            for taken in [30, members.len() - 1] {
                let path = dest.path().join(&members[taken].0.name);
                std::fs::create_dir_all(path.join("held")).unwrap();
            }
            let error = reader.extract_to(dest.path()).unwrap_err();
            let mut left = tree(dest.path());
            left.retain(|path, _| {
                let at = members
                    .iter()
                    .position(|(entry, _)| Path::new(entry.name()) == path);
                at.is_some_and(|at| at <= 30)
            });
            assert_eq!(left.len(), 31);
            outcomes.push((format!("{error:?}"), left));
            reader.clear_positional_source();
        }
        assert!(outcomes[0] == outcomes[1], "threads={threads}");
    }
}

/// Of entries of one name the last is kept, whichever's bytes come last.
#[test]
fn a_later_entry_of_one_name_replaces_the_earlier() {
    let mut members = solid();
    for (at, name) in [(70, 0), (71, 5), (90, 70), (200, 30)] {
        members[at].0.name = members[name].0.name.clone();
    }
    let bytes = write(&[(members, vec![runs()])], loose());
    for threads in [2, 16] {
        let [ring, ordered] = both(&mut open(&bytes, threads, u64::MAX));
        ring.0.unwrap();
        ordered.0.unwrap();
        assert!(ring.1 == ordered.1, "threads={threads}");
    }
}

#[cfg(unix)]
#[test]
fn what_is_kept_for_each_file_is_inside_the_limit() {
    let bytes = write(&[(solid(), vec![runs()])], Vec::new());
    let reader = open(&bytes, 4, 64 << 20);
    if RUNS {
        assert!(reader.ring_folder_beside(0, ENTRY_BYTES).is_some());
    }
    assert!(reader.ring_folder_beside(0, 1 << 20).is_none());
}

#[test]
fn names_that_can_be_one_file_are_not_distinct() {
    let files = |names: &[&str]| -> Vec<ArchiveEntry> {
        names
            .iter()
            .map(|name| ArchiveEntry::new_file(name))
            .collect()
    };
    assert!(few_and_distinct(&files(&["a", "b/a", "b/b"])));
    for names in [["a", "A"], ["b/a", "b\\a"], ["b/./a", "B/a"], ["a", "../a"]] {
        assert!(!few_and_distinct(&files(&names)), "{names:?}");
    }
    let many: Vec<String> = (0..=MAX_OPEN_FILES).map(|n| n.to_string()).collect();
    let many: Vec<&str> = many.iter().map(|name| &name[..]).collect();
    assert!(!few_and_distinct(&files(&many)));
    assert!(few_and_distinct(&files(&many[1..])));
}

/// An archive of files alone, which is all the sink reads of one.
#[cfg(unix)]
fn files_only(members: &[Member]) -> Archive {
    let files = members
        .iter()
        .map(|(entry, bytes)| ArchiveEntry {
            has_stream: true,
            size: bytes.len() as u64,
            ..entry.clone()
        })
        .collect();
    Archive {
        files,
        ..Archive::default()
    }
}

#[cfg(unix)]
fn begin(files: &mut RingFiles<'_, '_>, file_index: usize) -> Result<(), Error> {
    let entry = &files.archive.files[file_index];
    let taken = files.take(UnorderedEntry::Begin { file_index, entry });
    assert!(files.open.len() <= MAX_OPEN_FILES);
    taken.map(|go_on| assert!(go_on))
}

#[cfg(unix)]
fn data(
    files: &mut RingFiles<'_, '_>,
    file_index: usize,
    offset: usize,
    bytes: &[u8],
) -> Result<(), Error> {
    let taken = files.take(UnorderedEntry::Data {
        file_index,
        offset: offset as u64,
        bytes,
    });
    assert!(files.open.len() <= MAX_OPEN_FILES);
    taken.map(|go_on| assert!(go_on))
}

#[cfg(unix)]
fn many() -> Vec<Member> {
    (0..3 * MAX_OPEN_FILES)
        .map(|n| member(&format!("{}/{n}", n % 3), 100 + n, n))
        .collect()
}

/// Runs `body` on the sink of a fresh directory, and returns whether the
/// sink gave up.
#[cfg(unix)]
fn with_sink(members: &[Member], body: impl FnOnce(&mut RingFiles<'_, '_>, &Path)) -> (bool, Tree) {
    let dest = tempfile::tempdir().unwrap();
    let root = open_extract_root(dest.path()).unwrap();
    let mut into = Extraction {
        root: &root,
        last: LastParent::default(),
    };
    let archive = files_only(members);
    let mut files = RingFiles::new(&archive, &mut into);
    body(&mut files, dest.path());
    let gave_up = files.close();
    (gave_up, tree(dest.path()))
}

#[cfg(unix)]
fn closed(files: &RingFiles<'_, '_>) -> usize {
    let held = files.unfinished.values();
    held.filter(|file| matches!(file.held, Held::Closed(_)))
        .count()
}

#[cfg(unix)]
#[test]
fn a_file_is_there_from_its_first_bytes_and_open_until_its_last() {
    let members = many();
    let (gave_up, _) = with_sink(&members, |files, dest| {
        for index in 0..members.len() {
            begin(files, index).unwrap();
        }
        assert!(tree(dest).is_empty());
        for (index, (entry, bytes)) in members.iter().enumerate().rev() {
            data(files, index, 0, &bytes[..50]).unwrap();
            assert!(dest.join(entry.name()).is_file());
            assert_eq!(files.open, [index]);
            data(files, index, 50, &bytes[50..]).unwrap();
            assert!(files.open.is_empty() && files.unfinished.is_empty());
        }
    });
    assert!(!gave_up);
}

/// Buffers an earlier folder's decoder left parked are freed before a
/// folder's rings, which are planned against the whole memory limit.
#[test]
fn a_ring_folder_frees_what_an_earlier_folder_parked() {
    if !RUNS {
        return;
    }
    let bytes = write(&[(solid(), vec![runs()])], Vec::new());
    let mut reader = open(&bytes, 1, u64::MAX);
    reader
        .block_decoder(0)
        .unwrap()
        .for_each_entries(&mut |_, rd| {
            std::io::copy(rd, &mut std::io::sink())?;
            Ok(true)
        })
        .unwrap();
    assert!(reader.reader_slot.parked_bytes() > 0);
    reader.set_threads(4);
    let ring = reader.ring_folder_beside(0, ENTRY_BYTES).unwrap();
    let (started, outcome) = reader.decode_ring_folder(ring, &mut |_| {
        assert_eq!(reader.reader_slot.parked_bytes(), 0);
        Ok(true)
    });
    assert!(started && outcome.unwrap() == Some(true));
}

/// What makes a file cost no more here than in order: none is opened
/// twice, however many the runs in flight are ahead of each other.
#[cfg(unix)]
#[test]
fn no_file_of_a_folder_is_closed_before_its_last_bytes() {
    if !RUNS {
        return;
    }
    let bytes = write(&[(solid(), vec![runs()])], Vec::new());
    for threads in [2, 4, 16] {
        let reader = open(&bytes, threads, u64::MAX);
        let dest = tempfile::tempdir().unwrap();
        let root = open_extract_root(dest.path()).unwrap();
        let mut into = Extraction {
            root: &root,
            last: LastParent::default(),
        };
        let mut files = RingFiles::new(&reader.archive, &mut into);
        let ring = reader.ring_folder_beside(0, ENTRY_BYTES).unwrap();
        // Of each run being decoded the first, the last and the one its
        // bytes have come to, and one that reaches into a run to come.
        let most = 3 * threads as usize + 1;
        let (started, outcome) = reader.decode_ring_folder(ring, &mut |event| {
            let go_on = files.take(event)?;
            assert_eq!(closed(&files), 0);
            assert!(files.open.len() <= most, "{} open", files.open.len());
            Ok(go_on)
        });
        assert!(started && outcome.unwrap() == Some(true));
        assert!(files.unfinished.is_empty());
        assert!(!files.close());
    }
}

#[cfg(unix)]
#[test]
fn files_are_closed_and_opened_again_as_their_bytes_come() {
    let members = many();
    let (gave_up, late) = with_sink(&members, |files, _| {
        for index in 0..members.len() {
            begin(files, index).unwrap();
        }
        for second in [true, false] {
            for (index, (_, bytes)) in members.iter().enumerate().rev() {
                let (first, rest) = bytes.split_at(50);
                if second {
                    data(files, index, 50, rest).unwrap();
                } else {
                    data(files, index, 0, first).unwrap();
                }
            }
        }
        assert!(files.unfinished.is_empty() && files.open.is_empty());
    });
    assert!(!gave_up);
    let (_, in_order) = with_sink(&members, |files, _| {
        for (index, (_, bytes)) in members.iter().enumerate() {
            begin(files, index).unwrap();
            data(files, index, 0, bytes).unwrap();
        }
    });
    assert!(late == in_order);
    for (entry, bytes) in &members {
        let found = late[Path::new(entry.name())].as_ref().unwrap();
        assert!(found.0 == *bytes);
        assert_eq!(
            found.1,
            entry.last_modified_date.checked_system_time().unwrap()
        );
    }
}

/// Files that never got all their bytes keep the permissions they were made
/// with.
#[cfg(unix)]
#[test]
fn files_left_closed_have_their_own_permissions() {
    let members = many();
    let (gave_up, left) = with_sink(&members, |files, _| {
        for index in 0..members.len() {
            data(files, index, 0, &[1]).unwrap();
        }
        assert_eq!(closed(files), members.len() - MAX_OPEN_FILES);
    });
    assert!(!gave_up);
    for (entry, _) in &members {
        let mode = left[Path::new(entry.name())].as_ref().unwrap().2;
        let writable = entry.unix_mode().unwrap() & 0o200;
        assert_eq!(mode & 0o200, writable, "{}", entry.name());
    }
}

/// The sink gives up rather than write a file's bytes where another file
/// has taken its place.
#[cfg(unix)]
#[test]
fn a_file_that_was_replaced_is_not_written() {
    // By an entry, whichever of the two comes first, with all its bytes,
    // open or closed.
    for (first, second) in [(0, 70), (70, 0)] {
        for (whole, between) in [(true, 1), (false, 1), (false, 2 * MAX_OPEN_FILES)] {
            let mut members = many();
            members[second].0.name = members[first].0.name.clone();
            let (gave_up, _) = with_sink(&members, |files, _| {
                let size = if whole { members[first].1.len() } else { 1 };
                data(files, first, 0, &members[first].1[..size]).unwrap();
                for index in (1..members.len()).filter(|n| *n != 70).take(between) {
                    data(files, index, 0, &[1]).unwrap();
                }
                data(files, second, 0, &[1]).unwrap_err();
            });
            assert!(gave_up, "{first} {whole} {between}");
        }
    }
    // By something else.
    let members = many();
    let outside = tempfile::tempdir().unwrap();
    let outside = outside.path().join("file");
    std::fs::write(&outside, b"untouched").unwrap();
    for replacement in ["file", "link", "nothing"] {
        let (gave_up, _) = with_sink(&members, |files, dest| {
            for (index, member) in members.iter().enumerate() {
                data(files, index, 0, &member.1[..1]).unwrap();
            }
            let path = dest.join(members[0].0.name());
            match replacement {
                "file" => {
                    std::fs::rename(&path, dest.join("moved")).unwrap();
                    std::fs::write(&path, b"another").unwrap();
                }
                "link" => {
                    std::fs::rename(&path, dest.join("moved")).unwrap();
                    std::os::unix::fs::symlink(&outside, &path).unwrap();
                }
                _ => std::fs::remove_file(&path).unwrap(),
            }
            data(files, 0, 1, &members[0].1[1..]).unwrap_err();
            if replacement == "file" {
                assert_eq!(std::fs::read(&path).unwrap(), b"another");
            }
        });
        assert!(gave_up, "{replacement}");
        assert_eq!(std::fs::read(&outside).unwrap(), b"untouched");
    }
}
