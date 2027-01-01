//! The files of a folder of several entries, written as its runs come in.
//!
//! A file is made when its first bytes come and closed with its last, so that
//! it costs what it costs in order: a name looked up, a file created and
//! closed, once each. Files are therefore not made in the order of their
//! entries, which is what decides between two of one name. Every file made is
//! known by its identity, and where one would replace another, or an entry
//! cannot be made, [`RingFiles`] gives up and the folder is extracted again in
//! order, which replaces every file made here and meets any error in its turn.
//!
//! A file is begun and not finished only where a run being decoded starts,
//! stands or ends, so that few are open at a time. Where many threads still
//! make them too many, those used longest ago are closed and opened again when
//! their bytes come: only as the files they were, by their identity.

use super::*;
use crate::util::decompress::{FileId, file_id, set_extract_times};
use std::collections::HashSet;
use std::fs::{Metadata, Permissions};

/// The most files with bytes still to come that are held open.
const MAX_OPEN_FILES: usize = 64;

/// The most one entry of a folder costs here: a place among the files with
/// bytes still to come and one among those made. A table holds at most seven
/// entries to eight places, doubles when it is full, and holds the old half as
/// well until it has moved.
pub(super) const ENTRY_BYTES: u64 =
    4 * (size_of::<(usize, Unfinished)>() + size_of::<FileId>() + 2) as u64;

/// A file that some of its bytes have come for, and not all.
struct Unfinished {
    written: u64,
    held: Held,
}

enum Held {
    Open(File),
    Closed(Closed),
}

/// What a closed file is known by, and the permissions to give back to one
/// that had to be made writable to be opened again.
struct Closed {
    id: FileId,
    permissions: Option<Permissions>,
}

/// Whether the entries of block `block` can be written out of order here: none
/// is a directory with bytes, and all can be held open where files cannot be
/// told apart.
pub(super) fn admits(archive: &Archive, block: usize) -> bool {
    if RingCoders::of(&archive.blocks[block]).is_none() {
        return false;
    }
    let files = &archive.files[block_file_range(archive, block)];
    (cfg!(unix) || few_and_distinct(files))
        && !files
            .iter()
            .any(|file| file.is_directory() && file.has_stream && file.size > 0)
}

/// Whether `files` can all be open at once, and no two of them are at one path
/// for a file system that ignores case.
fn few_and_distinct(files: &[ArchiveEntry]) -> bool {
    if files.len() > MAX_OPEN_FILES {
        return false;
    }
    let mut paths = HashSet::new();
    files.iter().all(|file| {
        // An unsafe name is refused in its turn by the ordinary walk.
        safe_join(Path::new(""), file.name())
            .is_ok_and(|path| paths.insert(path.to_string_lossy().to_lowercase()))
    })
}

/// The identity of an open file, where the platform says.
fn open_id(meta: &Metadata) -> Option<FileId> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.ino() != 0).then(|| (meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

/// `file`'s permissions with its owner allowed to write, unless they are
/// already.
#[cfg(unix)]
fn writable(meta: &Metadata) -> Option<Permissions> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode();
    (mode & 0o200 == 0).then(|| Permissions::from_mode(mode | 0o200))
}

#[cfg(not(unix))]
fn writable(_meta: &Metadata) -> Option<Permissions> {
    None
}

/// Writes all of `bytes` at `offset` in `file`.
fn write_all_at(file: &File, mut bytes: &[u8], mut offset: u64) -> io::Result<()> {
    while !bytes.is_empty() {
        match write_at(file, bytes, offset) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(size) => {
                bytes = &bytes[size..];
                offset += size as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub(super) struct RingFiles<'a, 'r> {
    archive: &'a Archive,
    into: &'a mut Extraction<'r>,
    /// The files made whose bytes have not all come, by entry.
    unfinished: HashMap<usize, Unfinished>,
    /// Those of them that are open, the one used longest ago first.
    open: Vec<usize>,
    /// Every file made for this folder.
    made: HashSet<FileId>,
    gave_up: bool,
}

impl<'a, 'r> RingFiles<'a, 'r> {
    pub(super) fn new(archive: &'a Archive, into: &'a mut Extraction<'r>) -> Self {
        Self {
            archive,
            into,
            unfinished: HashMap::new(),
            open: Vec::new(),
            made: HashSet::new(),
            gave_up: false,
        }
    }

    /// Takes the next of the folder's events.
    pub(super) fn take(&mut self, event: UnorderedEntry<'_>) -> Result<bool, Error> {
        match event {
            UnorderedEntry::Begin { entry, .. } => {
                // A file with bytes is made when they come.
                if !(entry.has_stream && entry.size > 0)
                    && let Some(file) = self.make(entry)?
                {
                    set_extract_times(&file, entry);
                }
            }
            UnorderedEntry::Data {
                file_index,
                offset,
                bytes,
            } => self.write(file_index, offset, bytes)?,
            // A file is done once its bytes are, and its checksum, like the
            // ordinary walk's, can be compared after that.
            UnorderedEntry::End { .. } => {}
        }
        Ok(true)
    }

    /// Lets go of every file, giving those not finished their permissions
    /// back, and says whether the folder is to be extracted again.
    pub(super) fn close(self) -> bool {
        for (file_index, file) in self.unfinished {
            if let Held::Closed(closed) = file.held
                && closed.permissions.is_some()
            {
                let entry = &self.archive.files[file_index];
                let _ = reopen(self.into.root, entry, closed);
            }
        }
        self.gave_up
    }

    /// Makes the file or directory of `entry`.
    fn make(&mut self, entry: &ArchiveEntry) -> Result<Option<File>, Error> {
        let root = self.into.root;
        let last = &mut self.into.last;
        let made = safe_join(Path::new(""), entry.name())
            .and_then(|relative| last.create_extract_entry(root, entry, &relative));
        let replaced = last.replaced.take();
        let Ok(file) = made else {
            // An earlier entry may have more to say, or the same.
            return Err(self.give_up());
        };
        // Where nothing is known by its identity the names were compared.
        if let Some(file) = file.as_ref().filter(|_| cfg!(unix)) {
            if replaced
                .is_some_and(|found| file_id(&found).is_none_or(|id| self.made.contains(&id)))
            {
                return Err(self.give_up());
            }
            self.made
                .try_reserve(1)
                .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
            // Two files of one identity, as a file system without any may give
            // to all its empty files, cannot be told apart.
            let id = file.metadata().ok().and_then(|meta| open_id(&meta));
            if !id.is_some_and(|id| self.made.insert(id)) {
                return Err(self.give_up());
            }
        }
        Ok(file)
    }

    fn write(&mut self, file_index: usize, offset: u64, bytes: &[u8]) -> Result<(), Error> {
        let entry = &self.archive.files[file_index];
        self.use_file(file_index)?;
        let Some(Unfinished {
            written,
            held: Held::Open(file),
        }) = self.unfinished.get_mut(&file_index)
        else {
            return Err(Error::internal("bytes of a file that is not open"));
        };
        write_all_at(file, bytes, offset)?;
        *written += bytes.len() as u64;
        if *written == entry.size {
            set_extract_times(file, entry);
            self.unfinished.remove(&file_index);
            self.open.pop();
        }
        Ok(())
    }

    /// Has the file of entry `file_index` open, and last among those that are.
    fn use_file(&mut self, file_index: usize) -> Result<(), Error> {
        if let Some(at) = self.open.iter().rposition(|&index| index == file_index) {
            self.open[at..].rotate_left(1);
            return Ok(());
        }
        self.make_room()?;
        let archive = self.archive;
        let entry = &archive.files[file_index];
        let (written, file) = match self.unfinished.remove(&file_index) {
            None => (0, self.make(entry)?),
            Some(Unfinished {
                written,
                held: Held::Closed(closed),
            }) => (written, reopen(self.into.root, entry, closed)),
            Some(_) => return Err(Error::internal("an open file is not listed")),
        };
        let Some(file) = file else {
            return Err(self.give_up());
        };
        self.unfinished
            .try_reserve(1)
            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        let held = Held::Open(file);
        self.unfinished
            .insert(file_index, Unfinished { written, held });
        self.open.push(file_index);
        Ok(())
    }

    /// Closes the file used longest ago if no more can be open.
    fn make_room(&mut self) -> Result<(), Error> {
        if self.open.len() < MAX_OPEN_FILES {
            return Ok(());
        }
        let file_index = self.open.remove(0);
        let Some(file) = self.unfinished.get_mut(&file_index) else {
            return Err(Error::internal("an open file is not made"));
        };
        let Held::Open(open) = &file.held else {
            return Ok(());
        };
        let Some(closed) = closed_as(open) else {
            return Err(self.give_up());
        };
        file.held = Held::Closed(closed);
        Ok(())
    }

    fn give_up(&mut self) -> Error {
        self.gave_up = true;
        Error::internal("this folder is to be extracted in order")
    }
}

/// What `file` can be opened again by, made writable for it.
fn closed_as(file: &File) -> Option<Closed> {
    let meta = file.metadata().ok()?;
    let id = open_id(&meta)?;
    let permissions = match writable(&meta) {
        Some(writable) => {
            file.set_permissions(writable).ok()?;
            Some(meta.permissions())
        }
        None => None,
    };
    Some(Closed { id, permissions })
}

/// Opens the file made for `entry` again, or nothing if its path no longer
/// names it.
fn reopen(root: &cap_std::fs::Dir, entry: &ArchiveEntry, closed: Closed) -> Option<File> {
    let relative = safe_join(Path::new(""), entry.name()).ok()?;
    // Looked up without following a link, so that no other kind of file is
    // opened; what was opened is then compared too.
    if file_id(&root.symlink_metadata(&relative).ok()?) != Some(closed.id) {
        return None;
    }
    let mut options = cap_std::fs::OpenOptions::new();
    options.write(true);
    let file = root.open_with(&relative, &options).ok()?.into_std();
    if open_id(&file.metadata().ok()?) != Some(closed.id) {
        return None;
    }
    if let Some(permissions) = closed.permissions {
        file.set_permissions(permissions).ok()?;
    }
    Some(file)
}

#[cfg(all(test, feature = "compress"))]
mod tests {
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
    fn with_sink(
        members: &[Member],
        body: impl FnOnce(&mut RingFiles<'_, '_>, &Path),
    ) -> (bool, Tree) {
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
}
