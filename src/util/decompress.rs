#[cfg(target_os = "macos")]
use std::os::macos::fs::FileTimesExt;
#[cfg(windows)]
use std::os::windows::fs::FileTimesExt;
use std::{
    fs::FileTimes,
    io::{Read, Seek},
    path::{Path, PathBuf},
};

use crate::{Error, Password, *};

/// Decompresses an archive file to a destination directory.
///
/// This is a convenience function for decompressing archive files directly from the filesystem.
///
/// # Arguments
/// * `src_path` - Path to the source archive file
/// * `dest` - Path to the destination directory where files will be extracted
pub fn decompress_file(src_path: impl AsRef<Path>, dest: impl AsRef<Path>) -> Result<(), Error> {
    let file = std::fs::File::open(src_path.as_ref())
        .map_err(|e| Error::file_open(e, src_path.as_ref().to_string_lossy().to_string()))?;
    decompress(file, dest)
}

/// Decompresses an archive file to a destination directory with a custom extraction function.
///
/// The extraction function is called for each entry in the archive, allowing custom handling
/// of individual files and directories during extraction.
///
/// # Arguments
/// * `src_path` - Path to the source archive file
/// * `dest` - Path to the destination directory where files will be extracted
/// * `extract_fn` - Custom function to handle each archive entry during extraction
pub fn decompress_file_with_extract_fn(
    src_path: impl AsRef<Path>,
    dest: impl AsRef<Path>,
    extract_fn: impl FnMut(&ArchiveEntry, &mut dyn Read, &PathBuf) -> Result<bool, Error>,
) -> Result<(), Error> {
    let file = std::fs::File::open(src_path.as_ref())
        .map_err(|e| Error::file_open(e, src_path.as_ref().to_string_lossy().to_string()))?;
    decompress_with_extract_fn(file, dest, extract_fn)
}

/// Decompresses an archive from a reader to a destination directory.
///
/// # Arguments
/// * `src_reader` - Reader containing the archive data
/// * `dest` - Path to the destination directory where files will be extracted
pub fn decompress<R: Read + Seek>(src_reader: R, dest: impl AsRef<Path>) -> Result<(), Error> {
    decompress_with_limits(src_reader, dest, ArchiveLimits::default())
}

/// Decompresses an archive from a reader to a destination directory with a custom extraction function.
///
/// This provides the most flexibility, allowing both custom input sources and custom extraction logic.
///
/// # Arguments
/// * `src_reader` - Reader containing the archive data
/// * `dest` - Path to the destination directory where files will be extracted
/// * `extract_fn` - Custom function to handle each archive entry during extraction
#[cfg(not(target_arch = "wasm32"))]
pub fn decompress_with_extract_fn<R: Read + Seek>(
    src_reader: R,
    dest: impl AsRef<Path>,
    extract_fn: impl FnMut(&ArchiveEntry, &mut dyn Read, &PathBuf) -> Result<bool, Error>,
) -> Result<(), Error> {
    decompress_impl(
        src_reader,
        dest,
        Password::empty(),
        ArchiveLimits::default(),
        extract_fn,
    )
}

/// Decompresses an encrypted archive file with the given password.
///
/// # Arguments
/// * `src_path` - Path to the encrypted source archive file
/// * `dest` - Path to the destination directory where files will be extracted
/// * `password` - Password to decrypt the archive
#[cfg(all(feature = "aes256", not(target_arch = "wasm32")))]
pub fn decompress_file_with_password(
    src_path: impl AsRef<Path>,
    dest: impl AsRef<Path>,
    password: Password,
) -> Result<(), Error> {
    let file = std::fs::File::open(src_path.as_ref())
        .map_err(|e| Error::file_open(e, src_path.as_ref().to_string_lossy().to_string()))?;
    decompress_with_password(file, dest, password)
}

/// Decompresses an encrypted archive from a reader with the given password.
///
/// # Arguments
/// * `src_reader` - Reader containing the encrypted archive data
/// * `dest` - Path to the destination directory where files will be extracted
/// * `password` - Password to decrypt the archive
#[cfg(all(feature = "aes256", not(target_arch = "wasm32")))]
pub fn decompress_with_password<R: Read + Seek>(
    src_reader: R,
    dest: impl AsRef<Path>,
    password: Password,
) -> Result<(), Error> {
    decompress_default(src_reader, dest, password, ArchiveLimits::default())
}

/// Decompresses an encrypted archive from a reader with a custom extraction function and password.
///
/// This provides maximum flexibility for encrypted archives, allowing custom input sources,
/// custom extraction logic, and password decryption.
///
/// # Arguments
/// * `src_reader` - Reader containing the encrypted archive data
/// * `dest` - Path to the destination directory where files will be extracted
/// * `password` - Password to decrypt the archive
/// * `extract_fn` - Custom function to handle each archive entry during extraction
#[cfg(all(feature = "aes256", not(target_arch = "wasm32")))]
pub fn decompress_with_extract_fn_and_password<R: Read + Seek>(
    src_reader: R,
    dest: impl AsRef<Path>,
    password: Password,
    extract_fn: impl FnMut(&ArchiveEntry, &mut dyn Read, &PathBuf) -> Result<bool, Error>,
) -> Result<(), Error> {
    decompress_impl(
        src_reader,
        dest,
        password,
        ArchiveLimits::default(),
        extract_fn,
    )
}

/// [`decompress`] with explicit limits, checked before allocation and extraction.
pub fn decompress_with_limits<R: Read + Seek>(
    src_reader: R,
    dest: impl AsRef<Path>,
    limits: ArchiveLimits,
) -> Result<(), Error> {
    decompress_default(src_reader, dest, Password::empty(), limits)
}

/// [`decompress_file`] with explicit limits, checked before allocation and extraction.
pub fn decompress_file_with_limits(
    src_path: impl AsRef<Path>,
    dest: impl AsRef<Path>,
    limits: ArchiveLimits,
) -> Result<(), Error> {
    let src_reader = std::fs::File::open(src_path.as_ref())
        .map_err(|e| Error::file_open(e, src_path.as_ref().to_string_lossy().to_string()))?;
    decompress_default(src_reader, dest, Password::empty(), limits)
}

/// [`decompress_with_extract_fn`] with explicit limits, checked before allocation and extraction.
/// The callback owns filesystem safety for any writes it performs.
pub fn decompress_with_extract_fn_and_limits<R: Read + Seek>(
    src_reader: R,
    dest: impl AsRef<Path>,
    limits: ArchiveLimits,
    extract_fn: impl FnMut(&ArchiveEntry, &mut dyn Read, &PathBuf) -> Result<bool, Error>,
) -> Result<(), Error> {
    decompress_impl(src_reader, dest, Password::empty(), limits, extract_fn)
}

/// [`decompress_file_with_extract_fn`] with explicit limits, checked before allocation and extraction.
/// The callback owns filesystem safety for any writes it performs.
pub fn decompress_file_with_extract_fn_and_limits(
    src_path: impl AsRef<Path>,
    dest: impl AsRef<Path>,
    limits: ArchiveLimits,
    extract_fn: impl FnMut(&ArchiveEntry, &mut dyn Read, &PathBuf) -> Result<bool, Error>,
) -> Result<(), Error> {
    let src_reader = std::fs::File::open(src_path.as_ref())
        .map_err(|e| Error::file_open(e, src_path.as_ref().to_string_lossy().to_string()))?;
    decompress_impl(src_reader, dest, Password::empty(), limits, extract_fn)
}

/// [`decompress_with_password`] with explicit limits, checked before allocation and extraction.
#[cfg(feature = "aes256")]
pub fn decompress_with_password_and_limits<R: Read + Seek>(
    src_reader: R,
    dest: impl AsRef<Path>,
    password: Password,
    limits: ArchiveLimits,
) -> Result<(), Error> {
    decompress_default(src_reader, dest, password, limits)
}

/// [`decompress_file_with_password`] with explicit limits, checked before allocation and extraction.
#[cfg(feature = "aes256")]
pub fn decompress_file_with_password_and_limits(
    src_path: impl AsRef<Path>,
    dest: impl AsRef<Path>,
    password: Password,
    limits: ArchiveLimits,
) -> Result<(), Error> {
    let src_reader = std::fs::File::open(src_path.as_ref())
        .map_err(|e| Error::file_open(e, src_path.as_ref().to_string_lossy().to_string()))?;
    decompress_default(src_reader, dest, password, limits)
}

/// [`decompress_with_extract_fn_and_password`] with explicit limits, checked before allocation and extraction.
/// The callback owns filesystem safety for any writes it performs.
#[cfg(feature = "aes256")]
pub fn decompress_with_extract_fn_and_password_and_limits<R: Read + Seek>(
    src_reader: R,
    dest: impl AsRef<Path>,
    password: Password,
    limits: ArchiveLimits,
    extract_fn: impl FnMut(&ArchiveEntry, &mut dyn Read, &PathBuf) -> Result<bool, Error>,
) -> Result<(), Error> {
    decompress_impl(src_reader, dest, password, limits, extract_fn)
}

#[cfg(not(target_arch = "wasm32"))]
fn decompress_impl<R: Read + Seek>(
    mut src_reader: R,
    dest: impl AsRef<Path>,
    password: Password,
    limits: ArchiveLimits,
    mut extract_fn: impl FnMut(&ArchiveEntry, &mut dyn Read, &PathBuf) -> Result<bool, Error>,
) -> Result<(), Error> {
    use std::io::SeekFrom;

    let pos = src_reader.stream_position()?;
    src_reader.seek(SeekFrom::Start(pos))?;
    let mut seven = ArchiveReader::with_limits(src_reader, password, limits)?;
    let dest = PathBuf::from(dest.as_ref());
    if !dest.exists() {
        std::fs::create_dir_all(&dest)?;
    }
    seven.for_each_entries(|entry, reader| {
        let dest_path = safe_join(&dest, entry.name())?;
        extract_fn(entry, reader, &dest_path)
    })?;

    Ok(())
}

/// Joins an untrusted archive entry name onto `dest`, rejecting any path that would
/// escape the destination directory (Zip-Slip / CWE-22).
///
/// Both `/` and `\` are treated as separators so Windows-style names are validated on
/// every platform, and any `..`, root, or drive-prefix component causes rejection.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn safe_join(dest: &Path, entry_name: &str) -> Result<PathBuf, Error> {
    use std::path::Component;

    if let Some(reason) = crate::archive::unsafe_path_reason(entry_name) {
        return Err(Error::UnsafeEntryName {
            name: entry_name.to_owned(),
            reason,
        });
    }
    // Treat backslashes as separators too, so `..\..\x` from a Windows-authored
    // archive is caught when extracting on Unix.
    let normalized = entry_name.replace('\\', "/");
    let mut result = dest.to_path_buf();
    for component in Path::new(&normalized).components() {
        match component {
            Component::Normal(part) => result.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(Error::UnsafeEntryName {
                    name: entry_name.to_owned(),
                    reason: "the name walks out of the extraction directory",
                });
            }
        }
    }
    if result == dest {
        return Err(Error::UnsafeEntryName {
            name: entry_name.to_owned(),
            reason: "the name names no file",
        });
    }
    Ok(result)
}

/// Default extraction function that handles standard file and directory extraction.
///
/// # Security
/// `dest` must end in the validated archive entry name; its preceding path
/// selects the trusted extraction root. Existing symlinks below that root are
/// rejected and filesystem operations are confined to a directory handle.
/// Prefer [`decompress`] to keep one root handle open for the whole archive.
/// Custom callbacks that write files remain responsible for their own safety.
///
/// # Arguments
/// * `entry` - Archive entry being processed
/// * `reader` - Reader for the entry's data
/// * `dest` - Destination path for the entry (already validated by the caller)
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::ptr_arg)] // Preserve the upstream callback signature.
pub fn default_entry_extract_fn(
    entry: &ArchiveEntry,
    reader: &mut dyn Read,
    dest: &PathBuf,
) -> Result<bool, Error> {
    if dest
        .components()
        .any(|part| part == std::path::Component::ParentDir)
    {
        return Err(Error::invalid_argument(
            "unsafe destination contains a parent-directory component",
        ));
    }
    // Recover the caller-selected root only when the supplied path ends in the
    // validated archive name. Custom renaming should use a custom callback.
    let relative = safe_join(Path::new(""), entry.name())?;
    if !dest.ends_with(&relative) {
        return Err(Error::invalid_argument(
            "destination does not end in the archive entry path",
        ));
    }
    let mut root = dest.clone();
    for _ in relative.components() {
        root.pop();
    }
    let root = open_extract_root(&root)?;
    extract_in_root(&root, entry, reader, &relative)
}

pub(crate) fn open_extract_root(dest: &Path) -> Result<cap_std::fs::Dir, Error> {
    let dest = if dest.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dest
    };
    // Only the caller-selected root uses ambient authority. Every archive
    // component is resolved relative to the directory handle below.
    std::fs::create_dir_all(dest)?;
    Ok(cap_std::fs::Dir::open_ambient_dir(
        dest,
        cap_std::ambient_authority(),
    )?)
}

fn decompress_default<R: Read + Seek>(
    src_reader: R,
    dest: impl AsRef<Path>,
    password: Password,
    limits: ArchiveLimits,
) -> Result<(), Error> {
    let mut seven = ArchiveReader::with_limits(src_reader, password, limits)?;
    seven.extract_to(dest)
}

pub(crate) fn extract_in_root(
    root: &cap_std::fs::Dir,
    entry: &ArchiveEntry,
    reader: &mut dyn Read,
    relative: &Path,
) -> Result<bool, Error> {
    let file = create_extract_entry(root, entry, relative)?;
    write_entry(file, entry, |writer| std::io::copy(reader, writer))
}

/// [`extract_in_root`] for an entry that can write itself: the file is written
/// from the decoder's own output rather than through a buffer here.
///
/// `std::io::copy` reads into the `BufWriter`'s own 8 KiB and writes the file
/// that much at a time. Here a piece at least that large goes straight to the
/// file, and only smaller ones are gathered first.
///
/// `last` is one extraction's own, over the one `root`.
pub(crate) fn extract_direct_in_root(
    root: &cap_std::fs::Dir,
    last: &mut LastParent,
    entry: &ArchiveEntry,
    reader: &mut dyn crate::EntryRead,
    relative: &Path,
) -> Result<bool, Error> {
    let file = last.create_extract_entry(root, entry, relative)?;
    write_entry(file, entry, |writer| reader.write_rest(writer))
}

fn write_entry(
    file: Option<std::fs::File>,
    entry: &ArchiveEntry,
    write: impl FnOnce(&mut std::io::BufWriter<std::fs::File>) -> std::io::Result<u64>,
) -> Result<bool, Error> {
    use std::io::{BufWriter, Write};

    let Some(file) = file else {
        return Ok(true);
    };
    let mut writer = BufWriter::new(file);
    write(&mut writer)?;
    writer.flush()?;
    set_extract_times(writer.get_ref(), entry);
    Ok(true)
}

/// The directory the last file was extracted into, held open so that a run of
/// files in one directory does not resolve its path again for every file.
///
/// Only the opens are saved, never a check. Before the handles are used each
/// component of the path is looked up again, without following links, in the
/// handle above it, and must still be the directory that is held: its device
/// and inode, which a local file system gives to nothing else while the handle
/// is open. One that reuses them sooner, as some network and user-space file
/// systems may, could pass off a directory put in a moved one's place as the
/// one held. A component that is now a link, another directory, a file or
/// missing drops the handles, and the entry takes [`create_extract_entry`] and
/// its verdict. So does every entry that is not a file with the same parent,
/// byte for byte.
#[derive(Default)]
pub(crate) struct LastParent {
    path: PathBuf,
    /// A handle for each component of `path`, outermost first. Empty until a
    /// second file in a row names `path`, so that files which alternate
    /// between directories open none.
    held: Vec<HeldDir>,
    /// What lay where the last entry created went, before it was replaced.
    pub(crate) replaced: Option<cap_std::fs::Metadata>,
}

struct HeldDir {
    dir: cap_std::fs::Dir,
    id: (u64, u64),
}

/// The deepest parent held open: a descriptor is kept for each component, and
/// how many a name has is the archive's to say.
const MAX_HELD_DIRS: usize = 16;

/// What tells one file or directory from every other there is at the same
/// time: its device and inode.
pub(crate) type FileId = (u64, u64);

/// The identity behind `meta`, where the platform says.
#[cfg(unix)]
pub(crate) fn file_id(meta: &cap_std::fs::Metadata) -> Option<FileId> {
    use cap_std::fs::MetadataExt;
    (meta.ino() != 0).then(|| (meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
pub(crate) fn file_id(_meta: &cap_std::fs::Metadata) -> Option<FileId> {
    None
}

/// What tells one open directory from every other, where the platform says.
fn dir_id(meta: &cap_std::fs::Metadata) -> Option<FileId> {
    meta.is_dir().then(|| file_id(meta)).flatten()
}

impl LastParent {
    /// [`create_extract_entry`], through the held parent when it is this
    /// entry's.
    pub(crate) fn create_extract_entry(
        &mut self,
        root: &cap_std::fs::Dir,
        entry: &ArchiveEntry,
        relative: &Path,
    ) -> Result<Option<std::fs::File>, Error> {
        let (Some(parent), Some(leaf), false) = (
            relative.parent().filter(|p| !p.as_os_str().is_empty()),
            relative.file_name(),
            entry.is_directory(),
        ) else {
            *self = Self::default();
            return create_over(root, entry, relative, &mut self.replaced);
        };
        let repeated = self.path.as_os_str() == parent.as_os_str();
        if repeated && let Some(dir) = self.verified(root) {
            let leaf = Path::new(leaf);
            let found = refuse_link(dir, leaf)?;
            let file = replace_file(dir, entry, leaf)?;
            self.replaced = found;
            return Ok(Some(file));
        }
        self.held.clear();
        let file = create_over(root, entry, relative, &mut self.replaced)?;
        if repeated {
            self.held = hold(root, parent);
        } else {
            self.path = parent.to_path_buf();
        }
        Ok(file)
    }

    /// The held parent, if every component of its path still names the
    /// directory held for it.
    fn verified(&self, root: &cap_std::fs::Dir) -> Option<&cap_std::fs::Dir> {
        let mut above = root;
        for (name, held) in self.path.iter().zip(&self.held) {
            if dir_id(&above.symlink_metadata(name).ok()?) != Some(held.id) {
                return None;
            }
            above = &held.dir;
        }
        self.held.last().map(|held| &held.dir)
    }
}

/// Opens each component of `parent` in the one above it, or nothing when one
/// cannot be told apart. A link opened here is never used: its own identity,
/// which [`LastParent::verified`] looks up, is not its target's.
fn hold(root: &cap_std::fs::Dir, parent: &Path) -> Vec<HeldDir> {
    if !cfg!(unix) || parent.iter().count() > MAX_HELD_DIRS {
        return Vec::new();
    }
    let mut held: Vec<HeldDir> = Vec::new();
    for name in parent {
        let above = held.last().map_or(root, |held| &held.dir);
        let opened = above
            .open_dir(name)
            .and_then(|dir| Ok((dir_id(&dir.dir_metadata()?), dir)));
        let Ok((Some(id), dir)) = opened else {
            return Vec::new();
        };
        held.push(HeldDir { dir, id });
    }
    held
}

/// Fails if `path` names a link, and otherwise says what it names. Nothing
/// there is not a failure.
fn refuse_link(
    dir: &cap_std::fs::Dir,
    path: &Path,
) -> Result<Option<cap_std::fs::Metadata>, Error> {
    match dir.symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(Error::invalid_argument("symbolic link in extraction path"))
        }
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn create_extract_entry(
    root: &cap_std::fs::Dir,
    entry: &ArchiveEntry,
    relative: &Path,
) -> Result<Option<std::fs::File>, Error> {
    create_over(root, entry, relative, &mut None)
}

/// [`create_extract_entry`], leaving in `found` what `relative` named before.
fn create_over(
    root: &cap_std::fs::Dir,
    entry: &ArchiveEntry,
    relative: &Path,
    found: &mut Option<cap_std::fs::Metadata>,
) -> Result<Option<std::fs::File>, Error> {
    // Reject existing links, including links to locations within the root.
    // This check sets policy; cap-std provides confinement if the tree changes
    // between the check and any later operation.
    let mut prefix = PathBuf::new();
    for part in relative.components() {
        prefix.push(part);
        *found = refuse_link(root, &prefix)?;
    }
    if entry.is_directory() {
        root.create_dir_all(relative)?;
        return Ok(None);
    }
    if let Some(parent) = relative.parent().filter(|p| !p.as_os_str().is_empty()) {
        root.create_dir_all(parent)?;
    }
    replace_file(root, entry, relative).map(Some)
}

/// Creates the file `path` in `dir`, in place of any file already there.
fn replace_file(
    dir: &cap_std::fs::Dir,
    entry: &ArchiveEntry,
    path: &Path,
) -> Result<std::fs::File, Error> {
    // Replace the directory entry instead of truncating an existing inode.
    // This also avoids modifying data through a pre-existing hard link.
    match dir.remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let mut options = cap_std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(mode) = entry.unix_mode()
        && mode & 0o170000 == 0o100000
    {
        use cap_std::fs::OpenOptionsExt;
        // Creation applies the caller's umask. Only regular permission bits are restored.
        options.mode(mode & 0o777);
    }
    Ok(dir.open_with(path, &options)?.into_std())
}

/// Gives `file` the times `entry` has, and leaves alone the ones it does not.
pub(crate) fn set_extract_times(file: &std::fs::File, entry: &ArchiveEntry) {
    // A time the archive does not give is zero. Windows refuses a zero time,
    // and every other time of the same call with it.
    //
    // The platform's `SystemTime` cannot hold every file time (Windows stops
    // at 2^63); a time it cannot hold is left unset rather than panicking.
    let given = |time: NtTime| {
        (time != NtTime::NT_TIME_EPOCH)
            .then(|| time.checked_system_time())
            .flatten()
    };
    let mut file_times = FileTimes::new();
    if let Some(time) = given(entry.access_date()) {
        file_times = file_times.set_accessed(time);
    }
    if let Some(time) = given(entry.last_modified_date()) {
        file_times = file_times.set_modified(time);
    }
    #[cfg(any(windows, target_os = "macos"))]
    if let Some(time) = given(entry.creation_date()) {
        file_times = file_times.set_created(time);
    }
    let _ = file.set_times(file_times);
}

#[cfg(test)]
mod confinement_tests {
    use super::*;

    /// An entry that gives one time sets that one and no other.
    #[test]
    fn only_the_times_an_entry_gives_are_set() {
        let before = NtTime::new(132_000_000_000_000_000);
        let given = NtTime::new(133_000_000_000_000_000);
        let [before_time, given_time] =
            [before, given].map(|time| time.checked_system_time().unwrap());
        for modified in [true, false] {
            let file = tempfile::tempfile().unwrap();
            file.set_times(
                FileTimes::new()
                    .set_accessed(before_time)
                    .set_modified(before_time),
            )
            .unwrap();
            let mut entry = ArchiveEntry::new_file("file");
            if modified {
                entry.has_last_modified_date = true;
                entry.last_modified_date = given;
            } else {
                entry.has_access_date = true;
                entry.access_date = given;
            }
            set_extract_times(&file, &entry);
            let meta = file.metadata().unwrap();
            let want = if modified {
                (given_time, before_time)
            } else {
                (before_time, given_time)
            };
            assert_eq!((meta.modified().unwrap(), meta.accessed().unwrap()), want);
        }
    }

    #[test]
    fn normal_files_replace_entries_and_nested_directories_work() {
        let temp = tempfile::tempdir().unwrap();
        let root = open_extract_root(temp.path()).unwrap();
        let entry = ArchiveEntry::new_file("nested/file");
        for data in [b"first".as_slice(), b"next".as_slice()] {
            extract_in_root(&root, &entry, &mut &data[..], Path::new(entry.name())).unwrap();
            assert_eq!(root.read(entry.name()).unwrap(), data);
        }
    }

    #[cfg(unix)]
    #[test]
    fn existing_links_are_rejected_at_every_position() {
        let temp = tempfile::tempdir().unwrap();
        let root = open_extract_root(temp.path()).unwrap();
        root.create_dir("real").unwrap();
        root.write("real/file", b"unchanged").unwrap();
        root.symlink("real", "linked-directory").unwrap();
        root.symlink("real/file", "linked-file").unwrap();
        for name in ["linked-directory/file", "linked-file"] {
            let entry = ArchiveEntry::new_file(name);
            assert!(extract_in_root(&root, &entry, &mut &b"data"[..], Path::new(name)).is_err());
        }
        assert_eq!(root.read("real/file").unwrap(), b"unchanged");
    }

    #[cfg(unix)]
    #[test]
    fn extraction_keeps_the_opened_root_when_its_name_changes() {
        let temp = tempfile::tempdir().unwrap();
        let original = temp.path().join("original");
        let renamed = temp.path().join("renamed");
        let root = open_extract_root(&original).unwrap();
        std::fs::rename(&original, &renamed).unwrap();
        std::fs::create_dir(&original).unwrap();
        let entry = ArchiveEntry::new_file("file");
        extract_in_root(&root, &entry, &mut &b"data"[..], Path::new("file")).unwrap();
        assert_eq!(std::fs::read(renamed.join("file")).unwrap(), b"data");
        assert!(!original.join("file").exists());
    }

    /// Extracts `name` through `last`, as `extract_to` does for each entry.
    #[cfg(unix)]
    fn put(
        root: &cap_std::fs::Dir,
        last: &mut LastParent,
        name: &str,
        data: &[u8],
    ) -> Result<bool, Error> {
        let entry = ArchiveEntry::new_file(name);
        extract_direct_in_root(root, last, &entry, &mut &data[..], Path::new(name))
    }

    #[cfg(unix)]
    #[test]
    fn held_parent_is_used_for_repeats_and_dropped_for_anything_else() {
        let temp = tempfile::tempdir().unwrap();
        let root = open_extract_root(temp.path()).unwrap();
        let mut last = LastParent::default();
        put(&root, &mut last, "a/b/c/1", b"1").unwrap();
        assert!(last.held.is_empty());
        put(&root, &mut last, "a/b/c/2", b"2").unwrap();
        assert_eq!(last.held.len(), 3);
        assert!(last.verified(&root).is_some());
        // A hit creates, and replaces without touching the old inode.
        root.hard_link("a/b/c/1", &root, "linked").unwrap();
        put(&root, &mut last, "a/b/c/3", b"3").unwrap();
        put(&root, &mut last, "a/b/c/1", b"new").unwrap();
        assert_eq!(last.held.len(), 3);
        assert_eq!(root.read("a/b/c/3").unwrap(), b"3");
        assert_eq!(root.read("a/b/c/1").unwrap(), b"new");
        assert_eq!(root.read("linked").unwrap(), b"1");
        // A link where the file goes is refused on a hit too.
        root.symlink("3", "a/b/c/leaf").unwrap();
        let error = put(&root, &mut last, "a/b/c/leaf", b"x").unwrap_err();
        assert!(error.to_string().contains("symbolic link"), "{error}");
        assert_eq!(root.read("a/b/c/3").unwrap(), b"3");

        for other in ["a/b/4", "top", "A/b/c/4"] {
            put(&root, &mut last, "a/b/c/5", b"5").unwrap();
            put(&root, &mut last, "a/b/c/6", b"6").unwrap();
            assert_eq!(last.held.len(), 3);
            put(&root, &mut last, other, b"4").unwrap();
            assert!(last.held.is_empty(), "{other}");
        }
        put(&root, &mut last, "a/b/c/5", b"5").unwrap();
        put(&root, &mut last, "a/b/c/6", b"6").unwrap();
        let entry = ArchiveEntry::new_directory("a/b/c");
        extract_direct_in_root(&root, &mut last, &entry, &mut &[][..], Path::new("a/b/c")).unwrap();
        assert!(last.held.is_empty());

        // Alternating parents never hold one, nor does one too deep.
        for _ in 0..3 {
            put(&root, &mut last, "x/1", b"1").unwrap();
            assert!(last.held.is_empty());
            put(&root, &mut last, "y/1", b"1").unwrap();
            assert!(last.held.is_empty());
        }
        let deep = "d/".repeat(MAX_HELD_DIRS + 1);
        for name in ["1", "2", "3"] {
            put(&root, &mut last, &format!("{deep}{name}"), b"1").unwrap();
            assert!(last.held.is_empty());
        }
    }

    /// Whatever takes the place of a held directory between two entries, the
    /// second one comes out as it does with nothing held.
    #[cfg(unix)]
    #[test]
    fn held_parent_is_checked_again_for_every_entry() {
        for moved in ["a", "a/b", "a/b/c"] {
            for replacement in ["link", "escaping link", "directory", "file", "nothing"] {
                let outcome = |hold: bool| {
                    let temp = tempfile::tempdir().unwrap();
                    let outside = tempfile::tempdir().unwrap();
                    let root = open_extract_root(temp.path()).unwrap();
                    let mut last = LastParent::default();
                    for name in ["a/b/c/1", "a/b/c/2", "a/b/c/3"] {
                        put(&root, &mut last, name, b"before").unwrap();
                    }
                    assert_eq!(last.held.len(), 3);
                    // The held directory itself leaves the root.
                    let away = outside.path().join("away");
                    std::fs::rename(temp.path().join(moved), &away).unwrap();
                    match replacement {
                        "link" => {
                            root.create_dir_all("other/b/c").unwrap();
                            let up = "../".repeat(moved.matches('/').count());
                            root.symlink(format!("{up}other"), moved).unwrap();
                        }
                        "escaping link" => {
                            std::os::unix::fs::symlink(&away, temp.path().join(moved)).unwrap();
                        }
                        "directory" => root.create_dir(moved).unwrap(),
                        "file" => root.write(moved, b"file").unwrap(),
                        _ => {}
                    }
                    if !hold {
                        last = LastParent::default();
                    }
                    let results: Vec<_> = ["a/b/c/4", "a/b/c/5"]
                        .iter()
                        .map(|name| {
                            put(&root, &mut last, name, b"after").map_err(|e| format!("{e:?}"))
                        })
                        .collect();
                    let rest = Path::new("a/b/c").strip_prefix(moved).unwrap();
                    for name in ["4", "5"] {
                        assert!(
                            !away.join(rest).join(name).exists(),
                            "{moved} {replacement}"
                        );
                    }
                    let written = ["a/b/c/4", "a/b/c/5"].map(|name| root.read(name).ok());
                    (results, written)
                };
                let held = outcome(true);
                assert_eq!(held, outcome(false), "{moved} {replacement}");
                let refused = replacement != "directory" && replacement != "nothing";
                assert!(
                    held.0.iter().all(|result| result.is_err() == refused),
                    "{moved} {replacement}: {held:?}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_parent_is_refused_for_every_sibling() {
        let temp = tempfile::tempdir().unwrap();
        let root = open_extract_root(temp.path()).unwrap();
        root.create_dir("real").unwrap();
        root.symlink("real", "link").unwrap();
        let mut last = LastParent::default();
        for name in ["link/1", "link/2", "link/3"] {
            let error = put(&root, &mut last, name, b"x").unwrap_err();
            assert!(error.to_string().contains("symbolic link"), "{error}");
            assert!(last.held.is_empty());
        }
        assert_eq!(root.entries().unwrap().count(), 2);
        assert_eq!(root.read_dir("real").unwrap().count(), 0);
    }

    #[test]
    fn paths_require_a_relative_normal_component() {
        for name in ["", ".", "./", "C:/file", "../file", "/file"] {
            assert!(safe_join(Path::new("root"), name).is_err());
        }
        assert_eq!(
            safe_join(Path::new("root"), "dir/file").unwrap(),
            Path::new("root/dir/file")
        );
    }
}
