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
mod tests;
