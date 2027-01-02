use std::sync::{Arc, Mutex, PoisonError, Weak};

#[cfg(feature = "compress")]
use crate::encoder_options::EncoderOptions;
use crate::{NtTime, bitset::BitSet, block::*};

/// Size of the 7z signature header in bytes (32 bytes).
/// This is needed for calculating absolute byte offsets within the archive.
pub const SIGNATURE_HEADER_SIZE: u64 = 32;
pub(crate) const SEVEN_Z_SIGNATURE: &[u8] = &[b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];

pub(crate) const K_END: u8 = 0x00;
pub(crate) const K_HEADER: u8 = 0x01;
pub(crate) const K_ARCHIVE_PROPERTIES: u8 = 0x02;
pub(crate) const K_ADDITIONAL_STREAMS_INFO: u8 = 0x03;
pub(crate) const K_MAIN_STREAMS_INFO: u8 = 0x04;
pub(crate) const K_FILES_INFO: u8 = 0x05;
pub(crate) const K_PACK_INFO: u8 = 0x06;
pub(crate) const K_UNPACK_INFO: u8 = 0x07;
pub(crate) const K_SUB_STREAMS_INFO: u8 = 0x08;
pub(crate) const K_SIZE: u8 = 0x09;
pub(crate) const K_CRC: u8 = 0x0A;
pub(crate) const K_FOLDER: u8 = 0x0B;
pub(crate) const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
pub(crate) const K_NUM_UNPACK_STREAM: u8 = 0x0D;
pub(crate) const K_EMPTY_STREAM: u8 = 0x0E;
pub(crate) const K_EMPTY_FILE: u8 = 0x0F;
pub(crate) const K_ANTI: u8 = 0x10;
pub(crate) const K_NAME: u8 = 0x11;
pub(crate) const K_C_TIME: u8 = 0x12;
pub(crate) const K_A_TIME: u8 = 0x13;
pub(crate) const K_M_TIME: u8 = 0x14;
pub(crate) const K_WIN_ATTRIBUTES: u8 = 0x15;

/// TODO: Implement reading & writing comments
#[allow(unused)]
pub(crate) const K_COMMENT: u8 = 0x16;
pub(crate) const K_ENCODED_HEADER: u8 = 0x17;
pub(crate) const K_START_POS: u8 = 0x18;
pub(crate) const K_DUMMY: u8 = 0x19;

/// Represents a parsed 7z archive structure.
///
/// Contains metadata about the archive including files, compression blocks,
/// and internal structure information necessary for decompression.
#[derive(Debug, Default, Clone)]
pub struct Archive {
    /// Offset from beginning of file + SIGNATURE_HEADER_SIZE to packed streams.
    pub(crate) pack_pos: u64,
    pub(crate) pack_sizes: Vec<u64>,
    pub(crate) pack_crcs_defined: BitSet,
    pub(crate) pack_crcs: Vec<u64>,
    pub(crate) sub_streams_info: Option<SubStreamsInfo>,
    /// Compression blocks in the archive.
    pub blocks: Vec<Block>,
    /// File and directory entries in the archive.
    pub files: Vec<ArchiveEntry>,
    /// Mapping between files, blocks, and pack streams.
    pub stream_map: StreamMap,
    /// Whether this is a solid archive (better compression, slower random access).
    pub is_solid: bool,
    /// How many coders `blocks` hold, once something has asked.
    pub(crate) coder_total: CoderTotal,
}

/// The number of coders in every block of a shared [`Archive`], counted once.
///
/// `blocks` is public, so a count is only good for as long as nobody can have
/// changed them. It is kept with a [`Weak`] to the `Arc` it was counted
/// through and answers for that allocation alone: while the `Weak` is held,
/// `Arc::get_mut` refuses, `Arc::make_mut` and `Arc::try_unwrap` move the
/// archive out, and no other `Arc` can be given the same address. An archive
/// that was changed is therefore always in another allocation, and counted
/// again. A clone starts with no count.
#[derive(Default)]
pub(crate) struct CoderTotal(Mutex<Option<(Weak<Archive>, u64)>>);

impl Clone for CoderTotal {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl std::fmt::Debug for CoderTotal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The same whether or not it was counted: it says nothing about the
        // archive that `blocks` does not.
        f.write_str("CoderTotal")
    }
}

#[cfg(test)]
thread_local! {
    /// How many times this thread has walked an archive's blocks to count
    /// their coders.
    pub(crate) static CODER_COUNTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Archive {
    /// The number of coders in every block: see [`CoderTotal`].
    pub(crate) fn total_coders(self: &Arc<Self>) -> u64 {
        let mut counted = self
            .coder_total
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((owner, total)) = counted.as_ref()
            && std::ptr::eq(owner.as_ptr(), Arc::as_ptr(self))
        {
            return *total;
        }
        #[cfg(test)]
        CODER_COUNTS.with(|counts| counts.set(counts.get() + 1));
        let total = self.blocks.iter().fold(0u64, |total, block| {
            total.saturating_add(block.coders.len() as u64)
        });
        *counted = Some((Arc::downgrade(self), total));
        total
    }

    /// Returns the offset from beginning of file + SIGNATURE_HEADER_SIZE to packed streams.
    /// Used for calculating byte offsets when streaming uncompressed (COPY) content.
    pub fn pack_pos(&self) -> u64 {
        self.pack_pos
    }

    /// Returns the sizes of each packed stream in bytes.
    /// Used for calculating byte ranges when streaming.
    pub fn pack_sizes(&self) -> &[u64] {
        &self.pack_sizes
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct SubStreamsInfo {
    pub(crate) unpack_sizes: Vec<u64>,
    pub(crate) has_crc: BitSet,
    pub(crate) crcs: Vec<u32>,
}

/// Represents a single file or directory entry within a 7z archive.
///
/// Contains metadata about the entry including name, timestamps, attributes,
/// and size information.
#[derive(Debug, Default, Clone)]
pub struct ArchiveEntry {
    /// Name/path of the entry within the archive.
    pub name: String,
    /// Whether this entry has associated data stream.
    pub has_stream: bool,
    /// Whether this entry is a directory.
    pub is_directory: bool,
    /// Whether this is an anti-item (used for deletion in updates).
    pub is_anti_item: bool,
    /// Whether creation date is present.
    pub has_creation_date: bool,
    /// Whether last modified date is present.
    pub has_last_modified_date: bool,
    /// Whether access date is present.
    pub has_access_date: bool,
    /// Creation date and time.
    pub creation_date: NtTime,
    /// Last modified date and time.
    pub last_modified_date: NtTime,
    /// Last access date and time.
    pub access_date: NtTime,
    /// Whether Windows file attributes are present.
    pub has_windows_attributes: bool,
    /// Windows file attributes.
    pub windows_attributes: u32,
    /// Whether CRC is present.
    pub has_crc: bool,
    /// CRC32 checksum of uncompressed data.
    pub crc: u64,
    /// CRC32 checksum of compressed data.
    pub compressed_crc: u64,
    /// Uncompressed size in bytes.
    ///
    /// Before the entry is pushed to an `ArchiveWriter` this is read as how many bytes its reader
    /// will yield, zero meaning unknown: an LZMA or LZMA2 folder smaller than the configured
    /// dictionary is coded with a dictionary its own size, as 7-Zip does, and one that fits a
    /// single LZMA2 block is coded on one thread. [`ArchiveEntry::from_path`] fills it from the
    /// file's metadata; when no entry of a folder says, the writer reads up to 1 MiB ahead to find
    /// out. A wrong value never makes an archive unreadable; one too small only costs compression
    /// ratio and threads. Pushing the entry replaces it with the number of bytes actually read.
    pub size: u64,
    /// Compressed size in bytes.
    pub compressed_size: u64,
}

impl ArchiveEntry {
    /// Creates a new default archive entry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new archive entry representing a file.
    ///
    /// # Arguments
    /// * `entry_name` - The name/path of the file within the archive
    pub fn new_file(entry_name: &str) -> Self {
        Self {
            name: entry_name.to_string(),
            has_stream: true,
            is_directory: false,
            ..Default::default()
        }
    }

    /// Creates a new archive entry representing a directory.
    ///
    /// # Arguments
    /// * `entry_name` - The name/path of the directory within the archive
    pub fn new_directory(entry_name: &str) -> Self {
        Self {
            name: entry_name.to_string(),
            has_stream: false,
            is_directory: true,
            ..Default::default()
        }
    }

    /// Creates a new archive entry from a filesystem path.
    ///
    /// Automatically extracts metadata like timestamps and attributes from the filesystem.
    /// On Windows, backslashes in the entry name are converted to forward slashes.
    ///
    /// # Arguments
    /// * `path` - The filesystem path to extract metadata from
    /// * `entry_name` - The name/path to use for this entry within the archive
    pub fn from_path(path: impl AsRef<std::path::Path>, entry_name: String) -> Self {
        // One lookup for everything: `Path::is_file` and `Path::is_dir` are
        // each a `metadata` call of their own, and a tree of tiny files pays
        // for every lookup (on Windows an open, a query and a close each). A
        // path whose metadata cannot be read is neither, as those two say.
        match path.as_ref().metadata() {
            Ok(meta) => Self::from_metadata(&meta, entry_name),
            Err(_) => Self {
                name: Self::archive_name(entry_name),
                ..Default::default()
            },
        }
    }

    /// Creates a new archive entry from metadata the caller already holds,
    /// such as [`std::fs::DirEntry::metadata`] from a directory walk.
    ///
    /// The same as [`ArchiveEntry::from_path`] given that metadata, without
    /// looking the path up again. On Windows a directory walk's metadata
    /// comes with the listing, where a lookup by path opens the file, so a
    /// tree of small files is added with one open per file instead of two.
    /// The metadata is taken as it is: a walk's metadata describes a link
    /// itself, where `from_path` follows it.
    ///
    /// # Arguments
    /// * `meta` - The entry's metadata
    /// * `entry_name` - The name/path to use for this entry within the archive
    pub fn from_metadata(meta: &std::fs::Metadata, entry_name: String) -> Self {
        let mut entry = ArchiveEntry {
            name: Self::archive_name(entry_name),
            has_stream: meta.is_file(),
            is_directory: meta.is_dir(),
            ..Default::default()
        };
        // How much the file holds now. Pushing the entry replaces it with
        // what was actually read; until then the writer takes it as the
        // folder's size, to size the dictionary.
        if meta.is_file() {
            entry.size = meta.len();
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let mode = meta.mode();
                const ARCHIVE: u32 = 0x20;
                const READ_ONLY: u32 = 0x01;
                entry.windows_attributes = (mode << 16) | UNIX_EXTENSION | ARCHIVE;
                if mode & 0o222 == 0 {
                    entry.windows_attributes |= READ_ONLY;
                }
                entry.has_windows_attributes = true;
            }
        }
        if let Ok(modified) = meta.modified()
            && let Ok(date) = NtTime::try_from(modified)
        {
            entry.last_modified_date = date;
            entry.has_last_modified_date = entry.last_modified_date.0 > 0;
        }
        if let Ok(date) = meta.created()
            && let Ok(date) = NtTime::try_from(date)
        {
            entry.creation_date = date;
            entry.has_creation_date = entry.creation_date.0 > 0;
        }
        if let Ok(date) = meta.accessed()
            && let Ok(date) = NtTime::try_from(date)
        {
            entry.access_date = date;
            entry.has_access_date = entry.access_date.0 > 0;
        }
        entry
    }

    /// The name an entry is stored under: on Windows, backslashes become the
    /// forward slashes 7z names use.
    fn archive_name(entry_name: String) -> String {
        #[cfg(target_os = "windows")]
        let entry_name = {
            let mut name_bytes = entry_name.into_bytes();
            for b in &mut name_bytes {
                if *b == b'\\' {
                    *b = b'/';
                }
            }
            String::from_utf8(name_bytes).unwrap()
        };
        entry_name
    }

    /// Returns the name/path of this entry within the archive.
    pub fn name(&self) -> &str {
        self.name.as_ref()
    }

    /// Returns whether this entry is a directory.
    pub fn is_directory(&self) -> bool {
        self.is_directory
    }

    /// Returns whether this entry has an associated data stream.
    pub fn has_stream(&self) -> bool {
        self.has_stream
    }

    /// Returns the creation date of this entry.
    pub fn creation_date(&self) -> NtTime {
        self.creation_date
    }

    /// Returns the last modified date of this entry.
    pub fn last_modified_date(&self) -> NtTime {
        self.last_modified_date
    }

    /// Returns the uncompressed size of this entry in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Returns the Windows file attributes of this entry.
    pub fn windows_attributes(&self) -> u32 {
        self.windows_attributes
    }

    /// Returns the last access date of this entry.
    pub fn access_date(&self) -> NtTime {
        self.access_date
    }

    /// Returns whether this entry is an anti-item (used for deletion in updates).
    pub fn is_anti_item(&self) -> bool {
        self.is_anti_item
    }

    /// The Unix mode this entry carries, when it carries one.
    ///
    /// 7-Zip stores a Unix mode in the high sixteen bits of the Windows
    /// attributes and sets bit 15 to say so. A consumer that recreates
    /// permissions, or that wants to know what kind of file this is, reads it
    /// here rather than re-deriving the encoding.
    #[must_use]
    pub fn unix_mode(&self) -> Option<u32> {
        (self.has_windows_attributes && self.windows_attributes & UNIX_EXTENSION != 0)
            .then_some(self.windows_attributes >> 16)
    }

    /// Whether this entry is a symbolic link rather than a file.
    ///
    /// A symlink is stored as an ordinary entry whose *content* is the link
    /// target, so a consumer that does not check this writes a small file of
    /// text where a link was meant — and one that does create the link must
    /// treat the target as hostile, because it can point anywhere.
    #[must_use]
    pub fn is_symlink(&self) -> bool {
        const S_IFMT: u32 = 0xF000;
        const S_IFLNK: u32 = 0xA000;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if let Some(mode) = self.unix_mode()
            && mode & S_IFMT == S_IFLNK
        {
            return true;
        }
        self.has_windows_attributes && self.windows_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    /// Why this entry's stored name is not safe to join to an extraction
    /// directory, or `None` when it is.
    ///
    /// The check covers path traversal and platform-specific names that
    /// can refer to a device, a stream or a different file:
    ///
    /// - an empty name, which resolves to the directory itself;
    /// - a `..` component, which walks out of it — including as a backslash
    ///   component, because Windows separates on both and a Unix consumer that
    ///   only splits on `/` sees one harmless name where Windows sees two;
    /// - a leading `/` or `\`, which ignores the directory entirely;
    /// - a drive letter or a UNC prefix, for the same reason;
    /// - on Windows and wasm32, a device name, colon, trailing dot or trailing space;
    /// - a NUL, which truncates the path in any C API it reaches.
    #[must_use]
    pub fn unsafe_path_reason(&self) -> Option<&'static str> {
        unsafe_path_reason(&self.name)
    }

    /// Whether this entry's stored name is unsafe for extraction.
    ///
    /// See [`ArchiveEntry::unsafe_path_reason`], which says which way.
    #[must_use]
    pub fn is_unsafe_path(&self) -> bool {
        self.unsafe_path_reason().is_some()
    }
}

/// Bit 15 of the Windows attributes: the high sixteen carry a Unix mode.
const UNIX_EXTENSION: u32 = 0x8000;

// Win32 recognizes device stems even with an extension or a space before
// the extension. Only the ASCII letters fold. The three superscripts are
// also device numbers on Windows.
fn windows_device_name(part: &str) -> bool {
    let stem = part
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|name| stem.eq_ignore_ascii_case(name))
    {
        return true;
    }
    let Some((prefix, number)) = stem.split_at_checked(3) else {
        return false;
    };
    (prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT"))
        && matches!(
            number,
            "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        )
}

/// The shared implementation of [`ArchiveEntry::unsafe_path_reason`], also used
/// by the reader when the caller has asked for unsafe names to be refused.
pub(crate) fn unsafe_path_reason(name: &str) -> Option<&'static str> {
    path_reason(name, cfg!(any(windows, target_arch = "wasm32")))
}

fn path_reason(name: &str, windows: bool) -> Option<&'static str> {
    if name.is_empty() {
        return Some("the entry has no name");
    }
    if name.contains('\0') {
        return Some("the name contains a NUL");
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return Some("the name is an absolute path");
    }
    for component in name.split(['/', '\\']) {
        if component == ".." {
            return Some("the name walks out of the extraction directory");
        }
        // `C:` starting any component, not only the name: Windows parses a
        // drive only at the start of a path, so a later `C:` is an ordinary
        // component until it is pushed onto a `PathBuf`, where a component
        // with a drive replaces the whole path.
        let bytes = component.as_bytes();
        if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
            return Some("the name names a drive");
        }
        if windows && component != "." {
            if component.contains(':') || component.ends_with(['.', ' ']) {
                return Some("the component is not a regular Windows file name");
            }
            if windows_device_name(component) {
                return Some("the component names a Windows device");
            }
        }
    }
    None
}

/// Configuration for encoding methods when compressing data.
///
/// Combines an encoder method with optional encoder-specific options.
#[cfg(feature = "compress")]
#[derive(Debug, Default)]
pub struct EncoderConfiguration {
    /// The encoder method to use.
    pub method: EncoderMethod,
    /// Optional encoder-specific options.
    pub options: Option<EncoderOptions>,
}

#[cfg(feature = "compress")]
impl From<EncoderMethod> for EncoderConfiguration {
    fn from(value: EncoderMethod) -> Self {
        Self::new(value)
    }
}

#[cfg(feature = "compress")]
impl Clone for EncoderConfiguration {
    fn clone(&self) -> Self {
        Self {
            method: self.method,
            options: self.options.clone(),
        }
    }
}

#[cfg(feature = "compress")]
impl EncoderConfiguration {
    /// Creates a new encoder configuration with the specified method.
    ///
    /// # Arguments
    /// * `method` - The encoder method to use
    pub fn new(method: EncoderMethod) -> Self {
        Self {
            method,
            options: None,
        }
    }

    /// Adds encoder-specific options to this configuration.
    ///
    /// # Arguments
    /// * `options` - The encoder options to apply
    pub fn with_options(mut self, options: EncoderOptions) -> Self {
        self.options = Some(options);
        self
    }
}

/// Encoder method that can be chained (filter, compression and encryption).
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default, Hash)]
pub struct EncoderMethod(&'static str, &'static [u8]);

impl EncoderMethod {
    /// Method ID for COPY (no compression).
    pub const ID_COPY: &'static [u8] = &[0x00];
    /// Method ID for Delta filter.
    pub const ID_DELTA: &'static [u8] = &[0x03];

    /// Method ID for LZMA compression.
    pub const ID_LZMA: &'static [u8] = &[0x03, 0x01, 0x01];
    /// Method ID for BCJ x86 filter.
    pub const ID_BCJ_X86: &'static [u8] = &[0x03, 0x03, 0x01, 0x03];
    /// Method ID for BCJ2 filter.
    pub const ID_BCJ2: &'static [u8] = &[0x03, 0x03, 0x01, 0x1B];
    /// Method ID for BCJ PowerPC filter.
    pub const ID_BCJ_PPC: &'static [u8] = &[0x03, 0x03, 0x02, 0x05];
    /// Method ID for BCJ IA64 filter.
    pub const ID_BCJ_IA64: &'static [u8] = &[0x03, 0x03, 0x04, 0x01];
    /// Method ID for BCJ ARM filter.
    pub const ID_BCJ_ARM: &'static [u8] = &[0x03, 0x03, 0x05, 0x01];
    /// Method ID for BCJ ARM64 filter.
    pub const ID_BCJ_ARM64: &'static [u8] = &[0xA];
    /// Method ID for BCJ ARM Thumb filter.
    pub const ID_BCJ_ARM_THUMB: &'static [u8] = &[0x03, 0x03, 0x07, 0x01];
    /// Method ID for BCJ SPARC filter.
    pub const ID_BCJ_SPARC: &'static [u8] = &[0x03, 0x03, 0x08, 0x05];
    /// Method ID for BCJ RISCV filter.
    pub const ID_BCJ_RISCV: &'static [u8] = &[0xB];
    /// Method ID for PPMD compression.
    pub const ID_PPMD: &'static [u8] = &[0x03, 0x04, 0x01];

    /// Method ID for LZMA2 compression.
    pub const ID_LZMA2: &'static [u8] = &[0x21];
    /// Method ID for BZIP2 compression.
    pub const ID_BZIP2: &'static [u8] = &[0x04, 0x02, 0x02];
    /// Method ID for Zstandard compression.
    pub const ID_ZSTD: &'static [u8] = &[0x04, 0xF7, 0x11, 0x01];
    /// Method ID for Brotli compression.
    pub const ID_BROTLI: &'static [u8] = &[0x04, 0xF7, 0x11, 0x02];
    /// Method ID for LZ4 compression.
    pub const ID_LZ4: &'static [u8] = &[0x04, 0xF7, 0x11, 0x04];
    /// Method ID for LZS compression.
    pub const ID_LZS: &'static [u8] = &[0x04, 0xF7, 0x11, 0x05];
    /// Method ID for Lizard compression.
    pub const ID_LIZARD: &'static [u8] = &[0x04, 0xF7, 0x11, 0x06];
    /// Method ID for Deflate compression.
    pub const ID_DEFLATE: &'static [u8] = &[0x04, 0x01, 0x08];
    /// Method ID for Deflate64 compression.
    pub const ID_DEFLATE64: &'static [u8] = &[0x04, 0x01, 0x09];
    /// Method ID for AES256-SHA256 encryption.
    pub const ID_AES256_SHA256: &'static [u8] = &[0x06, 0xF1, 0x07, 0x01];

    /// COPY method (no compression).
    pub const COPY: Self = Self("COPY", Self::ID_COPY);
    /// LZMA compression method.
    pub const LZMA: Self = Self("LZMA", Self::ID_LZMA);
    /// LZMA2 compression method.
    pub const LZMA2: Self = Self("LZMA2", Self::ID_LZMA2);
    /// PPMD compression method.
    pub const PPMD: Self = Self("PPMD", Self::ID_PPMD);
    /// BZIP2 compression method.
    pub const BZIP2: Self = Self("BZIP2", Self::ID_BZIP2);
    /// Zstandard compression method.
    pub const ZSTD: Self = Self("ZSTD", Self::ID_ZSTD);
    /// Brotli compression method.
    pub const BROTLI: Self = Self("BROTLI", Self::ID_BROTLI);
    /// LZ4 compression method.
    pub const LZ4: Self = Self("LZ4", Self::ID_LZ4);
    /// LZS compression method.
    pub const LZS: Self = Self("LZS", Self::ID_LZS);
    /// Lizard compression method.
    pub const LIZARD: Self = Self("LIZARD", Self::ID_LIZARD);
    /// Deflate compression method.
    pub const DEFLATE: Self = Self("DEFLATE", Self::ID_DEFLATE);
    /// Deflate64 compression method.
    pub const DEFLATE64: Self = Self("DEFLATE64", Self::ID_DEFLATE64);
    /// AES256-SHA256 encryption method.
    pub const AES256_SHA256: Self = Self("AES256_SHA256", Self::ID_AES256_SHA256);

    /// BCJ x86 filter method.
    pub const BCJ_X86_FILTER: Self = Self("BCJ_X86", Self::ID_BCJ_X86);
    /// BCJ PowerPC filter method.
    pub const BCJ_PPC_FILTER: Self = Self("BCJ_PPC", Self::ID_BCJ_PPC);
    /// BCJ IA64 filter method.
    pub const BCJ_IA64_FILTER: Self = Self("BCJ_IA64", Self::ID_BCJ_IA64);
    /// BCJ ARM filter method.
    pub const BCJ_ARM_FILTER: Self = Self("BCJ_ARM", Self::ID_BCJ_ARM);
    /// BCJ ARM64 filter method.
    pub const BCJ_ARM64_FILTER: Self = Self("BCJ_ARM64", Self::ID_BCJ_ARM64);
    /// BCJ ARM Thumb filter method.
    pub const BCJ_ARM_THUMB_FILTER: Self = Self("BCJ_ARM_THUMB", Self::ID_BCJ_ARM_THUMB);
    /// BCJ SPARC filter method.
    pub const BCJ_SPARC_FILTER: Self = Self("BCJ_SPARC", Self::ID_BCJ_SPARC);
    /// BCJ RISC-V filter method.
    pub const BCJ_RISCV_FILTER: Self = Self("BCJ_RISCV", Self::ID_BCJ_RISCV);
    /// Delta filter method.
    pub const DELTA_FILTER: Self = Self("DELTA", Self::ID_DELTA);
    /// BCJ2 filter method.
    pub const BCJ2_FILTER: Self = Self("BCJ2", Self::ID_BCJ2);

    const ENCODING_METHODS: &'static [&'static EncoderMethod] = &[
        &Self::COPY,
        &Self::LZMA,
        &Self::LZMA2,
        &Self::PPMD,
        &Self::BZIP2,
        &Self::ZSTD,
        &Self::BROTLI,
        &Self::LZ4,
        &Self::LZS,
        &Self::LIZARD,
        &Self::DEFLATE,
        &Self::DEFLATE64,
        &Self::AES256_SHA256,
        &Self::BCJ_X86_FILTER,
        &Self::BCJ_PPC_FILTER,
        &Self::BCJ_IA64_FILTER,
        &Self::BCJ_ARM_FILTER,
        &Self::BCJ_ARM64_FILTER,
        &Self::BCJ_ARM_THUMB_FILTER,
        &Self::BCJ_SPARC_FILTER,
        &Self::BCJ_RISCV_FILTER,
        &Self::DELTA_FILTER,
        &Self::BCJ2_FILTER,
    ];

    #[inline]
    /// Returns the human-readable name of this encoder method.
    pub const fn name(&self) -> &'static str {
        self.0
    }

    #[inline]
    /// Returns the binary ID of this encoder method.
    pub const fn id(&self) -> &'static [u8] {
        self.1
    }

    #[inline]
    /// Finds an encoder method by its binary ID.
    ///
    /// # Arguments
    /// * `id` - The binary method ID to search for
    pub fn by_id(id: &[u8]) -> Option<Self> {
        Self::ENCODING_METHODS
            .iter()
            .find(|item| item.id() == id)
            .cloned()
            .cloned()
    }
}

/// Mapping structure that correlates files, blocks, and pack streams within an archive.
///
/// This structure maintains the relationships between archive entries and their
/// corresponding compression blocks and packed data streams.
#[derive(Debug, Default, Clone)]
pub struct StreamMap {
    pub(crate) block_first_pack_stream_index: Vec<usize>,
    pub(crate) pack_stream_offsets: Vec<u64>,
    /// Index of the first sub-stream of each block into `SubStreamsInfo`
    /// (`unpack_sizes` / `has_crc` / `crcs`): the running sum of
    /// `num_unpack_sub_streams` over the preceding blocks.
    pub(crate) block_first_sub_stream_index: SubStreamOffsets,
    /// Index of first file for each block.
    pub block_first_file_index: Vec<usize>,
    /// Block index for each file. A file with data maps to the block that
    /// holds it. A file without data maps to `Some(block)` when it lies
    /// inside that block's span, after the block's first streamed file and
    /// before its last; it maps to `None` when it lies outside every block's
    /// span (before the first streamed file, between two blocks, or after
    /// the last).
    pub file_block_index: Vec<Option<usize>>,
}

/// Snapshot of the parsed sub-stream prefix sums. Public block mutation must
/// not change these offsets, just as it cannot change the stored CRCs.
#[derive(Debug, Clone)]
pub(crate) enum SubStreamOffsets {
    Identity(usize),
    Explicit(Vec<usize>),
}

impl Default for SubStreamOffsets {
    fn default() -> Self {
        Self::Identity(0)
    }
}

impl SubStreamOffsets {
    // Shared with the header budget, which reserves this table during
    // parsing even though the map is built after the header is released.
    pub(crate) fn needs_table(mut counts: impl Iterator<Item = usize>) -> bool {
        counts.any(|count| count != 1)
    }

    pub(crate) fn from_counts<I>(counts: I) -> Result<Self, crate::Error>
    where
        I: ExactSizeIterator<Item = usize> + Clone,
    {
        if !Self::needs_table(counts.clone()) {
            return Ok(Self::Identity(counts.len()));
        }
        let mut offsets = Vec::with_capacity(counts.len());
        let mut next = 0usize;
        for count in counts {
            offsets.push(next);
            next = next
                .checked_add(count)
                .ok_or_else(|| crate::Error::corrupted("sub-stream index overflow"))?;
        }
        Ok(Self::Explicit(offsets))
    }

    pub(crate) fn get(&self, index: usize) -> Option<usize> {
        match self {
            Self::Identity(len) => (index < *len).then_some(index),
            Self::Explicit(offsets) => offsets.get(index).copied(),
        }
    }
}

impl StreamMap {
    /// Returns the index of the first pack stream for each block.
    /// Used for mapping blocks to their packed data streams.
    pub fn block_first_pack_stream_index(&self) -> &[usize] {
        &self.block_first_pack_stream_index
    }

    /// Returns byte offsets of each pack stream within the packed data region.
    /// Combined with pack_pos and SIGNATURE_HEADER_SIZE to get absolute offsets.
    pub fn pack_stream_offsets(&self) -> &[u64] {
        &self.pack_stream_offsets
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct StartHeader {
    pub(crate) next_header_offset: u64,
    pub(crate) next_header_size: u64,
    pub(crate) next_header_crc: u64,
}

#[cfg(test)]
mod metadata_snapshot_tests {
    use super::*;

    #[test]
    fn substream_offsets_preserve_zero_mixed_and_overflow_contracts() {
        for counts in [vec![], vec![1, 1, 1], vec![0, 2, 0, 1], vec![2, 1, 0]] {
            let offsets = SubStreamOffsets::from_counts(counts.iter().copied()).unwrap();
            let mut next = 0;
            for (index, count) in counts.iter().enumerate() {
                assert_eq!(offsets.get(index), Some(next));
                next += count;
            }
            assert_eq!(offsets.get(counts.len()), None);
            assert_eq!(offsets.get(usize::MAX), None);
            assert_eq!(
                matches!(offsets, SubStreamOffsets::Identity(_)),
                counts.iter().all(|&n| n == 1)
            );
        }
        assert!(SubStreamOffsets::from_counts([usize::MAX, 1].into_iter()).is_err());
    }

    #[test]
    fn parsed_substreams_remain_snapshots_after_public_metadata_changes() {
        let mut archive = Archive {
            blocks: vec![Block::default(), Block::default()],
            files: vec![ArchiveEntry::default(), ArchiveEntry::default()],
            ..Archive::default()
        };
        for block in &mut archive.blocks {
            block.num_unpack_sub_streams = 1;
        }
        let mut has_crc = BitSet::with_capacity(2);
        has_crc.insert(0);
        has_crc.insert(1);
        archive.sub_streams_info = Some(SubStreamsInfo {
            unpack_sizes: vec![17, u64::MAX],
            has_crc,
            crcs: vec![0x8000_0000, u32::MAX],
        });
        archive.stream_map.block_first_sub_stream_index =
            SubStreamOffsets::from_counts([1, 1].into_iter()).unwrap();
        let mut cloned = archive.clone();
        cloned.files[0].size = 99;
        cloned.files[0].crc = u64::MAX;
        cloned.blocks.swap(0, 1);
        cloned.blocks[0] = Block::default();
        cloned.blocks[0].crc = 0;
        let reader = crate::ArchiveReader::from_archive(
            cloned,
            std::io::Cursor::new(Vec::<u8>::new()),
            crate::Password::empty(),
        );
        for current in [&archive, reader.archive()] {
            assert_eq!(current.sub_stream(0).unwrap().size, 17);
            assert_eq!(current.sub_stream(0).unwrap().crc, Some(0x8000_0000));
            assert_eq!(current.block_sub_streams(1)[0].size, u64::MAX);
            assert_eq!(current.block_sub_streams(1)[0].crc, Some(u32::MAX));
            assert_eq!(
                current.stream_map.block_first_sub_stream_index.get(1),
                Some(1)
            );
        }
    }
}

#[cfg(test)]
mod windows_name_tests {
    use super::*;
    #[test]
    fn windows_device_stems_are_distinct_from_ordinary_names() {
        for name in [
            "Con",
            "prn.txt",
            "AUX .log",
            "nul",
            "ConIn$",
            "conout$.txt",
            "com1",
            "COM0",
            "lPt0.txt",
            "LPT9.dat",
            "Com²",
            "lpt³",
        ] {
            assert!(windows_device_name(name), "{name}");
        }
        for name in ["console", "x.aux", "COM10", "lpt", "éé", "日本語", "file."] {
            assert!(!windows_device_name(name), "{name}");
        }
    }

    #[test]
    fn windows_component_rules_are_host_specific() {
        for name in [
            "dir/aux.txt",
            "dir/COM0",
            "dir/LPT0.txt",
            "dir/part.",
            "dir/part ",
            "dir/part:stream",
            r"dir\LPT²",
        ] {
            assert_eq!(
                unsafe_path_reason(name).is_some(),
                cfg!(any(windows, target_arch = "wasm32")),
                "{name}"
            );
            assert!(path_reason(name, true).is_some(), "{name}");
            assert!(path_reason(name, false).is_none(), "{name}");
        }
        assert_eq!(path_reason("./dir/普通.txt", true), None);
    }
}
