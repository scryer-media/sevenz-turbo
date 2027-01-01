mod block_record;
mod counting_writer;
mod input_buffer;
#[cfg(all(test, feature = "aes256"))]
mod iv_seed_tests;
#[cfg(all(feature = "util", not(target_arch = "wasm32")))]
mod lazy_file_reader;
mod pack_info;
mod seq_reader;
mod source_reader;
mod store_sample;
mod stored_entry;
#[cfg(test)]
mod stored_header_tests;
mod unpack_info;

use std::{
    cell::Cell,
    io::{Cursor, Read, Seek, Write},
    rc::Rc,
    sync::Arc,
};
#[cfg(not(target_arch = "wasm32"))]
use std::{fs::File, path::Path};

pub(crate) use counting_writer::CountingWriter;
use lzma_turbo::crc::{Crc32, crc32 as crc32_of, crc32_combine};

pub use self::block_record::{BlockIv, BlockRecord, StreamedBlock};
#[cfg(all(feature = "util", not(target_arch = "wasm32")))]
pub(crate) use self::lazy_file_reader::LazyFileReader;
pub(crate) use self::seq_reader::SeqReader;
pub use self::source_reader::SourceReader;
pub use self::stored_entry::{PlannedEntry, PredictedSize, StoredProgress, WriterCheckpoint};
use self::{
    pack_info::PackInfo,
    unpack_info::{Bcj2SideSizes, UnpackInfo},
};
use crate::{
    ArchiveEntry, AutoFinish, AutoFinisher, ByteWriter, Error,
    archive::*,
    bitset::{BitSet, write_bit_set},
    codec::filter::pull::FilterReader,
    encoder,
};

macro_rules! write_times {
    //write_i64
    ($fn_name:tt, $nid:expr, $has_time:tt, $time:tt) => {
        write_times!($fn_name, $nid, $has_time, $time, write_u64);
    };
    ($fn_name:tt, $nid:expr, $has_time:tt, $time:tt, $write_fn:tt) => {
        fn $fn_name<H: Write>(&self, header: &mut H) -> std::io::Result<()> {
            let mut num = 0;
            for entry in self.files.iter() {
                if entry.$has_time {
                    num += 1;
                }
            }
            if num > 0 {
                header.write_u8($nid)?;
                let mut temp: Vec<u8> = Vec::with_capacity(128);
                let mut out = &mut temp;
                if num != self.files.len() {
                    out.write_u8(0)?;
                    let mut times = BitSet::with_capacity(self.files.len());
                    for i in 0..self.files.len() {
                        if self.files[i].$has_time {
                            times.insert(i);
                        }
                    }
                    write_bit_set(&mut out, &times)?;
                } else {
                    out.write_u8(1)?;
                }
                out.write_u8(0)?;
                for file in self.files.iter() {
                    if file.$has_time {
                        out.$write_fn((file.$time).into())?;
                    }
                }
                out.flush()?;
                write_u64(header, temp.len() as u64)?;
                header.write_all(&temp)?;
            }
            Ok(())
        }
    };
}

type Result<T> = std::result::Result<T, Error>;

/// Writes a 7z archive file.
///
/// # Errors and poisoning
///
/// A push that fails part way through a folder - its source fails, a coder
/// fails, or the output refuses a write - may already have put some of that
/// folder's bytes in the output. Those bytes are not in the archive's
/// bookkeeping, so the pack offsets of every later folder, and the header
/// [`finish`](Self::finish) would write, would no longer match the file.
///
/// When a push fails, the writer checks whether the output still ends where
/// its bookkeeping says. If it does, nothing of the failed push was kept and
/// the writer stays usable: a caller may skip that entry and go on. If it
/// does not, or the output's position cannot be read, the writer is
/// *poisoned*: every later `push_*` call and `finish` return
/// [`Error::WriterPoisoned`] naming the original failure (from `finish`,
/// wrapped in an [`std::io::Error`] of kind `Other`), and nothing more is
/// written. Dropping a poisoned writer, or one inside
/// [`AutoFinisher`], is fine; the archive it was writing is incomplete.
pub struct ArchiveWriter<W: Write> {
    output: W,
    files: Vec<ArchiveEntry>,
    content_methods: Arc<Vec<EncoderConfiguration>>,
    pack_info: PackInfo,
    unpack_info: UnpackInfo,
    encrypt_header: bool,
    /// What every AES IV is derived from instead of drawn; see
    /// [`ArchiveWriter::set_aes_iv_seed`].
    iv_seed: Option<[u8; 32]>,
    /// Write the end header stored; see [`ArchiveWriter::set_store_header`].
    store_header: bool,
    /// The entry [`ArchiveWriter::start_stored_entry`] opened, until
    /// [`ArchiveWriter::finish_stored_entry`] records it.
    stored: Option<Box<stored_entry::OpenStored>>,
    /// The failure that left bytes in `output` the header cannot describe;
    /// see the type's documentation.
    poisoned: Option<String>,
}

#[cfg(not(target_arch = "wasm32"))]
impl ArchiveWriter<File> {
    /// Creates a file to write a 7z archive to.
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let file = File::create(path.as_ref())
            .map_err(|e| Error::file_open(e, path.as_ref().to_string_lossy().to_string()))?;
        Self::new(file)
    }
}

/// `methods` for a folder of `size` bytes: every LZMA and LZMA2 coder is told the size (see
/// `EncoderConfiguration::sized_for`), so one whose dictionary is larger than the folder gets one
/// the folder's size, and a folder that fits one LZMA2 block skips the block-parallel coder. `None`
/// is `methods` itself: an unsized folder is coded exactly as it always was, and so, byte for byte,
/// is one no smaller than the dictionary.
fn sized_methods(
    methods: &Arc<Vec<EncoderConfiguration>>,
    size: Option<u64>,
) -> Arc<Vec<EncoderConfiguration>> {
    let Some(size) = size else {
        return Arc::clone(methods);
    };
    if methods.iter().all(|mc| mc.sized_for(size).is_none()) {
        return Arc::clone(methods);
    }
    Arc::new(
        methods
            .iter()
            .map(|mc| mc.sized_for(size).unwrap_or_else(|| mc.clone()))
            .collect(),
    )
}

/// Where the AES IV of one folder, or of the encrypted header, comes from.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aes256"), allow(dead_code))]
enum FolderIv {
    /// Drawn from the OS random source.
    Random,
    /// Derived from the writer's IV seed: see [`ArchiveWriter::set_aes_iv_seed`].
    Seeded {
        seed: [u8; 32],
        domain: u8,
        index: u64,
    },
}

/// The domain byte of a folder's seeded IV.
const IV_DOMAIN_FOLDER: u8 = 0;
/// The domain byte of the encrypted header's seeded IV.
const IV_DOMAIN_HEADER: u8 = 1;

impl FolderIv {
    /// The IV for `domain` and `index` under `seed`, or a random one without a seed.
    fn of(seed: Option<[u8; 32]>, domain: u8, index: u64) -> Self {
        match seed {
            Some(seed) => Self::Seeded {
                seed,
                domain,
                index,
            },
            None => Self::Random,
        }
    }

    /// Fills `iv`: the first 16 bytes of SHA-256(seed ‖ domain ‖ index as a
    /// little-endian u64) when seeded, OS randomness otherwise.
    #[cfg(feature = "aes256")]
    fn fill(self, iv: &mut [u8; 16]) -> Result<()> {
        match self {
            Self::Random => {
                getrandom::fill(iv).map_err(|e| Error::io_msg(std::io::Error::other(e), "AES IV"))
            }
            Self::Seeded {
                seed,
                domain,
                index,
            } => {
                let mut input = [0u8; 32 + 1 + 8];
                input[..32].copy_from_slice(&seed);
                input[32] = domain;
                input[33..].copy_from_slice(&index.to_le_bytes());
                iv.copy_from_slice(&crate::sha256(&input)[..16]);
                Ok(())
            }
        }
    }
}

/// The methods one new folder (or the encrypted header) is coded with: sized
/// for it by [`sized_methods`], and with a fresh AES IV from `iv`.
///
/// Every folder, and the header, draws its own IV, as 7-Zip does. The salt and
/// the cycle count stay those of the configured options, so the key is the
/// same for every folder; only the IV, which is written
/// into each folder's own coder properties, differs. Reusing one IV under one
/// key would make the ciphertexts of two folders that begin with the same
/// bytes begin the same.
fn folder_methods(
    methods: &Arc<Vec<EncoderConfiguration>>,
    size: Option<u64>,
    #[cfg_attr(not(feature = "aes256"), allow(unused_variables))] iv: FolderIv,
) -> Result<Arc<Vec<EncoderConfiguration>>> {
    let sized = sized_methods(methods, size);
    #[cfg(feature = "aes256")]
    {
        use crate::encoder_options::EncoderOptions;
        let encrypted =
            |mc: &EncoderConfiguration| matches!(mc.options, Some(EncoderOptions::Aes(_)));
        if sized.iter().any(encrypted) {
            // Sizing usually gave this folder its own allocation already.
            // Clone only when the configured method list is still shared.
            let mut fresh = sized;
            for mc in Arc::make_mut(&mut fresh) {
                if let Some(EncoderOptions::Aes(options)) = &mut mc.options {
                    iv.fill(&mut options.iv)?;
                }
            }
            return Ok(fresh);
        }
    }
    Ok(sized)
}

/// What the entries of one folder declare they hold, or `None` unless every file declares it.
///
/// An entry's `size` before it is pushed is read as how many bytes its reader will yield.
/// [`ArchiveEntry::from_path`] fills it from the file's metadata; zero is "unknown". One file
/// saying zero makes the whole folder unknown - a sum over the rest would understate it and shrink
/// its coder - so the folder is sized by reading ahead instead; see [`folder_size`]. Directories
/// hold no bytes and declare nothing.
fn declared_size<'a>(entries: impl IntoIterator<Item = &'a ArchiveEntry>) -> Option<u64> {
    let mut total = 0u64;
    for entry in entries.into_iter().filter(|entry| !entry.is_directory) {
        if entry.size == 0 {
            return None;
        }
        total = total.saturating_add(entry.size);
    }
    (total > 0).then_some(total)
}

/// How far the writer reads into a folder whose size no entry declared, to learn it. A folder
/// that ends within it is sized exactly; one that does not is no smaller than this, which is past
/// where a dictionary-sized setup costs more than coding the bytes.
const READ_AHEAD: u64 = 1 << 20;

/// Ordinary source-read size; large Linux LZMA folders use InputBuffer's aligned buffer.
///
/// Amortizes source reads and writes into the coder chain. A threaded coder
/// can split a write into smaller, bounded messages of its own.
const SOURCE_READ_LEN: usize = 1 << 20;

/// What a folder's compressed bytes are gathered into before they reach the archive's writer.
///
/// Coders write what they produce as they produce it - PPMd a byte at a time, the BCJ2 range
/// coder a few - and the archive's writer is often a bare `File`, so without this a folder costs
/// one write call per byte or two of output. The buffer is flushed when the folder is done,
/// explicitly, so that a failed write is an error of that push and not lost in a drop.
const OUTPUT_BUF_LEN: usize = 256 << 10;

fn output_buffer_len(size: Option<u64>) -> usize {
    // A size hint chooses only buffering, never how much input is accepted.
    // Small folders do not need a full large-stream output allocation.
    size.map_or(OUTPUT_BUF_LEN, |size| {
        (size.clamp(4096, OUTPUT_BUF_LEN as u64) as usize).next_power_of_two()
    })
}

/// The folder's size, as the entries declare it or, failing that, as reading up to
/// [`READ_AHEAD`] bytes of it finds: the bytes read, which the caller codes first, and the size
/// when it is known.
fn folder_size<'a, R: Read>(
    entries: impl IntoIterator<Item = &'a ArchiveEntry>,
    reader: &mut R,
) -> std::io::Result<(Vec<u8>, Option<u64>)> {
    if let Some(size) = declared_size(entries) {
        return Ok((Vec::new(), Some(size)));
    }
    let mut head = Vec::new();
    let n = reader.by_ref().take(READ_AHEAD).read_to_end(&mut head)? as u64;
    Ok((head, (n < READ_AHEAD).then_some(n)))
}

/// [`folder_size`] for a folder the coder may be promised the length of: one that declares no
/// more than [`READ_AHEAD`] is read ahead as well, and the third value says whether the size is a
/// fact, which it is when the folder ended within the read-ahead. A declared size is not one - a
/// file can grow after it was measured - and a coder promised too short an input fails, so only
/// a size read to the end is passed on as the coder's data limit.
///
/// The read-ahead takes one byte past [`READ_AHEAD`], so that a folder of exactly that length is
/// told apart from a longer one. When the size is a fact, the head is the whole folder: the
/// caller codes it and does not read the source again, since a reader that returned end of file
/// once may yield more later (a file appended to), which would break the promise.
fn exact_folder_size<'a, R: Read>(
    entries: impl IntoIterator<Item = &'a ArchiveEntry>,
    reader: &mut R,
) -> std::io::Result<(Vec<u8>, Option<u64>, bool)> {
    let declared = declared_size(entries);
    if declared.is_some_and(|size| size > READ_AHEAD) {
        return Ok((Vec::new(), declared, false));
    }
    let mut head = Vec::with_capacity(declared.map_or(0, |size| size as usize + 1));
    let n = reader
        .by_ref()
        .take(READ_AHEAD + 1)
        .read_to_end(&mut head)? as u64;
    Ok(if n <= READ_AHEAD {
        (head, Some(n), true)
    } else {
        (head, declared, false)
    })
}

/// Whether a folder coded with `methods` from `input` reads ahead to learn its exact size: only
/// when the coder that meets the data, at once or behind one filter, is LZMA2 and pulls `input`
/// itself, the one coder that takes the size as its window's limit. A threaded LZMA2 coder given
/// a local reader is pushed instead
/// (see [`PullCoder::drives`](crate::codec::lzma_turbo::writer::PullCoder::drives)) and never
/// takes the limit. Every other folder streams as [`folder_size`] lets it, with no more buffered
/// than it needs.
///
/// The plan is asked of the methods as a folder of [`READ_AHEAD`] bytes would be sized: one the
/// coder pulls at that size it pulls at any smaller one, since a smaller folder never has more
/// block threads.
fn sizes_exactly(
    methods: &Arc<Vec<EncoderConfiguration>>,
    input: &FolderInput<'_>,
) -> Result<bool> {
    if !encoder::DataEnd::of(methods)
        .is_some_and(|end| end.coder.method.id() == EncoderMethod::ID_LZMA2)
    {
        return Ok(false);
    }
    let sized = sized_methods(methods, Some(READ_AHEAD));
    Ok(input.plan(&sized)?.is_some())
}

/// `entry` as the archive records an entry pushed with no data: a directory,
/// an empty file or an anti-item.
fn unstreamed(mut entry: ArchiveEntry) -> ArchiveEntry {
    entry.has_stream = false;
    entry.size = 0;
    entry.compressed_size = 0;
    entry.has_crc = false;
    entry
}

/// Names of the entries in a block, for an error message. Truncated at ~512 bytes, since a solid
/// block can hold many thousands.
fn entries_names(entries: &[ArchiveEntry]) -> String {
    let mut names = String::with_capacity(512);
    for ele in entries.iter() {
        names.push_str(&ele.name);
        names.push(';');
        if names.len() > 512 {
            break;
        }
    }
    names
}

impl<W: Write + Seek> ArchiveWriter<W> {
    /// Prepares writer to write a 7z archive to.
    pub fn new(mut writer: W) -> Result<Self> {
        writer.seek(std::io::SeekFrom::Start(SIGNATURE_HEADER_SIZE))?;

        Ok(Self {
            output: writer,
            files: Default::default(),
            content_methods: Arc::new(vec![EncoderConfiguration::new(EncoderMethod::LZMA2)]),
            pack_info: Default::default(),
            unpack_info: Default::default(),
            encrypt_header: true,
            iv_seed: None,
            store_header: false,
            stored: None,
            poisoned: None,
        })
    }

    /// [`Error::WriterPoisoned`], if an earlier push poisoned the writer.
    fn check_poisoned(&self) -> Result<()> {
        match &self.poisoned {
            Some(cause) => Err(Error::WriterPoisoned(cause.clone())),
            None => Ok(()),
        }
    }

    /// [`Self::check_poisoned`], and an error while a stored entry is open:
    /// its bytes are in the output but not yet in the records, so nothing
    /// else may be pushed, and the header not written, until
    /// [`Self::finish_stored_entry`] records it.
    fn check_ready(&self) -> Result<()> {
        self.check_poisoned()?;
        if self.stored.is_some() {
            return Err(Error::invalid_argument(
                "a stored entry is open: finish it with finish_stored_entry first",
            ));
        }
        Ok(())
    }

    /// Takes the error a push failed with, poisons the writer unless the
    /// output still ends exactly where the recorded pack streams do, and
    /// hands the error back.
    fn poison_unless_consistent(&mut self, error: Error) -> Error {
        if !self.output_matches_records() {
            self.poisoned = Some(error.to_string());
        }
        error
    }

    /// Whether every byte after the signature header is a recorded pack
    /// stream of a recorded block, and nothing else: the state a header
    /// written now would describe correctly.
    fn output_matches_records(&mut self) -> bool {
        if self.pack_info.len() != self.unpack_info.pack_streams() {
            return false;
        }
        let recorded = self
            .pack_info
            .sizes
            .iter()
            .try_fold(SIGNATURE_HEADER_SIZE + self.pack_info.pos, |end, &len| {
                end.checked_add(len)
            });
        // A position that cannot be read is treated as a mismatch.
        matches!(
            (recorded, self.output.stream_position()),
            (Some(recorded), Ok(at)) if recorded == at
        )
    }

    /// Returns a wrapper around `self` that will finish the stream on drop.
    pub fn auto_finish(self) -> AutoFinisher<Self> {
        AutoFinisher(Some(self))
    }

    /// Sets the default compression methods to use for entry data. Default is LZMA2.
    pub fn set_content_methods(&mut self, content_methods: Vec<EncoderConfiguration>) -> &mut Self {
        if content_methods.is_empty() {
            return self;
        }
        self.content_methods = Arc::new(content_methods);
        self
    }

    /// Whether to enable the encryption of the -header. Default is `true`.
    pub fn set_encrypt_header(&mut self, enabled: bool) {
        self.encrypt_header = enabled;
    }

    /// Derives the AES IV of every folder this writer codes, and of the
    /// encrypted header, from `seed` instead of drawing it from the OS random
    /// source. `None`, the default, draws them.
    ///
    /// The IV is the first 16 bytes of SHA-256 over the seed, a domain byte
    /// and an index as a little-endian `u64`: domain 0 for a folder, whose
    /// index is the position in the archive of the folder's first entry
    /// (counting every entry, with or without data), and domain 1 with index
    /// 0 for the header. The index is the entry's position, not the folder's
    /// ordinal, because the threaded route of
    /// [`Self::push_archive_entries_non_solid`] codes a folder before it knows
    /// how many folders came before it; the position is known, and is the
    /// same on every route, so a seeded archive is the same bytes whichever
    /// route wrote it. Blocks from [`prepare_block`], which codes without a
    /// writer, still draw their IVs; [`prepare_block_with_iv`] and
    /// [`stream_block`] take a [`BlockIv`] that derives them the same way,
    /// from a seed and the position the block's first entry will have.
    ///
    /// With the same seed, salt, password, methods and inputs, two writes are
    /// byte for byte the same archive: that is what this is for, to write an
    /// archive again after a restart and get the bytes already published.
    /// The salt stays the caller's, in the [`AesEncoderOptions`].
    ///
    /// **The caller's duty:** a seed is used for one archive only. Two
    /// archives written under one seed, salt and password encrypt their
    /// folders under the same IVs, so folders that begin alike would show
    /// it. Draw the seed from a cryptographic random source, and keep it with
    /// the archive it belongs to.
    ///
    /// Without the `aes256` feature there is no IV and this does nothing.
    ///
    /// [`AesEncoderOptions`]: crate::encoder_options::AesEncoderOptions
    pub fn set_aes_iv_seed(&mut self, seed: Option<[u8; 32]>) -> &mut Self {
        self.iv_seed = seed;
        self
    }

    /// Writes the end header stored, never LZMA-compressed. Default `false`:
    /// the header is compressed when that makes it smaller, or always when
    /// it is encrypted.
    ///
    /// With header encryption on (see [`Self::set_encrypt_header`]) the
    /// header is still encrypted, by the AES coder alone: it is written as
    /// an encoded header whose folder has that one coder. The pack streams'
    /// checksums are left out of the header, as 7-Zip leaves them out; each
    /// file's checksum stays. So the header's length depends on the entries'
    /// names, sizes, times and attributes and on the methods, never on what
    /// the files hold, and can be known before any data is read.
    pub fn set_store_header(&mut self, enabled: bool) -> &mut Self {
        self.store_header = enabled;
        self
    }

    /// The IV source of a folder whose first entry is at `index`.
    fn folder_iv(&self, index: usize) -> FolderIv {
        FolderIv::of(self.iv_seed, IV_DOMAIN_FOLDER, index as u64)
    }

    /// Non-solid compression - Adds an archive `entry` with data from `reader`.
    ///
    /// # Example
    /// ```no_run
    /// use std::{fs::File, path::Path};
    ///
    /// use sevenz_turbo::*;
    /// let mut sz = ArchiveWriter::create("path/to/dest.7z").expect("create writer ok");
    /// let src = Path::new("path/to/source.txt");
    /// let name = "source.txt".to_string();
    /// let entry = sz
    ///     .push_archive_entry(
    ///         ArchiveEntry::from_path(&src, name),
    ///         Some(File::open(src).unwrap()),
    ///     )
    ///     .expect("ok");
    /// let compressed_size = entry.compressed_size;
    /// sz.finish().expect("done");
    /// ```
    pub fn push_archive_entry<R: Read>(
        &mut self,
        entry: ArchiveEntry,
        reader: Option<R>,
    ) -> Result<&ArchiveEntry> {
        self.check_ready()?;
        let pushed = self
            .push_entry(entry, reader, &mut encoder::FolderCoder::default())
            .map(|_| ());
        self.pushed_entry(pushed)
    }

    /// The last entry, after a push of one entry that returned `pushed`; or
    /// its error, the writer poisoned if it has to be.
    fn pushed_entry(&mut self, pushed: Result<()>) -> Result<&ArchiveEntry> {
        match pushed {
            Ok(()) => Ok(self.files.last().expect("a pushed entry is recorded")),
            Err(error) => Err(self.poison_unless_consistent(error)),
        }
    }

    /// `pushed`, or its error with the writer poisoned if it has to be, for
    /// the pushes that return the writer.
    fn pushed_self(&mut self, pushed: Result<()>) -> Result<&mut Self> {
        match pushed {
            Ok(()) => Ok(self),
            Err(error) => Err(self.poison_unless_consistent(error)),
        }
    }

    /// Adds an entry whose reader may run on scoped finder or block workers.
    /// The output stays on this thread and need not implement `Send`.
    /// Reads are serialized but can move between workers; size read-ahead
    /// may read here first. Other data-facing methods retain their pipeline.
    ///
    /// # Errors
    /// As [`Self::push_archive_entry`]: invalid coder settings, source or
    /// destination I/O failures, or an encoder failure. The threaded pull
    /// route retains source error kinds, including `Interrupted`.
    ///
    /// # Panics
    /// On the threaded pull route, reader panics resume on this thread
    /// after workers have stopped; output panics also join the scoped
    /// workers before unwinding out of the encode call. An in-progress
    /// blocking reader must return before that join can complete.
    pub fn push_archive_entry_send<R: Read + Send>(
        &mut self,
        entry: ArchiveEntry,
        mut reader: Option<R>,
    ) -> Result<&ArchiveEntry> {
        self.check_ready()?;
        let pushed = self
            .push_entry_input(
                entry,
                reader.as_mut().map(|r| FolderInput::Send(r)),
                &mut encoder::FolderCoder::default(),
            )
            .map(|_| ());
        self.pushed_entry(pushed)
    }

    /// [`ArchiveWriter::push_archive_entry`], with `coder` kept by the caller
    /// from one folder to the next.
    fn push_entry<R: Read>(
        &mut self,
        entry: ArchiveEntry,
        mut reader: Option<R>,
        coder: &mut encoder::FolderCoder,
    ) -> Result<&ArchiveEntry> {
        self.push_entry_input(entry, reader.as_mut().map(|r| FolderInput::Local(r)), coder)
    }

    fn push_entry_input(
        &mut self,
        entry: ArchiveEntry,
        reader: Option<FolderInput<'_>>,
        coder: &mut encoder::FolderCoder,
    ) -> Result<&ArchiveEntry> {
        if !entry.is_directory
            && let Some(r) = reader
        {
            let iv = self.folder_iv(self.files.len());
            let folder = encode_entry_input(
                &self.content_methods,
                iv,
                entry,
                r,
                &mut self.output,
                encoder::Bcj2Sides::Threads,
                coder,
            )?;
            return self.record_folder(folder);
        }
        self.files.push(unstreamed(entry));
        Ok(self.files.last().unwrap())
    }

    /// Records a folder [`encode_entry`] has written the main pack stream of:
    /// writes a BCJ2 folder's other three pack streams after it, and takes the
    /// pack, block and entry metadata.
    fn record_folder(&mut self, mut folder: EncodedFolder) -> Result<&ArchiveEntry> {
        let tail = match folder.bcj2.take() {
            Some(bcj2) => {
                for (bytes, _) in &bcj2.streams {
                    self.output
                        .write_all(bytes)
                        .map_err(|e| Error::io_msg(e, "write BCJ2 stream".to_string()))?;
                }
                Some(bcj2.written())
            }
            None => None,
        };
        self.record_written_folder(folder, tail)
    }

    /// [`ArchiveWriter::record_folder`] once every pack stream of the folder
    /// is in the output: `tail` is what its BCJ2 streams took, if it has them.
    fn record_written_folder(
        &mut self,
        folder: EncodedFolder,
        tail: Option<Bcj2Written>,
    ) -> Result<&ArchiveEntry> {
        let EncodedFolder {
            mut entry,
            methods,
            size,
            more_sizes,
            crc,
            compressed_len,
            compressed_crc,
            bcj2,
        } = folder;
        debug_assert!(bcj2.is_none(), "the BCJ2 streams are written before this");
        self.pack_info.add_stream(compressed_len, compressed_crc);
        let mut tail_len = 0;
        if let Some(tail) = &tail {
            for &(len, crc) in &tail.streams {
                self.pack_info.add_stream(len, crc);
                tail_len += len;
            }
        }
        entry.has_stream = true;
        entry.size = size;
        entry.crc = u64::from(crc);
        entry.has_crc = true;
        entry.compressed_crc = u64::from(compressed_crc);
        entry.compressed_size = compressed_len + tail_len;

        let mut sizes = more_sizes;
        sizes.push(size);

        self.unpack_info
            .add(methods, sizes, crc)
            .set_bcj2(tail.map(|t| t.sizes));

        self.files.push(entry);
        Ok(self.files.last().unwrap())
    }

    /// Non-solid compression of many entries, each a folder of its own, coded
    /// on up to `threads` worker threads and written in the order given.
    ///
    /// The archive is the one a loop of [`ArchiveWriter::push_archive_entry`]
    /// over `entries` writes - the same folders, in the same order, with the
    /// same bytes (but for the random IV each encrypted folder draws) - only
    /// built faster. `open(index, entry)` is called for each
    /// entry that is not a directory, on the thread that will code it, just
    /// before it is coded: it returns that entry's reader, or `None` for an
    /// entry with no data. So no more files are open at once than there are
    /// folders in flight. An entry's `size` is read, as by
    /// [`ArchiveEntry::from_path`], as how many bytes its reader will yield.
    ///
    /// Folders go to the workers when no coder of theirs starts block
    /// threads: always for a single-threaded method chain, and for a
    /// block-parallel LZMA2 one when the folder declares a size that fits one
    /// block. Any other folder, one whose coder would start block threads of
    /// its own, is coded alone on the calling thread, after every folder
    /// before it has been written, so the workers and a multi-threaded coder
    /// never run at once.
    ///
    /// **Memory.** Each worker stages at most two folders' compressed bytes,
    /// each at most 8 MiB, before it waits for the writer to take them, so
    /// what is held between the workers and the output is bounded by the
    /// thread count, whatever the folders' sizes; on top of that each worker
    /// holds one folder's coder. A folder larger than the stage streams
    /// through it as the writer catches up. A BCJ2 folder's three other pack
    /// streams are held whole by its coder until the folder ends, as
    /// [`ArchiveWriter::push_archive_entry`] holds them, and then count
    /// against the stage: a worker whose stage has no room for them waits
    /// for the writer rather than starting another folder, so no worker has
    /// more than one folder's waiting.
    ///
    /// **Threads.** A folder is coded by its worker and that worker's coder
    /// thread, which `threads` counts as one: the worker feeds the coder and
    /// waits for it. Every LZMA and LZMA2 coder in the chain has such a
    /// thread, so a chain with two of them has `threads / 2`
    /// folders in flight, and where that is one its folders are coded one at
    /// a time. A filter or AES-256 in such a chain runs on the worker between
    /// its waits and costs no thread. Any other compressor (PPMd, BZip2 and
    /// the rest) codes on the worker while the coder's thread runs, so beside
    /// an LZMA or LZMA2 coder it counts as a thread too. A BCJ2 folder's call
    /// and jump coders run on the worker itself here, where a folder coded
    /// alone gives each a thread.
    ///
    /// With `threads` at one, and on targets without threads, this is the
    /// loop of `push_archive_entry` itself.
    ///
    /// # Errors
    ///
    /// The first failure in entry order: what `open` returned, or what
    /// `push_archive_entry` would have returned for that entry. Folders before
    /// it have been written; none after it are. If the failing folder had
    /// already put bytes in the output, the writer is poisoned: see
    /// [`ArchiveWriter`].
    pub fn push_archive_entries_non_solid<R, F>(
        &mut self,
        entries: Vec<ArchiveEntry>,
        open: F,
        threads: u32,
    ) -> Result<&mut Self>
    where
        R: Read,
        F: Fn(usize, &ArchiveEntry) -> std::io::Result<Option<R>> + Sync,
    {
        self.check_ready()?;
        let pushed = self.push_non_solid(entries, open, threads);
        self.pushed_self(pushed)
    }

    /// [`ArchiveWriter::push_archive_entries_non_solid`], without the
    /// poisoning.
    fn push_non_solid<R, F>(
        &mut self,
        entries: Vec<ArchiveEntry>,
        open: F,
        threads: u32,
    ) -> Result<()>
    where
        R: Read,
        F: Fn(usize, &ArchiveEntry) -> std::io::Result<Option<R>> + Sync,
    {
        let threads = threads.clamp(1, 256);
        // Every entry is retained for the header. Reserve the known count
        // without doubling a nearly full metadata vector for one directory.
        self.files.reserve_exact(entries.len());
        // What a folder on a worker keeps busy, and so how many fit `threads`.
        let per_folder = encoder::folder_threads(&encoder::one_thread_each(&self.content_methods));
        let workers = threads / per_folder;
        // The serial route owns the entries already: move each one into the
        // header rather than keeping a second copy until the batch ends.
        let mut coder = encoder::FolderCoder::default();
        if workers <= 1 {
            for (index, entry) in entries.into_iter().enumerate() {
                self.push_owned(entry, index, &open, &mut coder)?;
            }
            return Ok(());
        }
        let parallel = |entry: &ArchiveEntry| {
            entry.is_directory
                || encoder::folder_threads(&sized_methods(
                    &self.content_methods,
                    declared_size([entry]),
                )) <= per_folder
        };
        let eligible: Vec<bool> = entries.iter().map(parallel).collect();
        let mut index = 0;
        while index < entries.len() {
            let start = index;
            while index < entries.len() && eligible[index] {
                index += 1;
            }
            // `workers` is above one here: one or fewer took the serial route.
            if index - start > 1 {
                self.push_non_solid_parallel(&entries, start..index, &open, workers, &mut coder)?;
            } else {
                for at in start..index {
                    self.push_opened(&entries, at, &open, &mut coder)?;
                }
            }
            if index < entries.len() {
                self.push_opened(&entries, index, &open, &mut coder)?;
                index += 1;
            }
        }
        Ok(())
    }

    /// One entry of [`ArchiveWriter::push_archive_entries_non_solid`], here.
    fn push_opened<R, F>(
        &mut self,
        entries: &[ArchiveEntry],
        index: usize,
        open: &F,
        coder: &mut encoder::FolderCoder,
    ) -> Result<()>
    where
        R: Read,
        F: Fn(usize, &ArchiveEntry) -> std::io::Result<Option<R>>,
    {
        self.push_owned(entries[index].clone(), index, open, coder)
    }

    fn push_owned<R, F>(
        &mut self,
        entry: ArchiveEntry,
        index: usize,
        open: &F,
        coder: &mut encoder::FolderCoder,
    ) -> Result<()>
    where
        R: Read,
        F: Fn(usize, &ArchiveEntry) -> std::io::Result<Option<R>>,
    {
        let reader = if entry.is_directory {
            None
        } else {
            open(index, &entry)
                .map_err(|e| Error::io_msg(e, format!("Open entry:{}", entry.name())))?
        };
        self.push_entry(entry, reader, coder)?;
        Ok(())
    }

    /// A run of [`ArchiveWriter::push_archive_entries_non_solid`]'s folders,
    /// coded on workers and written here in order.
    #[cfg(not(target_arch = "wasm32"))]
    fn push_non_solid_parallel<R, F>(
        &mut self,
        entries: &[ArchiveEntry],
        run: std::ops::Range<usize>,
        open: &F,
        workers: u32,
        coder: &mut encoder::FolderCoder,
    ) -> Result<()>
    where
        R: Read,
        F: Fn(usize, &ArchiveEntry) -> std::io::Result<Option<R>> + Sync,
    {
        let methods = Arc::new(encoder::one_thread_each(&self.content_methods));
        let workers = (workers as usize).min(run.len());
        // Keep a coder on its worker between folders, without exchanging it
        // through a shared pool for every file. There is at most one per worker.
        let first = run.start;
        // Every entry before the run is in `files` now, and each entry of the
        // run adds one: entry `first + job` lands at `base + job`.
        let base = self.files.len();
        let seed = self.iv_seed;
        let outcome = crate::ordered::run_with_state(
            run.len(),
            workers,
            ENCODE_WINDOW_PER_WORKER * workers,
            ENCODE_STAGE_BYTES,
            encoder::FolderCoder::default,
            |job, coder, tx| {
                let index = first + job;
                let entry = entries[index].clone();
                let result = if entry.is_directory {
                    Ok(FolderOut::Unstreamed(entry))
                } else {
                    match open(index, &entry) {
                        Err(e) => Err(Error::io_msg(e, format!("Open entry:{}", entry.name()))),
                        Ok(None) => Ok(FolderOut::Unstreamed(entry)),
                        Ok(Some(mut reader)) => {
                            let mut sink = StageSink {
                                tx: &mut *tx,
                                cancelled: false,
                            };
                            // The worker is the folder's thread: a BCJ2 chain's
                            // call and jump coders run on it, not beside it.
                            let encoded = encode_entry(
                                &methods,
                                FolderIv::of(seed, IV_DOMAIN_FOLDER, (base + job) as u64),
                                entry,
                                &mut reader,
                                &mut sink,
                                encoder::Bcj2Sides::Inline,
                                coder,
                            );
                            if sink.cancelled {
                                return;
                            }
                            encoded.map(|folder| FolderOut::Encoded(folder, None))
                        }
                    }
                };
                // A BCJ2 folder's other three pack streams follow the main
                // one through the stage, in pieces no longer than the main
                // stream's and each charged its length, so the worker waits
                // on the stage for them exactly as it did for the main
                // stream's bytes. Only their checksums and sizes ride on
                // `Done`.
                let result = match result {
                    Ok(FolderOut::Encoded(mut folder, _)) => {
                        let shipped = match folder.bcj2.take() {
                            Some(bcj2) => {
                                match send_bcj2_tail(bcj2, OUTPUT_BUF_LEN, |m, w| tx.send(m, w)) {
                                    Ok(shipped) => Some(Box::new(shipped)),
                                    Err(crate::ordered::Cancelled) => return,
                                }
                            }
                            None => None,
                        };
                        Ok(FolderOut::Encoded(folder, shipped))
                    }
                    other => other,
                };
                let _ = tx.send(EncodeMessage::Done(Box::new(result)), 0);
            },
            |_, rx| {
                // What the folder's BCJ2 tail took, stream by stream, as it
                // was written.
                let mut tail_lens = [0u64; 3];
                loop {
                    match rx.recv() {
                        Some(EncodeMessage::Data(bytes)) => self
                            .output
                            .write_all(&bytes)
                            .map_err(|e| Error::io_msg(e, "write folder".to_string()))?,
                        Some(EncodeMessage::Tail { stream, bytes }) => {
                            self.output
                                .write_all(&bytes)
                                .map_err(|e| Error::io_msg(e, "write BCJ2 stream".to_string()))?;
                            tail_lens[stream] += bytes.len() as u64;
                        }
                        Some(EncodeMessage::Done(result)) => {
                            match (*result)? {
                                FolderOut::Encoded(folder, shipped) => {
                                    let tail = match shipped {
                                        Some(shipped) => Some(shipped.written(tail_lens)),
                                        None if tail_lens == [0; 3] => None,
                                        None => {
                                            return Err(Error::internal(
                                                "a folder sent BCJ2 streams it did not declare",
                                            ));
                                        }
                                    };
                                    self.record_written_folder(folder, tail)?;
                                }
                                FolderOut::Unstreamed(entry) => {
                                    self.push_archive_entry::<&[u8]>(entry, None)?;
                                }
                            }
                            return Ok(());
                        }
                        None => {
                            return Err(Error::internal(
                                "the worker coding this folder stopped before finishing it",
                            ));
                        }
                    }
                }
            },
        );
        match outcome {
            Some(result) => result,
            // Not one worker could be started: code the run here instead.
            None => {
                for at in run {
                    self.push_opened(entries, at, open, coder)?;
                }
                Ok(())
            }
        }
    }

    #[cfg(target_arch = "wasm32")]
    fn push_non_solid_parallel<R, F>(
        &mut self,
        entries: &[ArchiveEntry],
        run: std::ops::Range<usize>,
        open: &F,
        _workers: u32,
        coder: &mut encoder::FolderCoder,
    ) -> Result<()>
    where
        R: Read,
        F: Fn(usize, &ArchiveEntry) -> std::io::Result<Option<R>> + Sync,
    {
        for at in run {
            self.push_opened(entries, at, open, coder)?;
        }
        Ok(())
    }

    /// Append a block compressed elsewhere by [`prepare_block`].
    ///
    /// Only the parts that must happen in output order: write the bytes, record the pack and block
    /// metadata, take the entries. Everything expensive already happened on whatever thread built
    /// the [`PreparedBlock`].
    ///
    /// A block holding no entries is dropped rather than written, so an empty batch does not put a
    /// junk pack stream and a zero-substream block into the archive.
    ///
    /// # Errors
    ///
    /// A failed write to the output. If it left part of the block in the
    /// output, the writer is poisoned: see [`ArchiveWriter`].
    pub fn push_prepared_block(&mut self, block: PreparedBlock) -> Result<&mut Self> {
        self.check_ready()?;
        let pushed = self.push_prepared(block);
        self.pushed_self(pushed)
    }

    /// [`ArchiveWriter::push_prepared_block`], without the poisoning.
    fn push_prepared(&mut self, block: PreparedBlock) -> Result<()> {
        if block.is_empty() {
            return Ok(());
        }

        let PreparedBlock {
            compressed,
            compressed_crc,
            entries,
            methods,
            sizes,
            crc,
            sub_stream_sizes,
            sub_stream_crcs,
            bcj2,
        } = block;

        let compressed_len = compressed.len() as u64;
        self.output
            .write_all(&compressed)
            .map_err(|e| Error::io_msg(e, "push_prepared_block: write".to_string()))?;

        self.pack_info.add_stream(compressed_len, compressed_crc);
        if let Some(bcj2) = &bcj2 {
            self.write_bcj2_tail(bcj2)?;
        }
        self.unpack_info
            .add_multiple(
                methods,
                sizes,
                crc,
                sub_stream_sizes.len() as u64,
                sub_stream_sizes,
                sub_stream_crcs,
            )
            .set_bcj2(bcj2.map(|b| b.sizes));
        self.files.extend(entries);
        Ok(())
    }

    /// Copies block `block_index` of an existing archive into this one as it
    /// is encoded, without decoding it.
    ///
    /// The block's packed streams are copied from `source` byte for byte, and
    /// its coders, sizes and CRCs are carried over as they were, so this costs
    /// a read and a write of the compressed bytes and nothing else. Each of its
    /// entries is written under the name `rename` returns for it, keeping the
    /// rest of its metadata. Renaming an entry, dropping a block's entries or
    /// adding to an archive then need no re-encoding: write the new archive
    /// from the old one's blocks.
    ///
    /// A block's entries go together, since leaving one out of a solid block
    /// means re-encoding the others. Entries without data belong to no block;
    /// push them with [`push_archive_entry`](Self::push_archive_entry) and no
    /// reader. An encrypted block stays encrypted under its original password.
    ///
    /// `archive` must be the one `source` holds, as [`Archive::read`] parsed
    /// it. Nothing is decoded, so nothing is checked against the CRCs; they are
    /// copied for the reader of the new archive to verify.
    ///
    /// # Errors
    ///
    /// `invalid_argument` if `block_index` is out of range, the archive has no
    /// stream map for the block (it has no files info), the block's entries do
    /// not match its sub-streams, or an entry has no CRC: this writer records
    /// every sub-stream's CRC. A read or write failure, or a `source` shorter
    /// than the block, returns the error; if part of the block reached the
    /// output, the writer is poisoned: see [`ArchiveWriter`].
    pub fn push_raw_block<R: Read + Seek>(
        &mut self,
        archive: &Archive,
        block_index: usize,
        source: &mut R,
        rename: impl FnMut(&ArchiveEntry) -> String,
    ) -> Result<&mut Self> {
        self.check_ready()?;
        let pushed = self.push_raw(archive, block_index, source, rename);
        self.pushed_self(pushed)
    }

    /// [`ArchiveWriter::push_raw_block`], without the poisoning. Everything is
    /// validated before the first byte is written.
    fn push_raw<R: Read + Seek>(
        &mut self,
        archive: &Archive,
        block_index: usize,
        source: &mut R,
        mut rename: impl FnMut(&ArchiveEntry) -> String,
    ) -> Result<()> {
        let invalid = |what: &str| {
            Error::invalid_argument(format!("push_raw_block: block {block_index} {what}"))
        };
        let block = archive
            .blocks
            .get(block_index)
            .ok_or_else(|| invalid("does not exist"))?;
        let map = &archive.stream_map;

        // Its sub-streams: its entries' sizes and CRCs.
        let count = block.num_unpack_sub_streams;
        let first_sub_stream = map
            .block_first_sub_stream_index
            .get(block_index)
            .ok_or_else(|| invalid("is missing from the stream map"))?;
        let info = archive.sub_streams_info.as_ref();
        let mut sub_stream_sizes = Vec::with_capacity(count);
        let mut sub_stream_crcs = Vec::with_capacity(count);
        for index in first_sub_stream..first_sub_stream + count {
            let crc = match info {
                Some(info) if info.has_crc.contains(index) => info.crcs.get(index).copied(),
                // A lone sub-stream may carry its CRC on the block instead.
                _ if count == 1 && block.has_crc => Some(block.crc as u32),
                _ => None,
            }
            .ok_or_else(|| invalid("has an entry without a CRC"))?;
            let size = match info {
                Some(info) => info.unpack_sizes.get(index).copied(),
                None if count == 1 => Some(block.get_unpack_size()),
                None => None,
            }
            .ok_or_else(|| invalid("is missing from the stream map"))?;
            sub_stream_crcs.push(crc);
            sub_stream_sizes.push(size);
        }

        // Its entries: the files with data in it, in order. An empty file
        // between two of a solid block's maps to it too, with no sub-stream.
        // The block's files are contiguous from its first, so the scan starts
        // there and stops at the first file of another block.
        let first_file = *map
            .block_first_file_index
            .get(block_index)
            .ok_or_else(|| invalid("is missing from the stream map"))?;
        let entries: Vec<ArchiveEntry> = archive
            .files
            .get(first_file..)
            .unwrap_or_default()
            .iter()
            .zip(map.file_block_index.get(first_file..).unwrap_or_default())
            .take_while(|(_, block)| **block == Some(block_index))
            .filter(|(entry, _)| entry.has_stream)
            .map(|(entry, _)| ArchiveEntry {
                name: rename(entry),
                ..entry.clone()
            })
            .collect();
        if entries.len() != count {
            return Err(invalid(&format!(
                "has {} entries for {count} sub-streams",
                entries.len()
            )));
        }

        // Its packed streams, located before anything is written.
        let first_pack_stream = *map
            .block_first_pack_stream_index
            .get(block_index)
            .ok_or_else(|| invalid("is missing from the stream map"))?;
        let mut streams = Vec::with_capacity(block.packed_streams().len());
        for pack_stream in first_pack_stream..first_pack_stream + block.packed_streams().len() {
            let (Some(&size), Some(&offset)) = (
                archive.pack_sizes.get(pack_stream),
                map.pack_stream_offsets.get(pack_stream),
            ) else {
                return Err(invalid("is missing from the stream map"));
            };
            // The header's offsets are not bounded when it is read.
            let offset = SIGNATURE_HEADER_SIZE
                .checked_add(archive.pack_pos)
                .and_then(|start| start.checked_add(offset))
                .ok_or_else(|| invalid("lies past the end of any file"))?;
            // 0 records no CRC here: a packed stream whose CRC is 0 is
            // written as one without, which only drops an optional check.
            let crc = if archive.pack_crcs_defined.contains(pack_stream) {
                archive
                    .pack_crcs
                    .get(pack_stream)
                    .map_or(0, |&crc| crc as u32)
            } else {
                0
            };
            streams.push((offset, size, crc));
        }

        for (offset, size, crc) in streams {
            source
                .seek(std::io::SeekFrom::Start(offset))
                .map_err(|e| Error::io_msg(e, "push_raw_block: seek".to_string()))?;
            let copied = std::io::copy(&mut (&mut *source).take(size), &mut self.output)
                .map_err(|e| Error::io_msg(e, "push_raw_block: copy".to_string()))?;
            if copied != size {
                return Err(Error::io_msg(
                    std::io::ErrorKind::UnexpectedEof.into(),
                    format!("push_raw_block: block {block_index} is truncated in its source"),
                ));
            }
            self.pack_info.add_stream(size, crc);
        }
        self.unpack_info
            .add_raw(block, sub_stream_sizes, sub_stream_crcs);
        self.files.extend(entries);
        Ok(())
    }

    /// Solid compression - packs `entries` into one pack.
    ///
    /// # Panics
    /// * If `entries`'s length not equals to `reader.reader_len()`
    pub fn push_archive_entries<R: Read>(
        &mut self,
        entries: Vec<ArchiveEntry>,
        reader: Vec<SourceReader<R>>,
    ) -> Result<&mut Self> {
        self.check_ready()?;
        let pushed = self.push_entries_input(entries, reader, |r| FolderInput::Local(r));
        self.pushed_self(pushed)
    }

    /// Solid compression with readers that may run on scoped finder or block
    /// workers. Reads are serialized but may move between workers, with
    /// size read-ahead here first. Output, bookkeeping and later coders stay here.
    ///
    /// # Errors
    /// As [`Self::push_archive_entries`]: invalid coder settings, source or
    /// destination I/O failures, or an encoder failure. The threaded pull
    /// route retains source error kinds, including `Interrupted`.
    ///
    /// # Panics
    /// Mismatched entry/reader counts panic. On the threaded pull route,
    /// reader panics resume here after workers have stopped; output
    /// panics also join the scoped workers before leaving the encode call.
    /// An in-progress blocking reader must return before joining can complete.
    pub fn push_archive_entries_send<R: Read + Send>(
        &mut self,
        entries: Vec<ArchiveEntry>,
        reader: Vec<SourceReader<R>>,
    ) -> Result<&mut Self> {
        self.check_ready()?;
        let pushed = self.push_entries_input(entries, reader, |r| FolderInput::Send(r));
        self.pushed_self(pushed)
    }

    fn push_entries_input<R: Read>(
        &mut self,
        entries: Vec<ArchiveEntry>,
        reader: Vec<SourceReader<R>>,
        wrap: for<'a> fn(&'a mut SeqReader<SourceReader<R>>) -> FolderInput<'a>,
    ) -> Result<()> {
        if copies_sources(&self.content_methods, &reader) {
            self.push_entries_coded::<false, R>(entries, reader, wrap)
        } else {
            self.push_entries_coded::<true, R>(entries, reader, wrap)
        }
    }

    /// [`ArchiveWriter::push_entries_input`], with the packed bytes
    /// checksummed only if `PACK_CRC`: see [`copies_only`].
    fn push_entries_coded<const PACK_CRC: bool, R: Read>(
        &mut self,
        entries: Vec<ArchiveEntry>,
        reader: Vec<SourceReader<R>>,
        wrap: for<'a> fn(&'a mut SeqReader<SourceReader<R>>) -> FolderInput<'a>,
    ) -> Result<()> {
        let mut entries = entries;
        let mut r = SeqReader::new(reader);
        assert_eq!(r.reader_len(), entries.len());
        let iv = self.folder_iv(self.files.len());
        let mut compressed_len = 0;
        let mut compressed =
            CompressWrapWriter::<_, PACK_CRC>::for_pack(&mut self.output, &mut compressed_len);
        let (head, folder) = folder_size(&entries, &mut r)
            .map_err(|e| Error::io_msg(e, format!("Encode entries:{}", entries_names(&entries))))?;
        let mut out = std::io::BufWriter::with_capacity(output_buffer_len(folder), &mut compressed);
        let content_methods = &folder_methods(&self.content_methods, folder, iv)?;
        let mut more_sizes: Vec<Rc<Cell<u64>>> = Vec::with_capacity(content_methods.len() - 1);
        let mut bcj2 = None;
        let mut input = wrap(&mut r);
        let pulled = input.plan(content_methods)?;

        let (_, size) = if let Some(pulled) = pulled {
            // Pull into the coder's owned window; the scoped finder can
            // borrow Send inputs while output remains on this thread.
            encode_pulled::<false, _>(
                content_methods,
                &pulled,
                &mut encoder::FolderCoder::default(),
                &mut input,
                head,
                &mut out,
                &mut more_sizes,
                &mut bcj2,
                encoder::Bcj2Sides::Threads,
                |e| Error::io_msg(e, format!("Encode entries:{}", entries_names(&entries))),
            )?
        } else {
            let mut w = Self::create_writer(
                content_methods,
                &mut out,
                &mut more_sizes,
                &mut bcj2,
                encoder::Bcj2Sides::Threads,
            )?;
            let mut w = CountingWriter::new(&mut w);
            w.write_all(&head).map_err(|e| {
                Error::io_msg(e, format!("Encode entries:{}", entries_names(&entries)))
            })?;
            drop(head);
            let mut buf = input_buffer::InputBuffer::new(folder, content_methods);

            loop {
                match input.read(&mut buf) {
                    Ok(n) => {
                        if n == 0 {
                            break;
                        }
                        w.write_all(&buf[..n]).map_err(|e| {
                            Error::io_msg(e, format!("Encode entries:{}", entries_names(&entries)))
                        })?;
                    }
                    Err(e) => {
                        return Err(Error::io_msg(
                            e,
                            format!("Encode entries:{}", entries_names(&entries)),
                        ));
                    }
                }
            }
            w.flush().map_err(|e| {
                Error::io_msg(e, format!("Encode entries:{}", entries_names(&entries)))
            })?;
            w.write(&[]).map_err(|e| {
                Error::io_msg(e, format!("Encode entries:{}", entries_names(&entries)))
            })?;

            (0, w.counting().get())
        };
        out.flush()
            .map_err(|e| Error::io_msg(e, format!("Encode entries:{}", entries_names(&entries))))?;
        drop(out);
        let crc = fold_source_crcs(&r);
        let compressed_crc = compressed.pack_crc(crc);
        let (sub_stream_sizes, sub_stream_crcs) = sub_streams(&mut entries, &r)?;

        self.pack_info.add_stream(compressed_len, compressed_crc);
        let content_methods = Arc::clone(content_methods);
        let bcj2 = Bcj2Packed::take(bcj2);
        if let Some(bcj2) = &bcj2 {
            self.write_bcj2_tail(bcj2)?;
        }

        let mut sizes = Vec::with_capacity(more_sizes.len() + 1);
        sizes.extend(more_sizes.iter().map(|s| s.get()));
        sizes.push(size);

        self.unpack_info
            .add_multiple(
                content_methods,
                sizes,
                crc,
                sub_stream_sizes.len() as u64,
                sub_stream_sizes,
                sub_stream_crcs,
            )
            .set_bcj2(bcj2.map(|b| b.sizes));

        self.files.extend(entries);
        Ok(())
    }

    /// Builds the coder chain for `methods` over `out`.
    ///
    /// A chain ending in BCJ2 is a four-stream block: the methods before it
    /// code the main stream, as a linear chain does, and BCJ2 brings its own
    /// coders for the call and jump streams. Its tail - the three pack
    /// streams that follow the main one - lands in `bcj2` once the chain is
    /// finished. `sides` is where those two coders run.
    fn create_writer<'a, O: Write + 'a>(
        methods: &[EncoderConfiguration],
        out: O,
        more_sized: &mut Vec<Rc<Cell<u64>>>,
        bcj2: &mut Option<encoder::Bcj2Slot>,
        sides: encoder::Bcj2Sides,
    ) -> Result<Box<dyn Write + 'a>> {
        let mut encoder: Box<dyn Write> = Box::new(out);
        let mut first = true;
        for (i, mc) in methods.iter().enumerate() {
            if mc.method.id() == EncoderMethod::ID_BCJ2 {
                Self::check_bcj2_methods(methods, i)?;
                let counting = CountingWriter::new(encoder);
                more_sized.push(counting.counting());
                let (bcj2_encoder, slot) = encoder::add_bcj2_encoder(counting, sides)?;
                *bcj2 = Some(slot);
                encoder = Box::new(bcj2_encoder);
                continue;
            }
            if !first {
                let counting = CountingWriter::new(encoder);
                more_sized.push(counting.counting());
                encoder = Box::new(encoder::add_encoder(counting, mc)?);
            } else {
                let counting = CountingWriter::new(encoder);
                encoder = Box::new(encoder::add_encoder(counting, mc)?);
            }
            first = false;
        }
        Ok(encoder)
    }

    /// BCJ2 is written only where 7-Zip puts it: last in the method list,
    /// which makes it the first coder the data meets, over at least one coder
    /// for its main stream. It is not combined with AES, which would leave
    /// the call, jump and rc streams unencrypted.
    fn check_bcj2_methods(methods: &[EncoderConfiguration], index: usize) -> Result<()> {
        if index + 1 != methods.len() {
            return Err(Error::unsupported(
                "BCJ2 must be the last content method: it is the first coder the data meets",
            ));
        }
        if index == 0 {
            return Err(Error::unsupported(
                "BCJ2 needs a coder for its main stream before it in the content methods",
            ));
        }
        if methods
            .iter()
            .any(|mc| mc.method.id() == EncoderMethod::ID_AES256_SHA256)
        {
            return Err(Error::unsupported(
                "BCJ2 cannot be combined with AES-256 encryption when writing",
            ));
        }
        Ok(())
    }

    /// Appends a BCJ2 block's rc, call and jump pack streams after its main
    /// one, and returns how many bytes they took.
    fn write_bcj2_tail(&mut self, bcj2: &Bcj2Packed) -> Result<u64> {
        let mut total = 0;
        for (bytes, crc) in &bcj2.streams {
            self.output
                .write_all(bytes)
                .map_err(|e| Error::io_msg(e, "write BCJ2 stream".to_string()))?;
            self.pack_info.add_stream(bytes.len() as u64, *crc);
            total += bytes.len() as u64;
        }
        Ok(total)
    }

    /// Finishes the compression.
    ///
    /// # Errors
    ///
    /// A failed write or seek on the output, or, if the writer was poisoned by
    /// an earlier push, an error of kind `Other` carrying
    /// [`Error::WriterPoisoned`]; nothing is written then. See
    /// [`ArchiveWriter`].
    pub fn finish(mut self) -> std::io::Result<W> {
        if let Err(poisoned) = self.check_ready() {
            return Err(std::io::Error::other(poisoned));
        }
        let mut header: Vec<u8> = Vec::with_capacity(64 * 1024);
        self.write_encoded_header(&mut header)?;
        let header_pos = self.output.stream_position()?;
        self.output.write_all(&header)?;
        let crc32 = crc32_of(&header);
        let mut hh = [0u8; SIGNATURE_HEADER_SIZE as usize];
        {
            let mut hhw = hh.as_mut_slice();
            //sig
            hhw.write_all(SEVEN_Z_SIGNATURE)?;
            //version
            hhw.write_u8(0)?;
            hhw.write_u8(4)?;
            //placeholder for crc: index = 8
            hhw.write_u32(0)?;

            // start header
            hhw.write_u64(header_pos - SIGNATURE_HEADER_SIZE)?;
            // The next header's size is a full UINT64 in the start header
            // (7-Zip's `WriteStartHeader`); masking it to 32 bits would
            // record the wrong size for a header past 4 GiB.
            hhw.write_u64(header.len() as u64)?;
            hhw.write_u32(crc32)?;
        }
        let crc32 = crc32_of(&hh[12..]);
        hh[8..12].copy_from_slice(&crc32.to_le_bytes());

        self.output.seek(std::io::SeekFrom::Start(0))?;
        self.output.write_all(&hh)?;
        self.output.flush()?;
        Ok(self.output)
    }

    fn write_header<H: Write>(&mut self, header: &mut H) -> std::io::Result<()> {
        header.write_u8(K_HEADER)?;
        header.write_u8(K_MAIN_STREAMS_INFO)?;
        self.write_streams_info(header)?;
        self.write_files_info(header)?;
        header.write_u8(K_END)?;
        Ok(())
    }

    fn write_encoded_header<H: Write>(&mut self, header: &mut H) -> std::io::Result<()> {
        let mut raw_header = Vec::with_capacity(64 * 1024);
        self.write_header(&mut raw_header)?;
        // Only finish calls this: the serialized header now owns every
        // member record needed below. Release those records before allocating
        // the header coder's dictionary and match-finder tables.
        self.files = Vec::new();
        self.pack_info = PackInfo::default();
        self.unpack_info = UnpackInfo::default();
        let mut pack_info = PackInfo::default();

        let position = self.output.stream_position()?;
        let pos = position - SIGNATURE_HEADER_SIZE;
        pack_info.pos = pos;

        let mut more_sizes = vec![];
        let size = raw_header.len() as u64;
        let crc32 = crc32_of(&raw_header);
        let mut methods: Vec<EncoderConfiguration> = self.header_aes_method().into_iter().collect();
        let must_encrypt_header = !methods.is_empty();
        let header_iv = FolderIv::of(self.iv_seed, IV_DOMAIN_HEADER, 0);

        if self.store_header && !must_encrypt_header {
            header.write_all(&raw_header)?;
            return Ok(());
        }

        let mut encoded_data = Vec::with_capacity(size as usize / 2);
        let mut compress_size = 0;
        let mut compressed = CompressWrapWriter::new(&mut encoded_data, &mut compress_size);
        let methods = if self.store_header {
            // Stored: the AES coder alone, over the raw header.
            let methods = folder_methods(&Arc::new(methods), Some(size), header_iv)
                .map_err(std::io::Error::other)?;
            let mut w = Self::create_writer(
                &methods,
                &mut compressed,
                &mut more_sizes,
                &mut None,
                encoder::Bcj2Sides::Threads,
            )
            .map_err(std::io::Error::other)?;
            w.write_all(&raw_header)?;
            w.flush()?;
            // The empty write ends the coder, which pads the last block.
            let _ended: usize = w.write(&[])?;
            drop(w);
            methods
        } else {
            let (header_method, pulled) = encoder::header_coder(size);
            methods.push(header_method);

            // The header's length is known: a dictionary larger than it is never used.
            let methods = folder_methods(&Arc::new(methods), Some(size), header_iv)
                .map_err(std::io::Error::other)?;

            // The header's first coder is always single-threaded LZMA. Pull it
            // here, as for a single-threaded data folder, keeping the optional
            // AES coder and its size counter after it in the same order.
            encode_pulled::<false, _>(
                &methods,
                &pulled,
                &mut encoder::FolderCoder::default(),
                &mut FolderInput::Local(&mut raw_header.as_slice()),
                Vec::new(),
                &mut compressed,
                &mut more_sizes,
                &mut None,
                encoder::Bcj2Sides::Threads,
                Error::from,
            )
            .map_err(std::io::Error::other)?;
            methods
        };

        let compress_crc = compressed.crc_value();
        let compress_size = *compressed.bytes_written;
        pack_info.omit_digests = self.store_header;

        if !must_encrypt_header && compress_size + 20 >= size {
            // We have an unencrypted header and the compression made increased the data size,
            // so we write the raw header data without compressing it to save space.
            header.write_all(&raw_header)?;
            return Ok(());
        }
        self.output.write_all(&encoded_data)?;

        pack_info.add_stream(compress_size, compress_crc);

        let mut sizes = Vec::with_capacity(1 + more_sizes.len());
        sizes.extend(more_sizes.iter().map(|s| s.get()));
        sizes.push(size);
        write_encoded_header_record(header, pack_info, methods, sizes, crc32)
    }

    /// The AES coder the end header is encrypted with: the first in the
    /// content methods, when header encryption is on.
    fn header_aes_method(&self) -> Option<EncoderConfiguration> {
        if !self.encrypt_header {
            return None;
        }
        self.content_methods
            .iter()
            .find(|conf| conf.method.id() == EncoderMethod::AES256_SHA256.id())
            .cloned()
    }

    fn write_streams_info<H: Write>(&mut self, header: &mut H) -> std::io::Result<()> {
        if self.pack_info.len() > 0 {
            self.pack_info.omit_digests = self.store_header;
            self.pack_info.write_to(header)?;
            self.unpack_info.write_to(header)?;
        }
        self.unpack_info.write_substreams(header)?;

        header.write_u8(K_END)?;
        Ok(())
    }

    fn write_files_info<H: Write>(&self, header: &mut H) -> std::io::Result<()> {
        header.write_u8(K_FILES_INFO)?;
        write_u64(header, self.files.len() as u64)?;
        self.write_file_empty_streams(header)?;
        self.write_file_names(header)?;
        self.write_file_ctimes(header)?;
        self.write_file_atimes(header)?;
        self.write_file_mtimes(header)?;
        self.write_file_windows_attrs(header)?;
        header.write_u8(K_END)?;
        Ok(())
    }

    fn write_file_empty_streams<H: Write>(&self, header: &mut H) -> std::io::Result<()> {
        let count = self.files.iter().filter(|entry| !entry.has_stream).count();
        if count == 0 {
            return Ok(());
        }
        let mut streams = BitSet::with_capacity(self.files.len());
        // EmptyFile and Anti have one bit per entry without a stream,
        // including any clear bits after the last set bit.
        let mut files = BitSet::with_capacity(count);
        let mut anti = BitSet::with_capacity(count);
        let mut empty = 0;
        for (i, entry) in self.files.iter().enumerate() {
            if !entry.has_stream {
                streams.insert(i);
                if !entry.is_directory() {
                    files.insert(empty);
                }
                if entry.is_anti_item() {
                    anti.insert(empty);
                }
                empty += 1;
            }
        }
        for (property, set) in [
            (K_EMPTY_STREAM, streams),
            (K_EMPTY_FILE, files),
            (K_ANTI, anti),
        ] {
            let bytes = set.as_bytes();
            if bytes.iter().any(|&byte| byte != 0) {
                header.write_u8(property)?;
                write_u64(header, bytes.len() as u64)?;
                header.write_all(bytes)?;
            }
        }
        Ok(())
    }

    fn write_file_names<H: Write>(&self, header: &mut H) -> std::io::Result<()> {
        header.write_u8(K_NAME)?;
        let mut temp: Vec<u8> = Vec::with_capacity(128);
        let out = &mut temp;
        out.write_u8(0)?;
        for file in self.files.iter() {
            let name = file.name();
            #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
            let name = crate::names::write_prefix(name, out);
            for c in name.encode_utf16() {
                let buf = c.to_le_bytes();
                out.write_all(&buf)?;
            }
            out.write_all(&[0u8; 2])?;
        }
        write_u64(header, temp.len() as u64)?;
        header.write_all(temp.as_slice())?;
        Ok(())
    }

    write_times!(
        write_file_ctimes,
        K_C_TIME,
        has_creation_date,
        creation_date
    );
    write_times!(write_file_atimes, K_A_TIME, has_access_date, access_date);
    write_times!(
        write_file_mtimes,
        K_M_TIME,
        has_last_modified_date,
        last_modified_date
    );
    write_times!(
        write_file_windows_attrs,
        K_WIN_ATTRIBUTES,
        has_windows_attributes,
        windows_attributes,
        write_u32
    );
}

impl<W: Write + Seek> AutoFinish for ArchiveWriter<W> {
    fn finish_ignore_error(self) {
        let _ = self.finish();
    }
}

/// The record that points a reader at an encoded end header: `pack_info`
/// locates its one pack stream, and its folder is `methods` with unpack
/// `sizes`, over a raw header whose checksum is `crc`.
fn write_encoded_header_record<H: Write>(
    header: &mut H,
    mut pack_info: PackInfo,
    methods: Arc<Vec<EncoderConfiguration>>,
    sizes: Vec<u64>,
    crc: u32,
) -> std::io::Result<()> {
    let mut unpack_info = UnpackInfo::default();
    unpack_info.add(methods, sizes, crc);
    header.write_u8(K_ENCODED_HEADER)?;
    pack_info.write_to(header)?;
    unpack_info.write_to_with_block_crcs(header)?;
    header.write_u8(K_END)?;
    Ok(())
}

pub(crate) fn write_u64<W: Write>(header: &mut W, mut value: u64) -> std::io::Result<()> {
    let mut first = 0;
    let mut mask = 0x80;
    let mut i = 0;
    while i < 8 {
        if value < (1u64 << (7 * (i + 1))) {
            first |= value >> (8 * i);
            break;
        }
        first |= mask;
        mask >>= 1;
        i += 1;
    }
    header.write_u8((first & 0xFF) as u8)?;
    while i > 0 {
        header.write_u8((value & 0xFF) as u8)?;
        value >>= 8;
        i -= 1;
    }
    Ok(())
}

/// One non-solid folder, coded: its main pack stream has gone to the output
/// it was coded into, and this is everything else the archive records.
struct EncodedFolder {
    entry: ArchiveEntry,
    methods: Arc<Vec<EncoderConfiguration>>,
    /// The folder's unpacked size: the entry's.
    size: u64,
    /// The unpacked sizes of the coders after the first, in chain order.
    more_sizes: Vec<u64>,
    crc: u32,
    compressed_len: u64,
    compressed_crc: u32,
    bcj2: Option<Bcj2Packed>,
}

/// Sizes and CRCs of a solid block's sub-streams: one per entry with a stream, in order.
/// Sets each entry's size and CRC from what its reader returned. An entry without a stream
/// (a directory, an empty file or an anti-item) owns no sub-stream, so its reader must return
/// nothing; giving it one would shift every later entry's data onto the wrong entry.
fn sub_streams<R>(
    entries: &mut [ArchiveEntry],
    readers: &[SourceReader<R>],
) -> Result<(Vec<u64>, Vec<u32>)> {
    let mut sizes = Vec::with_capacity(entries.len());
    let mut crcs = Vec::with_capacity(entries.len());
    for (entry, reader) in entries.iter_mut().zip(readers) {
        if !entry.has_stream {
            if reader.read_count_u64() != 0 {
                return Err(Error::invalid_argument(format!(
                    "entry '{}' has no stream, but its reader returned {} bytes",
                    entry.name,
                    reader.read_count_u64()
                )));
            }
            entry.crc = 0;
            entry.size = 0;
            entry.has_crc = false;
            continue;
        }
        entry.crc = reader.crc_value() as u64;
        entry.size = reader.read_count_u64();
        entry.has_crc = true;
        sizes.push(entry.size);
        crcs.push(entry.crc as u32);
    }
    Ok((sizes, crcs))
}

/// Whether a folder coded with `methods` packs exactly the bytes it is given:
/// its chain is one COPY coder and nothing else. Its packed checksum is then
/// its unpacked one, and the bytes are checksummed once.
fn copies_only(methods: &[EncoderConfiguration]) -> bool {
    matches!(methods, [only] if only.method.id() == EncoderMethod::ID_COPY)
}

/// [`copies_only`] for a folder whose unpacked checksum is folded from its
/// `sources`. A source read from before it was handed over checksums bytes
/// the folder never packs, so such a folder keeps its own packed checksum.
fn copies_sources<R>(methods: &[EncoderConfiguration], sources: &[SourceReader<R>]) -> bool {
    copies_only(methods) && sources_unread(sources)
}

/// Whether nothing was read from `sources` before they were handed over.
fn sources_unread<R>(sources: &[SourceReader<R>]) -> bool {
    sources.iter().all(|source| source.read_count_u64() == 0)
}

/// C: `CFolderInStream::Read` checksums each file once. Preserve our folder
/// checksum by folding those checksums instead of hashing every byte twice.
fn fold_source_crcs<R>(readers: &[SourceReader<R>]) -> u32 {
    let Some((first, rest)) = readers.split_first() else {
        return 0;
    };
    rest.iter().fold(first.crc_value(), |crc, source| {
        crc32_combine(crc, source.crc_value(), source.read_count_u64())
    })
}

/// Keeps a reader's Send capability until the scoped finder borrows it.
/// This enum itself is deliberately not Send: local readers remain valid.
enum FolderInput<'a> {
    Local(&'a mut dyn Read),
    Send(&'a mut (dyn Read + Send)),
}

impl Read for FolderInput<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Local(input) => input.read(buf),
            Self::Send(input) => input.read(buf),
        }
    }
}

impl FolderInput<'_> {
    fn plan(&self, methods: &[EncoderConfiguration]) -> Result<Option<encoder::PulledCoder>> {
        match self {
            Self::Local(_) => encoder::FolderCoder::plan(methods),
            Self::Send(_) => encoder::FolderCoder::plan_send(methods),
        }
    }

    fn encode<const CHECKSUM: bool>(
        &mut self,
        prefix: Vec<u8>,
        coder: &mut encoder::FolderCoder,
        plan: &encoder::PulledCoder,
        out: &mut dyn Write,
    ) -> std::io::Result<(u32, u64)> {
        let mut read_len = 0;
        let crc = match self {
            Self::Local(reader) => {
                let mut input = CrcReader {
                    inner: ReadAhead::new(prefix, &mut **reader),
                    crc: CHECKSUM.then(Crc32::new),
                    read: &mut read_len,
                };
                coder.encode(plan, &mut input, out)?;
                input.crc
            }
            Self::Send(reader) => {
                let mut input = CrcReader {
                    inner: ReadAhead::new(prefix, &mut **reader),
                    crc: CHECKSUM.then(Crc32::new),
                    read: &mut read_len,
                };
                coder.encode_send(plan, &mut FolderReadCap(&mut input), out)?;
                // All workers joined: checksum and count are ours again.
                input.crc
            }
        };
        Ok((crc.map_or(0, Crc32::finalize), read_len))
    }
}

/// What was read ahead of a coder, then the rest of its source. The bytes read
/// ahead are freed once they are read, not held until the folder ends.
///
/// The read that takes the last of them goes on into the source, so that it is
/// no shorter than it would be had nothing been read ahead: LZMA2's
/// incompressible skip passes over a chunk only if all of it has been read.
struct ReadAhead<R> {
    head: Cursor<Vec<u8>>,
    inner: R,
    /// What the source failed with in a read that had bytes to return.
    failed: Option<std::io::Error>,
}

impl<R> ReadAhead<R> {
    fn new(head: Vec<u8>, inner: R) -> Self {
        Self {
            head: Cursor::new(head),
            inner,
            failed: None,
        }
    }
}

impl<R: Read> Read for ReadAhead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(error) = self.failed.take() {
            return Err(error);
        }
        if self.head.get_ref().is_empty() {
            return self.inner.read(buf);
        }
        let mut n = self.head.read(buf)?;
        if self.head.position() == self.head.get_ref().len() as u64 {
            self.head = Cursor::default();
            if n < buf.len() {
                match self.inner.read(&mut buf[n..]) {
                    Ok(more) => n += more,
                    Err(error) => self.failed = Some(error),
                }
            }
        }
        Ok(n)
    }
}

/// C++: CFolderInStream::Read caps each request before reading and CRCing
/// the same destination bytes. Keep that order for the Send archive route;
/// this wrapper owns no staging buffer and does not limit the stream length.
struct FolderReadCap<R>(R);

impl<R: Read> Read for FolderReadCap<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(1 << 20);
        self.0.read(&mut buf[..n])
    }
}

/// Codes one folder whose data-facing coder pulls `input` directly, or through
/// the one filter before it, locally or through its scoped workers. The rest
/// of `methods` is built on this thread as `create_writer` builds a chain. Returns the CRC-32 and length
/// of what was read. With `CHECKSUM` disabled, the caller already owns the
/// checksum and the returned CRC is zero; input length is still counted.
#[allow(clippy::too_many_arguments)]
fn encode_pulled<const CHECKSUM: bool, W: Write>(
    methods: &[EncoderConfiguration],
    pulled: &encoder::PulledCoder,
    coder: &mut encoder::FolderCoder,
    input: &mut FolderInput<'_>,
    prefix: Vec<u8>,
    out: &mut W,
    more_sizes: &mut Vec<Rc<Cell<u64>>>,
    bcj2: &mut Option<encoder::Bcj2Slot>,
    sides: encoder::Bcj2Sides,
    error: impl Fn(std::io::Error) -> Error,
) -> Result<(u32, u64)> {
    // The data meets the last method first. The chain after it is built as
    // `create_writer` builds it, and the counter `create_writer` would put
    // under the pulled coder - the size of what it codes into the next
    // coder - is put there here.
    let rest = &methods[..methods.len() - 1 - usize::from(pulled.filters())];
    let mut chain: Box<dyn Write + '_> = if rest.is_empty() {
        Box::new(out)
    } else {
        let rest = ArchiveWriter::<std::io::Cursor<Vec<u8>>>::create_writer(
            rest, out, more_sizes, bcj2, sides,
        )?;
        let counting = CountingWriter::new(rest);
        more_sizes.push(counting.counting());
        Box::new(counting)
    };
    let result = input
        .encode::<CHECKSUM>(prefix, coder, pulled, &mut chain)
        .map_err(&error)?;
    chain.flush().map_err(&error)?;
    // The empty write ends every coder after this one.
    chain.write(&[]).map_err(&error)?;
    drop(chain);
    if pulled.filters() {
        // What a filter makes is as long as what it is given.
        more_sizes.push(Rc::new(Cell::new(result.1)));
    }
    Ok(result)
}

/// Codes an entry's folder, retaining a pulled coder for the next folder
/// when possible. Both input and packed CRCs are computed on this worker, in
/// one pass where they are the same (see [`copies_only`]).
/// Only the threaded non-solid path calls it, which wasm32 does not build.
#[cfg(not(target_arch = "wasm32"))]
fn encode_entry<R: Read, O: Write>(
    content_methods: &Arc<Vec<EncoderConfiguration>>,
    iv: FolderIv,
    entry: ArchiveEntry,
    r: &mut R,
    output: O,
    sides: encoder::Bcj2Sides,
    coder: &mut encoder::FolderCoder,
) -> Result<EncodedFolder> {
    encode_entry_input(
        content_methods,
        iv,
        entry,
        FolderInput::Local(r),
        output,
        sides,
        coder,
    )
}

fn encode_entry_input<O: Write>(
    content_methods: &Arc<Vec<EncoderConfiguration>>,
    iv: FolderIv,
    entry: ArchiveEntry,
    mut r: FolderInput<'_>,
    output: O,
    sides: encoder::Bcj2Sides,
    coder: &mut encoder::FolderCoder,
) -> Result<EncodedFolder> {
    let read_error = |e| Error::io_msg(e, format!("Encode entry:{}", entry.name()));
    let (mut head, folder, exact) = if sizes_exactly(content_methods, &r)? {
        exact_folder_size([&entry], &mut r)
    } else {
        folder_size([&entry], &mut r).map(|(head, folder)| (head, folder, false))
    }
    .map_err(read_error)?;
    let stored = stored_methods(content_methods).map(Arc::new);
    // A file of undeclared size, or a small one, has been read ahead already.
    // A longer declared one is read now, once, however long it turns out.
    if stored.is_some() && head.is_empty() && !exact {
        head = store_sample::read_sample(&mut r, folder).map_err(read_error)?;
    }
    let sample = &head[..head.len().min(store_sample::STORE_SAMPLE_LEN)];
    let content_methods = match &stored {
        Some(stored) if store_sample::looks_incompressible(sample) => stored,
        _ => content_methods,
    };
    // The coder is sized as a folder that does not read ahead is: by the entry's declaration
    // when it makes one, a hint, so that a misdeclared folder codes to the same bytes whether or
    // not its coder reads ahead. The length read to the end is the coder's limit alone.
    let sized = SizedFolder {
        head,
        folder: declared_size([&entry]).or(folder),
        limit: folder.filter(|_| exact),
        iv,
    };
    // An exact size is the head, all of it: the source is not read again.
    let mut ended = std::io::empty();
    match r {
        FolderInput::Local(_) if exact => {
            let r = FolderInput::Local(&mut ended);
            encode_sized_entry(content_methods, entry, r, sized, output, sides, coder)
        }
        FolderInput::Send(_) if exact => {
            let r = FolderInput::Send(&mut ended);
            encode_sized_entry(content_methods, entry, r, sized, output, sides, coder)
        }
        r => encode_sized_entry(content_methods, entry, r, sized, output, sides, coder),
    }
}

/// What reading the start of a folder found: the bytes read, the size the folder's coder is
/// sized for when known, and its exact length when it was read to its end (see
/// [`exact_folder_size`]).
struct SizedFolder {
    head: Vec<u8>,
    folder: Option<u64>,
    limit: Option<u64>,
    /// Where the folder's AES IV comes from.
    iv: FolderIv,
}

fn encode_sized_entry<O: Write>(
    content_methods: &Arc<Vec<EncoderConfiguration>>,
    entry: ArchiveEntry,
    r: FolderInput<'_>,
    sized: SizedFolder,
    output: O,
    sides: encoder::Bcj2Sides,
    coder: &mut encoder::FolderCoder,
) -> Result<EncodedFolder> {
    let encode = if copies_only(content_methods) {
        encode_entry_coded::<false, O>
    } else {
        encode_entry_coded::<true, O>
    };
    encode(content_methods, entry, r, sized, output, sides, coder)
}

/// [`encode_sized_entry`], with the packed bytes checksummed only if
/// `PACK_CRC`: see [`copies_only`].
fn encode_entry_coded<const PACK_CRC: bool, O: Write>(
    content_methods: &Arc<Vec<EncoderConfiguration>>,
    entry: ArchiveEntry,
    mut r: FolderInput<'_>,
    sized: SizedFolder,
    output: O,
    sides: encoder::Bcj2Sides,
    coder: &mut encoder::FolderCoder,
) -> Result<EncodedFolder> {
    let SizedFolder {
        head,
        folder,
        limit,
        iv,
    } = sized;
    let mut compressed_len = 0;
    let mut compressed = CompressWrapWriter::<_, PACK_CRC>::for_pack(output, &mut compressed_len);
    let mut more_sizes: Vec<Rc<Cell<u64>>> = Vec::with_capacity(content_methods.len() - 1);
    let mut out = std::io::BufWriter::with_capacity(output_buffer_len(folder), &mut compressed);
    let methods = folder_methods(content_methods, folder, iv)?;
    let mut bcj2 = None;
    let pulled = r
        .plan(&methods)?
        .map(|pulled| pulled.with_data_limit(limit));

    let (crc, size) = if let Some(pulled) = pulled {
        encode_pulled::<true, _>(
            &methods,
            &pulled,
            coder,
            &mut r,
            head,
            &mut out,
            &mut more_sizes,
            &mut bcj2,
            sides,
            |e| Error::io_msg(e, format!("Encode entry:{}", entry.name())),
        )?
    } else {
        let mut w = ArchiveWriter::<std::io::Cursor<Vec<u8>>>::create_writer(
            &methods,
            &mut out,
            &mut more_sizes,
            &mut bcj2,
            sides,
        )?;
        let mut write_len = 0;
        let mut w = CompressWrapWriter::new(&mut w, &mut write_len);
        w.write_all(&head)
            .map_err(|e| Error::io_msg(e, format!("Encode entry:{}", entry.name())))?;
        drop(head);
        let mut buf = input_buffer::InputBuffer::new(folder, &methods);
        loop {
            match r.read(&mut buf) {
                Ok(n) => {
                    if n == 0 {
                        break;
                    }
                    w.write_all(&buf[..n])
                        .map_err(|e| Error::io_msg(e, format!("Encode entry:{}", entry.name())))?;
                }
                Err(e) => {
                    return Err(Error::io_msg(e, format!("Encode entry:{}", entry.name())));
                }
            }
        }
        w.flush()
            .map_err(|e| Error::io_msg(e, format!("Encode entry:{}", entry.name())))?;
        w.write(&[])
            .map_err(|e| Error::io_msg(e, format!("Encode entry:{}", entry.name())))?;

        (w.crc_value(), write_len)
    };
    out.flush()
        .map_err(|e| Error::io_msg(e, format!("Encode entry:{}", entry.name())))?;
    drop(out);
    let compressed_crc = compressed.pack_crc(crc);
    Ok(EncodedFolder {
        entry,
        methods,
        size,
        more_sizes: more_sizes.iter().map(|s| s.get()).collect(),
        crc,
        compressed_len,
        compressed_crc,
        bcj2: Bcj2Packed::take(bcj2),
    })
}

/// What each encode worker may stage, compressed, before it waits for the
/// writer: per folder, with up to [`ENCODE_WINDOW_PER_WORKER`] folders per
/// worker.
#[cfg(not(target_arch = "wasm32"))]
const ENCODE_STAGE_BYTES: usize = 8 << 20;

/// Folders each encode worker may be ahead of the writer: the one it is
/// coding and one finished and waiting.
#[cfg(not(target_arch = "wasm32"))]
const ENCODE_WINDOW_PER_WORKER: usize = 2;

/// A folder a worker coded, or an entry with no data to code.
#[cfg(not(target_arch = "wasm32"))]
enum FolderOut {
    /// The folder, with what its BCJ2 streams declared once they were sent.
    Encoded(EncodedFolder, Option<Box<Bcj2Shipped>>),
    Unstreamed(ArchiveEntry),
}

#[cfg(not(target_arch = "wasm32"))]
enum EncodeMessage {
    /// The next compressed bytes of the folder's main pack stream.
    Data(Vec<u8>),
    /// The next bytes of one of a BCJ2 folder's other pack streams: `stream`
    /// is 0 for rc, 1 for call, 2 for jump, and they come in that order,
    /// after the main stream.
    Tail { stream: usize, bytes: Vec<u8> },
    /// The folder is coded.
    Done(Box<Result<FolderOut>>),
}

/// What a BCJ2 folder's other three pack streams declared once a worker had
/// sent their bytes through the stage: their checksums, in pack order, and
/// the call and jump streams' sizes before their coders.
#[cfg(not(target_arch = "wasm32"))]
struct Bcj2Shipped {
    crcs: [u32; 3],
    sizes: Bcj2SideSizes,
}

#[cfg(not(target_arch = "wasm32"))]
impl Bcj2Shipped {
    /// The streams as the writer wrote them, `lens` long.
    fn written(self, lens: [u64; 3]) -> Bcj2Written {
        Bcj2Written {
            streams: [0, 1, 2].map(|i| (lens[i], self.crcs[i])),
            sizes: self.sizes,
        }
    }
}

/// Sends a BCJ2 folder's rc, call and jump streams through the stage, in
/// that order, in pieces of at most `chunk` bytes, each charged its length.
#[cfg(not(target_arch = "wasm32"))]
fn send_bcj2_tail(
    bcj2: Bcj2Packed,
    chunk: usize,
    mut send: impl FnMut(EncodeMessage, usize) -> std::result::Result<(), crate::ordered::Cancelled>,
) -> std::result::Result<Bcj2Shipped, crate::ordered::Cancelled> {
    let Bcj2Packed { streams, sizes } = bcj2;
    let mut crcs = [0u32; 3];
    for (stream, (bytes, crc)) in streams.into_iter().enumerate() {
        crcs[stream] = crc;
        for piece in bytes.chunks(chunk.max(1)) {
            send(
                EncodeMessage::Tail {
                    stream,
                    bytes: piece.to_vec(),
                },
                piece.len(),
            )?;
        }
    }
    Ok(Bcj2Shipped { crcs, sizes })
}

/// The output an encode worker codes into: the folder's stage.
#[cfg(not(target_arch = "wasm32"))]
struct StageSink<'t, 'a> {
    tx: &'t mut crate::ordered::Sender<'a, EncodeMessage>,
    cancelled: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl Write for StageSink<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self
            .tx
            .send(EncodeMessage::Data(buf.to_vec()), buf.len())
            .is_err()
        {
            self.cancelled = true;
            return Err(Error::Cancelled.into_io());
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A folder's input on its way to a coder that reads it: the checksum and
/// length of what was read, as [`CompressWrapWriter`] takes them of what is
/// written into a coder.
struct CrcReader<'a, R> {
    inner: R,
    crc: Option<Crc32>,
    read: &'a mut u64,
}

impl<R: Read> Read for CrcReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.read
            .checked_add(buf.len() as u64)
            .ok_or_else(|| std::io::Error::other("7z input byte count overflow"))?;
        let n = self.inner.read(buf)?;
        if let Some(crc) = &mut self.crc {
            crc.update(&buf[..n]);
        }
        *self.read += n as u64;
        Ok(n)
    }
}

/// Counts what `writer` took and, with `CRC`, checksums it.
struct CompressWrapWriter<'a, W, const CRC: bool = true> {
    writer: W,
    crc: Crc32,
    bytes_written: &'a mut u64,
}

impl<'a, W: Write> CompressWrapWriter<'a, W> {
    pub fn new(writer: W, bytes_written: &'a mut u64) -> Self {
        Self::for_pack(writer, bytes_written)
    }

    pub fn crc_value(&mut self) -> u32 {
        let crc = std::mem::replace(&mut self.crc, Crc32::new());
        crc.finalize()
    }
}

impl<'a, W: Write, const CRC: bool> CompressWrapWriter<'a, W, CRC> {
    fn for_pack(writer: W, bytes_written: &'a mut u64) -> Self {
        Self {
            writer,
            crc: Crc32::new(),
            bytes_written,
        }
    }

    /// The checksum of a whole pack stream: the one taken of it or, without
    /// `CRC`, the folder's `unpacked` one, which is the same bytes'.
    fn pack_crc(self, unpacked: u32) -> u32 {
        if CRC { self.crc.finalize() } else { unpacked }
    }
}

impl<W: Write, const CRC: bool> Write for CompressWrapWriter<'_, W, CRC> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.bytes_written
            .checked_add(buf.len() as u64)
            .ok_or_else(|| std::io::Error::other("7z compressed byte count overflow"))?;
        let len = self.writer.write(buf)?;
        // Sliced either way: a writer claiming more than it was given panics.
        let written = &buf[..len];
        if CRC {
            self.crc.update(written);
        }
        *self.bytes_written += len as u64;
        Ok(len)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

/// A solid block compressed away from any writer, ready to be appended by
/// [`ArchiveWriter::push_prepared_block`].
///
/// **This holds the entire compressed block in memory** until it is pushed, where
/// [`ArchiveWriter::push_archive_entries`] streams into the output as it encodes. That is inherent
/// to preparing a block off-thread, and it is what a caller sizing its batches is signing up for:
/// peak memory is roughly the compressed size of every block in flight at once. A caller that has
/// somewhere to put the bytes already, such as the file the archive is being assembled in, codes
/// the block there with [`stream_block`] instead.
#[derive(Debug)]
pub struct PreparedBlock {
    compressed: Vec<u8>,
    compressed_crc: u32,
    entries: Vec<ArchiveEntry>,
    methods: Arc<Vec<EncoderConfiguration>>,
    sizes: Vec<u64>,
    crc: u32,
    sub_stream_sizes: Vec<u64>,
    sub_stream_crcs: Vec<u32>,
    bcj2: Option<Bcj2Packed>,
}

/// The three pack streams a BCJ2 block has after its main one, in the order
/// 7-Zip writes them - rc, call, jump - each with its CRC, and the call and
/// jump streams' sizes before their coders.
#[derive(Debug)]
struct Bcj2Packed {
    streams: [(Vec<u8>, u32); 3],
    sizes: Bcj2SideSizes,
}

impl Bcj2Packed {
    /// Takes the tail a finished BCJ2 chain left in its slot, checksumming it
    /// here, on the thread that encoded the block.
    fn take(slot: Option<encoder::Bcj2Slot>) -> Option<Self> {
        let tail = slot?.borrow_mut().take()?;
        let sizes = Bcj2SideSizes {
            call: tail.call_size,
            jump: tail.jump_size,
        };
        let streams = [tail.rc, tail.call, tail.jump].map(|bytes| {
            let crc = crc32_of(&bytes);
            (bytes, crc)
        });
        Some(Self { streams, sizes })
    }

    fn len(&self) -> usize {
        self.streams.iter().map(|(bytes, _)| bytes.len()).sum()
    }

    /// What the streams take once written.
    fn written(&self) -> Bcj2Written {
        Bcj2Written {
            streams: self
                .streams
                .each_ref()
                .map(|(bytes, crc)| (bytes.len() as u64, *crc)),
            sizes: self.sizes,
        }
    }
}

/// A BCJ2 block's rc, call and jump pack streams once written: each one's
/// length and CRC, in pack order, and the call and jump streams' sizes before
/// their coders.
struct Bcj2Written {
    streams: [(u64, u32); 3],
    sizes: Bcj2SideSizes,
}

impl PreparedBlock {
    /// Compressed size in bytes, before it is appended: every pack stream
    /// the block will add, which for a BCJ2 block is four.
    pub fn compressed_len(&self) -> usize {
        self.compressed.len() + self.bcj2.as_ref().map_or(0, Bcj2Packed::len)
    }

    /// Number of entries in the block.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the block holds no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Compress `entries` into one solid block using `methods`, without a writer.
///
/// Mirrors the encoding half of [`ArchiveWriter::push_archive_entries`], writing into memory instead
/// of the archive. Safe to call on a worker thread; the result is appended later with
/// [`ArchiveWriter::push_prepared_block`], which is what fixes the order. An encrypted block draws
/// its AES IV from the OS random source; [`prepare_block_with_iv`] derives it from a seed instead.
///
/// Returns an error if `methods` is empty, or if `entries` and `reader` differ in length.
pub fn prepare_block<R: Read>(
    methods: Arc<Vec<EncoderConfiguration>>,
    entries: Vec<ArchiveEntry>,
    reader: Vec<SourceReader<R>>,
) -> Result<PreparedBlock> {
    prepare_block_with_iv(methods, entries, reader, BlockIv::Random)
}

/// [`prepare_block`], with the block's AES IV taken from `iv`: with
/// [`BlockIv::Seeded`] the block is the same bytes on every run, and the same
/// bytes the writer codes for that folder under that seed. Without AES in
/// `methods`, `iv` is not used.
///
/// # Errors
///
/// As [`prepare_block`].
pub fn prepare_block_with_iv<R: Read>(
    methods: Arc<Vec<EncoderConfiguration>>,
    entries: Vec<ArchiveEntry>,
    reader: Vec<SourceReader<R>>,
    iv: BlockIv,
) -> Result<PreparedBlock> {
    let mut out: Vec<u8> = Vec::new();
    // The bytes go straight into memory: no buffer in front of the `Vec`.
    let block = encode_block(
        "prepare_block",
        methods,
        entries,
        reader,
        iv,
        &mut out,
        false,
    )?;
    Ok(PreparedBlock {
        compressed: out,
        compressed_crc: block.compressed_crc,
        entries: block.entries,
        methods: block.methods,
        sizes: block.sizes,
        crc: block.crc,
        sub_stream_sizes: block.sub_stream_sizes,
        sub_stream_crcs: block.sub_stream_crcs,
        bcj2: block.bcj2,
    })
}

/// Compress `entries` into one solid block using `methods`, writing the
/// compressed bytes to `out` as they are produced.
///
/// This is [`prepare_block_with_iv`] with the caller's writer in place of
/// memory: the same input, methods and `iv` give the same bytes. Nothing of
/// the block is held whole, so memory does not grow with its size; the coders
/// hold what their settings say (an LZMA2 dictionary, for one), and the bytes
/// on their way to `out` pass through a buffer of at most 256 KiB, which is
/// flushed before this returns. `out` is written from wherever it stands, and
/// is never sought.
///
/// What comes back describes the block: its [`BlockRecord`] - packed length,
/// unpack sizes, checksums and sub-streams - and its entries, sizes and CRCs
/// filled in. [`ArchiveWriter::push_streamed_block`] records it in an archive
/// whose output already holds these bytes, at the place in pack order where
/// the block is pushed.
///
/// # Errors
///
/// As [`prepare_block`]; also `unsupported` for a BCJ2 chain, whose three
/// side streams are held whole until the block ends, and `invalid_argument`
/// when no entry has data, which leaves nothing to record. A failed write to
/// `out` returns the error; what reached `out` by then is the caller's to
/// discard.
pub fn stream_block<R: Read, O: Write>(
    methods: Arc<Vec<EncoderConfiguration>>,
    entries: Vec<ArchiveEntry>,
    reader: Vec<SourceReader<R>>,
    iv: BlockIv,
    out: O,
) -> Result<StreamedBlock> {
    if methods
        .iter()
        .any(|mc| mc.method.id() == EncoderMethod::ID_BCJ2)
    {
        return Err(Error::unsupported(
            "stream_block: BCJ2 holds its side streams whole; use prepare_block",
        ));
    }
    if !entries.iter().any(|entry| entry.has_stream) {
        return Err(Error::invalid_argument(
            "stream_block: no entry has data, so there is no block to record",
        ));
    }
    let block = encode_block("stream_block", methods, entries, reader, iv, out, true)?;
    let record = BlockRecord::new(
        unpack_info::folder_descriptor(&block.methods),
        block.sizes,
        block.crc,
        block.compressed_len,
        block.compressed_crc,
        block.sub_stream_sizes,
        block.sub_stream_crcs,
    )?;
    StreamedBlock::new(record, block.entries)
}

/// A solid block [`encode_block`] coded: everything but its main pack
/// stream's bytes, which went to the output it was given.
struct EncodedBlock {
    compressed_len: u64,
    compressed_crc: u32,
    entries: Vec<ArchiveEntry>,
    methods: Arc<Vec<EncoderConfiguration>>,
    sizes: Vec<u64>,
    crc: u32,
    sub_stream_sizes: Vec<u64>,
    sub_stream_crcs: Vec<u32>,
    bcj2: Option<Bcj2Packed>,
}

/// Codes one solid block into `out`, for [`prepare_block_with_iv`] and
/// [`stream_block`]; `caller` names it in error messages. With `buffered`, the
/// coders' output is gathered into a bounded buffer before it reaches `out`,
/// so a coder that writes a byte at a time does not cost a write call each.
fn encode_block<R: Read, O: Write>(
    caller: &'static str,
    methods: Arc<Vec<EncoderConfiguration>>,
    entries: Vec<ArchiveEntry>,
    reader: Vec<SourceReader<R>>,
    iv: BlockIv,
    out: O,
    buffered: bool,
) -> Result<EncodedBlock> {
    if methods.is_empty() {
        return Err(Error::invalid_argument(format!(
            "{caller}: `methods` must not be empty"
        )));
    }

    let mut r = SeqReader::new(reader);
    if r.reader_len() != entries.len() {
        return Err(Error::invalid_argument(format!(
            "{caller}: {} entries against {} readers",
            entries.len(),
            r.reader_len()
        )));
    }

    // Asked before anything is read here.
    let unread = sources_unread(&r);
    let read_error = |e| {
        Error::io_msg(
            e,
            format!("{caller}: read source:{}", entries_names(&entries)),
        )
    };
    let (mut head, folder) = folder_size(&entries, &mut r).map_err(read_error)?;
    let mut methods = methods;
    let one_file = entries.iter().filter(|entry| entry.has_stream).count() == 1;
    if one_file && let Some(stored) = stored_methods(&methods) {
        // A file of undeclared size has been read ahead already, as far. A
        // declared size is not gone by: the file may have changed since.
        if head.is_empty() {
            head = store_sample::read_sample(&mut r, folder).map_err(read_error)?;
        }
        if store_sample::looks_incompressible(&head) {
            methods = Arc::new(stored);
        }
    }
    let block = OpenBlock {
        methods: folder_methods(&methods, folder, iv.folder_iv())?,
        entries,
        sources: r,
        head,
        folder,
    };
    if unread && copies_only(&block.methods) {
        encode_open_block::<false, R, O>(caller, block, out, buffered)
    } else {
        encode_open_block::<true, R, O>(caller, block, out, buffered)
    }
}

/// The chain that stores what `methods` would code, if they ask for that (see
/// [`Lzma2Options::set_store_incompressible`]) and a folder of one file may be
/// stored on the strength of its start: LZMA2 meets the file as it is, and
/// nothing but AES comes after.
///
/// [`Lzma2Options::set_store_incompressible`]: crate::encoder_options::Lzma2Options::set_store_incompressible
fn stored_methods(methods: &[EncoderConfiguration]) -> Option<Vec<EncoderConfiguration>> {
    let (first, rest) = methods.split_last()?;
    let asked = first.method.id() == EncoderMethod::ID_LZMA2
        && matches!(
            &first.options,
            Some(crate::encoder_options::EncoderOptions::Lzma2(options))
                if options.store_incompressible
        );
    let only_aes = rest
        .iter()
        .all(|mc| mc.method.id() == EncoderMethod::ID_AES256_SHA256);
    (asked && only_aes).then(|| {
        rest.iter()
            .cloned()
            .chain([EncoderMethod::COPY.into()])
            .collect()
    })
}

/// A block about to be coded: its chain, sized for it and with its IV, and
/// its sources, of which `head` has been read.
struct OpenBlock<R> {
    methods: Arc<Vec<EncoderConfiguration>>,
    entries: Vec<ArchiveEntry>,
    sources: SeqReader<SourceReader<R>>,
    head: Vec<u8>,
    folder: Option<u64>,
}

/// The rest of [`encode_block`], with the packed bytes checksummed only if
/// `PACK_CRC`: see [`copies_only`].
fn encode_open_block<const PACK_CRC: bool, R: Read, O: Write>(
    caller: &'static str,
    block: OpenBlock<R>,
    out: O,
    buffered: bool,
) -> Result<EncodedBlock> {
    let OpenBlock {
        methods,
        mut entries,
        sources: mut r,
        head,
        folder,
    } = block;
    let mut more_sizes: Vec<Rc<Cell<u64>>> = Vec::with_capacity(methods.len() - 1);
    let mut bcj2 = None;

    // Outer wrapper: the CRC of the compressed bytes, computed as they are produced on this
    // thread. `push_prepared_block` would otherwise have to make a second pass over the whole
    // buffer on the serialized side, which is the work this function exists to move off it.
    let mut compressed_len = 0;
    let mut compressed = CompressWrapWriter::<_, PACK_CRC>::for_pack(out, &mut compressed_len);
    let mut coded = BlockCoding {
        caller,
        methods: &methods,
        entries: &entries,
        folder,
        more_sizes: &mut more_sizes,
        bcj2: &mut bcj2,
    };
    let size = if buffered {
        let mut buffer =
            std::io::BufWriter::with_capacity(output_buffer_len(folder), &mut compressed);
        let size = coded.code(head, &mut r, &mut buffer)?;
        buffer.flush().map_err(|e| {
            Error::io_msg(e, format!("{caller}: flush:{}", entries_names(&entries)))
        })?;
        size
    } else {
        coded.code(head, &mut r, &mut compressed)?
    };
    let crc = fold_source_crcs(&r);
    let compressed_crc = compressed.pack_crc(crc);
    let (sub_stream_sizes, sub_stream_crcs) = sub_streams(&mut entries, &r)?;

    let mut sizes = Vec::with_capacity(more_sizes.len() + 1);
    sizes.extend(more_sizes.iter().map(|s| s.get()));
    sizes.push(size);

    Ok(EncodedBlock {
        compressed_len,
        compressed_crc,
        entries,
        methods,
        sizes,
        crc,
        sub_stream_sizes,
        sub_stream_crcs,
        bcj2: Bcj2Packed::take(bcj2),
    })
}

/// What [`encode_block`] codes a block with.
struct BlockCoding<'a> {
    caller: &'static str,
    methods: &'a Arc<Vec<EncoderConfiguration>>,
    entries: &'a [ArchiveEntry],
    folder: Option<u64>,
    more_sizes: &'a mut Vec<Rc<Cell<u64>>>,
    bcj2: &'a mut Option<encoder::Bcj2Slot>,
}

/// A block's sources as a coder on this thread pulls them: in reads of at
/// most [`SOURCE_READ_LEN`], however much of its window the coder asks for,
/// so a source that checks for cancellation as it is read still does so as
/// often. A failed read is kept, to be returned as the source's own error,
/// and hidden from the coder, which would retry an `Interrupted` one.
struct BlockSource<'a, R> {
    inner: &'a mut R,
    error: Option<std::io::Error>,
}

impl<R: Read> Read for BlockSource<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let len = buf.len().min(SOURCE_READ_LEN);
        self.inner.read(&mut buf[..len]).map_err(|error| {
            self.error = Some(error);
            std::io::Error::other("the block's source failed")
        })
    }
}

impl<'a> BlockCoding<'a> {
    /// Codes `head`, then the rest of `r`, through the chain into `out`, and
    /// returns how many bytes went in.
    ///
    /// A one-thread LZMA or LZMA2 coder that meets the data reads it from `r`
    /// into its own window, on this thread; one on threads of its own is lent
    /// the buffers `r` is read into; any other chain is written into. One
    /// filter before such a coder works on the bytes where they are read to.
    /// The stream decodes to the same bytes whichever it is. The packed ones can
    /// differ where reads are short: LZMA2's incompressible skip passes over a
    /// chunk only if all of it has been read by then.
    fn code<R: Read, O: Write>(&mut self, head: Vec<u8>, r: &mut R, out: O) -> Result<u64> {
        if let Some(pulled) = encoder::FolderCoder::plan(self.methods)? {
            return self.code_pulled(&pulled, head, r, out);
        }
        match self.lent_end() {
            Some(end) => match end.input_filter() {
                Some(filter) => {
                    let source = ReadAhead::new(head, r);
                    let mut filtered = FilterReader::new(source, filter);
                    let size = self.code_lent(&end, Vec::new(), &mut filtered, out)?;
                    self.more_sizes.push(Rc::new(Cell::new(size)));
                    Ok(size)
                }
                None => self.code_lent(&end, head, r, out),
            },
            None => self.code_pushed(head, r, out),
        }
    }

    /// [`Self::code`] with the coder `pulled`. `r` need not be `Send`: it is
    /// read here and nowhere else.
    fn code_pulled<R: Read, O: Write>(
        &mut self,
        pulled: &encoder::PulledCoder,
        head: Vec<u8>,
        r: &mut R,
        mut out: O,
    ) -> Result<u64> {
        let caller = self.caller;
        let entries = self.entries;
        let mut source = BlockSource {
            inner: r,
            error: None,
        };
        // The sources checksum themselves: see `fold_source_crcs`.
        let coded = encode_pulled::<false, _>(
            self.methods,
            pulled,
            &mut encoder::FolderCoder::default(),
            &mut FolderInput::Local(&mut source),
            head,
            &mut out,
            self.more_sizes,
            self.bcj2,
            encoder::Bcj2Sides::Threads,
            |e| Error::io_msg(e, format!("{caller}: encode:{}", entries_names(entries))),
        );
        if let Some(e) = source.error {
            return Err(Error::io_msg(
                e,
                format!("{caller}: read source:{}", entries_names(entries)),
            ));
        }
        coded.map(|(_, size)| size)
    }

    /// The end of the chain that meets the data, if its coder may be lent its
    /// input. Not where the source buffer is a huge page: two of those would
    /// hold more than one and the coder's own chunks do.
    fn lent_end(&self) -> Option<encoder::DataEnd<'a>> {
        let bcj2 = |mc: &EncoderConfiguration| mc.method.id() == EncoderMethod::ID_BCJ2;
        let methods = self.methods;
        encoder::DataEnd::of(methods).filter(|_| {
            !methods.iter().any(bcj2) && !input_buffer::InputBuffer::is_huge(self.folder, methods)
        })
    }

    /// [`Self::code`] by reading `r` into two buffers of [`SOURCE_READ_LEN`]
    /// that take turns: the coder's thread reads one where it is while this
    /// thread fills the other. Two hold what one and the four chunks the coder
    /// would copy it into do, and leave the coder a whole read to work on
    /// during the next. Each is filled across short reads and from one file of
    /// the block into the next, so only the last is lent part full. `r` yields
    /// what the coder of `end` is given: filtered already, if a filter meets
    /// the data first.
    fn code_lent<R: Read, O: Write>(
        &mut self,
        end: &encoder::DataEnd<'_>,
        head: Vec<u8>,
        r: &mut R,
        out: O,
    ) -> Result<u64> {
        let caller = self.caller;
        let entries = self.entries;
        let encode = |e| Error::io_msg(e, format!("{caller}: encode:{}", entries_names(entries)));
        let encoder::DataEnd { coder, rest, .. } = end;
        // `create_writer`, but for the last coder's type.
        let inner = CountingWriter::new(ArchiveWriter::<std::io::Cursor<Vec<u8>>>::create_writer(
            rest,
            out,
            self.more_sizes,
            self.bcj2,
            encoder::Bcj2Sides::Threads,
        )?);
        if !rest.is_empty() {
            self.more_sizes.push(inner.counting());
        }
        let mut w = encoder::add_encoder(inner, coder)?;
        let mut size = head.len() as u64;
        match w.lending() {
            Some(coder) => coder.lend(head),
            None => w.write_all(&head),
        }
        .map_err(encode)?;
        let mut buf = vec![0; SOURCE_READ_LEN];
        loop {
            let mut filled = 0;
            while filled < buf.len() {
                let n = r.read(&mut buf[filled..]).map_err(|e| {
                    Error::io_msg(
                        e,
                        format!("{caller}: read source:{}", entries_names(entries)),
                    )
                })?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            size += filled as u64;
            let ended = filled < buf.len();
            if let Some(coder) = w.lending() {
                buf.truncate(filled);
                coder.lend(buf).map_err(encode)?;
                if ended {
                    break;
                }
                // The read-ahead comes back as well, of whatever length.
                buf = match coder.take_back(1).map_err(encode)? {
                    Some(back) if back.len() == SOURCE_READ_LEN => back,
                    _ => vec![0; SOURCE_READ_LEN],
                };
            } else {
                w.write_all(&buf[..filled]).map_err(encode)?;
                if ended {
                    break;
                }
            }
        }
        w.flush()
            .map_err(|e| Error::io_msg(e, format!("{caller}: flush:{}", entries_names(entries))))?;
        w.write(&[]).map_err(|e| {
            Error::io_msg(e, format!("{caller}: finish:{}", entries_names(entries)))
        })?;
        Ok(size)
    }

    /// [`Self::code`] by writing into the chain.
    fn code_pushed<R: Read, O: Write>(&mut self, head: Vec<u8>, r: &mut R, out: O) -> Result<u64> {
        let caller = self.caller;
        let entries = self.entries;
        let mut w = ArchiveWriter::<std::io::Cursor<Vec<u8>>>::create_writer(
            self.methods,
            out,
            self.more_sizes,
            self.bcj2,
            encoder::Bcj2Sides::Threads,
        )?;
        let mut w = CountingWriter::new(&mut w);
        w.write_all(&head).map_err(|e| {
            Error::io_msg(e, format!("{caller}: encode:{}", entries_names(entries)))
        })?;
        drop(head);
        let mut buf = input_buffer::InputBuffer::new(self.folder, self.methods);
        loop {
            let n = r.read(&mut buf).map_err(|e| {
                Error::io_msg(
                    e,
                    format!("{caller}: read source:{}", entries_names(entries)),
                )
            })?;
            if n == 0 {
                break;
            }
            w.write_all(&buf[..n]).map_err(|e| {
                Error::io_msg(e, format!("{caller}: encode:{}", entries_names(entries)))
            })?;
        }
        w.flush()
            .map_err(|e| Error::io_msg(e, format!("{caller}: flush:{}", entries_names(entries))))?;
        w.write(&[]).map_err(|e| {
            Error::io_msg(e, format!("{caller}: finish:{}", entries_names(entries)))
        })?;
        Ok(w.counting().get())
    }
}

#[cfg(test)]
mod block_source_tests {
    use std::io::Cursor;

    use super::*;
    use crate::{
        ArchiveReader, Password,
        encoder_options::{Lzma2Options, LzmaOptions},
    };

    const IV: BlockIv = BlockIv::Seeded {
        seed: [7; 32],
        index: 3,
    };

    /// Runs of text and of noise, so a block has both kinds of chunk.
    fn data(len: usize) -> Vec<u8> {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        (0..len)
            .map(|i| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                if (i >> 18) & 1 == 0 {
                    b"the quick brown fox "[i % 20] ^ u8::from(state & 63 == 0)
                } else {
                    (state >> 24) as u8
                }
            })
            .collect()
    }

    /// Chains that end in each kind of coder a block may be read by, with
    /// whether a block of `size` bytes is. `skip` is
    /// [`Lzma2Options::set_skip_incompressible`].
    fn chains(size: u64, skip: bool) -> Vec<(Vec<EncoderConfiguration>, bool)> {
        let lzma2 = |mut options: Lzma2Options| -> EncoderConfiguration {
            options.set_skip_incompressible(skip);
            options.into()
        };
        let fits = Lzma2Options::from_level_mt(3, 4, size);
        let cut = Lzma2Options::from_level_mt(1, 4, size / 4);
        #[cfg_attr(not(feature = "aes256"), allow(unused_mut))]
        let mut chains = vec![
            (vec![lzma2(Lzma2Options::from_level(1))], true),
            (vec![lzma2(Lzma2Options::from_level(3))], true),
            (vec![lzma2(Lzma2Options::from_level(5))], true),
            (vec![LzmaOptions::from_level(3).into()], true),
            (vec![lzma2(fits)], true),
            (vec![lzma2(cut)], false),
            (vec![EncoderMethod::COPY.into()], false),
            // One filter is read through; two are written into.
            (vec![lzma2(Lzma2Options::from_level(3)), x86()], true),
            (vec![lzma2(Lzma2Options::from_level(5)), delta(4)], true),
            (vec![LzmaOptions::from_level(3).into(), arm64()], true),
            (
                vec![lzma2(Lzma2Options::from_level(1)), delta(1), x86()],
                false,
            ),
        ];
        #[cfg(feature = "aes256")]
        for filter in [None, Some(x86())] {
            let aes = crate::encoder_options::AesEncoderOptions::new(Password::new("block"));
            let mut chain = vec![aes.into(), lzma2(Lzma2Options::from_level(3))];
            chain.extend(filter);
            chains.push((chain, true));
        }
        chains
    }

    fn x86() -> EncoderConfiguration {
        EncoderMethod::BCJ_X86_FILTER.into()
    }

    fn arm64() -> EncoderConfiguration {
        EncoderMethod::BCJ_ARM64_FILTER.into()
    }

    fn delta(distance: u32) -> EncoderConfiguration {
        crate::encoder_options::DeltaOptions::from_distance(distance).into()
    }

    fn entries(parts: &[&[u8]], declared: bool) -> Vec<ArchiveEntry> {
        parts
            .iter()
            .enumerate()
            .map(|(i, part)| {
                let mut entry = ArchiveEntry::new_file(&format!("member-{i}"));
                if declared {
                    entry.size = part.len() as u64;
                }
                entry
            })
            .collect()
    }

    /// The block `methods` make of `parts` when it is written into the chain:
    /// its packed bytes, its coders' sizes and its checksum.
    fn pushed(
        methods: &Arc<Vec<EncoderConfiguration>>,
        parts: &[&[u8]],
        declared: bool,
    ) -> (Vec<u8>, Vec<u64>, u32) {
        let entries = entries(parts, declared);
        let sources = parts.iter().map(|part| SourceReader::new(*part)).collect();
        let mut r = SeqReader::new(sources);
        let (head, folder) = folder_size(&entries, &mut r).unwrap();
        let methods = folder_methods(methods, folder, IV.folder_iv()).unwrap();
        let (mut more_sizes, mut bcj2, mut out) = (Vec::new(), None, Vec::new());
        let size = BlockCoding {
            caller: "test",
            methods: &methods,
            entries: &entries,
            folder,
            more_sizes: &mut more_sizes,
            bcj2: &mut bcj2,
        }
        .code_pushed(head, &mut r, &mut out)
        .unwrap();
        let mut sizes: Vec<u64> = more_sizes.iter().map(|size| size.get()).collect();
        sizes.push(size);
        (out, sizes, fold_source_crcs(&r))
    }

    /// Reads at most `most` bytes a call, and counts the calls. Not `Send`.
    struct Pieces<'a> {
        bytes: &'a [u8],
        most: usize,
        reads: Rc<Cell<usize>>,
    }

    impl Read for Pieces<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads.set(self.reads.get() + 1);
            let len = buf.len().min(self.most);
            self.bytes.read(&mut buf[..len])
        }
    }

    /// A block whose threaded coder is lent its sources' buffers is the block
    /// they make as one source written into it, and reads back, whether they
    /// fill every read, none, or some, and wherever they end. A buffer is
    /// filled in as few reads as its sources allow.
    #[test]
    fn a_block_is_the_same_lent_or_written_into_its_chain() {
        let bytes = data((11 << 19) + 77);
        let split = (5 << 19) + 3;
        let cut = || Lzma2Options::from_level_mt(3, 4, 1 << 20);
        #[cfg_attr(not(feature = "aes256"), allow(unused_mut))]
        let mut chains: Vec<Vec<EncoderConfiguration>> = vec![
            vec![cut().into()],
            vec![Lzma2Options::from_level_mt(5, 2, 1 << 20).into()],
            vec![EncoderMethod::COPY.into(), cut().into()],
            vec![cut().into(), arm64()],
            vec![cut().into(), delta(2)],
        ];
        #[cfg(feature = "aes256")]
        for filter in [None, Some(x86())] {
            let aes = crate::encoder_options::AesEncoderOptions::new(Password::new("block"));
            let mut chain = vec![aes.into(), cut().into()];
            chain.extend(filter);
            chains.push(chain);
        }
        let whole = [bytes.as_slice()];
        let halves = [&bytes[..split], &bytes[split..]];
        // Files that end in the middle of a buffer, and several in one.
        let many: Vec<&[u8]> = [100_003, 300_000, 2_000_000, 1]
            .into_iter()
            .scan(&bytes[..], |rest, len| {
                let (part, after) = rest.split_at(len);
                *rest = after;
                Some(part)
            })
            .chain([&bytes[2_400_004..]])
            .collect();
        for (chain, methods) in chains.into_iter().enumerate() {
            let methods = Arc::new(methods);
            for (parts, most) in [
                (&whole[..], usize::MAX),
                (&whole[..], 300_007),
                (&halves[..], usize::MAX),
                (&many[..], usize::MAX),
                (&many[..], 70_001),
            ] {
                for declared in [false, true] {
                    let what = format!(
                        "chain {chain}, {} parts of {most}, declared {declared}",
                        parts.len()
                    );
                    let (packed, sizes, crc) = pushed(&methods, &whole, declared);
                    let reads = Rc::new(Cell::new(0));
                    let sources = parts
                        .iter()
                        .map(|bytes| {
                            SourceReader::new(Pieces {
                                bytes,
                                most,
                                reads: Rc::clone(&reads),
                            })
                        })
                        .collect();
                    let block = prepare_block_with_iv(
                        Arc::clone(&methods),
                        entries(parts, declared),
                        sources,
                        IV,
                    )
                    .unwrap();
                    if declared {
                        // Each buffer may cut one read in two, and each source
                        // is read once more for its end.
                        let bound = bytes.len().div_ceil(most.min(SOURCE_READ_LEN))
                            + bytes.len().div_ceil(SOURCE_READ_LEN)
                            + 2 * parts.len();
                        assert!(reads.get() <= bound, "{what}: {} reads", reads.get());
                    }
                    assert!(block.compressed == packed, "{what}: packed bytes differ");
                    assert_eq!(block.compressed_crc, crc32_of(&packed), "{what}");
                    assert_eq!(block.sizes, sizes, "{what}");
                    assert_eq!(block.crc, crc, "{what}");
                    assert_eq!(block.crc, crc32_of(&bytes), "{what}");

                    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
                    writer.push_prepared_block(block).unwrap();
                    let archive = Cursor::new(writer.finish().unwrap().into_inner());
                    let mut reader = ArchiveReader::new(archive, Password::new("block")).unwrap();
                    for (i, part) in parts.iter().enumerate() {
                        let read = reader.read_file(&format!("member-{i}")).unwrap();
                        assert!(read == *part, "{what}: member {i}");
                    }
                }
            }
        }
    }

    /// Bytes no coder shrinks.
    fn noise(len: usize) -> Vec<u8> {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect()
    }

    /// Whether a file is stored depends on its bytes, whatever size its entry
    /// declares.
    #[test]
    fn a_wrong_declared_size_does_not_change_what_is_stored() {
        let mut turns = noise(1 << 16);
        turns.extend(data(1 << 18).iter().cycle().take(3 << 20));
        for options in [
            Lzma2Options::from_level(1),
            Lzma2Options::from_level_mt(1, 3, 1 << 20),
        ] {
            let mut asked = options;
            asked.set_store_incompressible(true);
            let methods = Arc::new(vec![asked.into()]);
            for (bytes, wrong, stored) in [
                (&noise(5 << 20), 32 << 10, true),
                (&noise(5 << 20), 1, true),
                (&noise(1 << 16), 9 << 20, true),
                (&turns, 64 << 10, false),
                (&turns, 9 << 20, false),
            ] {
                // Zero declares nothing.
                for size in [0, bytes.len() as u64, wrong] {
                    let what = format!("{} bytes declared {size}", bytes.len());
                    let mut entry = ArchiveEntry::new_file("member-0");
                    entry.size = size;
                    let sources = vec![SourceReader::new(bytes.as_slice())];
                    let block =
                        prepare_block_with_iv(Arc::clone(&methods), vec![entry], sources, IV)
                            .unwrap();
                    let chain: Vec<_> = block.methods.iter().map(|mc| mc.method.id()).collect();
                    let coder = if stored {
                        EncoderMethod::ID_COPY
                    } else {
                        EncoderMethod::ID_LZMA2
                    };
                    assert_eq!(chain, [coder], "{what}");
                    assert_eq!(block.sizes, [bytes.len() as u64], "{what}");

                    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
                    writer.push_prepared_block(block).unwrap();
                    let archive = Cursor::new(writer.finish().unwrap().into_inner());
                    let mut reader = ArchiveReader::new(archive, Password::empty()).unwrap();
                    assert!(reader.read_file("member-0").unwrap() == *bytes, "{what}");
                }
            }
        }
    }

    /// With [`Lzma2Options::set_store_incompressible`], a block of one file
    /// that looks incompressible is the block COPY makes of it, and any other
    /// is the block coded without the option; on one thread and several, with
    /// the size declared and not, from short reads and full ones.
    #[test]
    fn an_incompressible_file_is_stored_and_any_other_coded_as_without_the_option() {
        let noise = noise((5 << 19) + 77);
        let text: Vec<u8> = (0..1u32 << 19)
            .flat_map(|i| (i / 3).to_le_bytes())
            .collect();
        // Stored whole for its start, whatever follows.
        let turns: Vec<u8> = noise[..1 << 20].iter().chain(&text).copied().collect();
        let files: [(&str, &[&[u8]], bool); 7] = [
            ("noise", &[&noise], true),
            ("one chunk", &[&noise[..1 << 16]], true),
            ("turns", &[&turns], true),
            ("text", &[&text], false),
            ("tiny noise", &[&noise[..(1 << 16) - 1]], false),
            ("one byte", &[&noise[..1]], false),
            ("solid", &[&noise[..1 << 20], &text], false),
        ];
        #[cfg_attr(not(feature = "aes256"), allow(unused_mut))]
        let mut before: Vec<Vec<EncoderConfiguration>> = vec![vec![]];
        #[cfg(feature = "aes256")]
        before.push(vec![
            crate::encoder_options::AesEncoderOptions::new(Password::new("block")).into(),
        ]);
        for before in before {
            for options in [
                Lzma2Options::from_level(1),
                Lzma2Options::from_level_mt(1, 3, 1 << 20),
            ] {
                let chain = |coder: EncoderConfiguration| {
                    Arc::new(before.iter().cloned().chain([coder]).collect::<Vec<_>>())
                };
                let mut asked = options.clone();
                asked.set_store_incompressible(true);
                for (name, parts, stored) in files {
                    for (declared, most) in
                        [(true, usize::MAX), (false, usize::MAX), (true, 70_001)]
                    {
                        let what = format!(
                            "{name}, {} threads, {} coders, declared {declared}, reads of {most}",
                            options.threads,
                            before.len() + 1
                        );
                        let block = |methods| {
                            let sources = parts
                                .iter()
                                .map(|bytes| {
                                    SourceReader::new(Pieces {
                                        bytes,
                                        most,
                                        reads: Rc::default(),
                                    })
                                })
                                .collect();
                            prepare_block_with_iv(methods, entries(parts, declared), sources, IV)
                                .unwrap()
                        };
                        let got = block(chain(asked.clone().into()));
                        let want = block(chain(if stored {
                            EncoderMethod::COPY.into()
                        } else {
                            options.clone().into()
                        }));
                        assert!(got.compressed == want.compressed, "{what}: packed bytes");
                        assert_eq!(got.compressed_crc, want.compressed_crc, "{what}");
                        assert_eq!(got.sizes, want.sizes, "{what}");
                        assert_eq!(got.crc, want.crc, "{what}");
                        assert_eq!(got.crc, crc32_of(&parts.concat()), "{what}");
                        assert_eq!(got.sub_stream_sizes, want.sub_stream_sizes, "{what}");
                        assert_eq!(got.sub_stream_crcs, want.sub_stream_crcs, "{what}");
                        assert_eq!(
                            unpack_info::folder_descriptor(&got.methods),
                            unpack_info::folder_descriptor(&want.methods),
                            "{what}"
                        );
                    }
                }
            }
        }
    }

    /// A block whose coder reads its sources is the block the same coder
    /// makes of them when they are written into it, and reads back.
    ///
    /// Built unthreaded, an encoder that is written into judges a chunk by
    /// what its queue holds, and so can skip other incompressible chunks than
    /// one that reads: there the packed bytes are the same only without the
    /// skip.
    #[test]
    fn a_block_is_the_same_read_or_written_into_its_chain() {
        let bytes = data((5 << 19) + 77);
        for skip in [true, false] {
            let same_packed = !(skip && cfg!(sevenz_turbo_unthreaded));
            for (chain, (methods, pulls)) in
                chains(bytes.len() as u64, skip).into_iter().enumerate()
            {
                for declared in [false, true] {
                    let what = format!("chain {chain}, skip {skip}, declared {declared}");
                    check_read_or_written(&bytes, &methods, pulls, declared, same_packed, &what);
                }
            }
        }
    }

    fn check_read_or_written(
        bytes: &[u8],
        methods: &[EncoderConfiguration],
        pulls: bool,
        declared: bool,
        same_packed: bool,
        what: &str,
    ) {
        let parts = [
            &bytes[..100_003],
            &bytes[100_003..100_004],
            &bytes[100_004..],
        ];
        let encrypted = methods[0].method.id() == EncoderMethod::ID_AES256_SHA256;
        let methods = Arc::new(methods.to_vec());
        if declared {
            let sized = sized_methods(&methods, Some(bytes.len() as u64));
            let plan = encoder::FolderCoder::plan(&sized).unwrap();
            assert_eq!(plan.is_some(), pulls, "{what}");
        }
        let (packed, sizes, crc) = pushed(&methods, &parts, declared);
        let sources = parts.iter().map(|part| SourceReader::new(*part)).collect();
        let block =
            prepare_block_with_iv(Arc::clone(&methods), entries(&parts, declared), sources, IV)
                .unwrap();
        if same_packed {
            assert!(block.compressed == packed, "{what}: packed bytes differ");
            assert_eq!(block.sizes, sizes, "{what}");
        }
        assert_eq!(block.compressed_crc, crc32_of(&block.compressed), "{what}");
        assert_eq!(block.sizes.last(), sizes.last(), "{what}");
        assert_eq!(block.crc, crc, "{what}");
        assert_eq!(block.crc, crc32_of(bytes), "{what}");

        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        writer.push_prepared_block(block).unwrap();
        let archive = Cursor::new(writer.finish().unwrap().into_inner());
        let password = if encrypted {
            Password::new("block")
        } else {
            Password::empty()
        };
        let mut reader = ArchiveReader::new(archive, password).unwrap();
        for (i, part) in parts.iter().enumerate() {
            let read = reader.read_file(&format!("member-{i}")).unwrap();
            assert!(read == *part, "{what}: member {i}");
        }
    }

    /// Fails with `kind` once its bytes are read, and notes the longest read
    /// asked of it. Not `Send`.
    struct Failing {
        bytes: Cursor<Vec<u8>>,
        kind: std::io::ErrorKind,
        longest: Rc<Cell<usize>>,
    }

    impl Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.longest.set(self.longest.get().max(buf.len()));
            match self.bytes.read(buf)? {
                0 => Err(std::io::Error::new(self.kind, "the source gave out")),
                n => Ok(n),
            }
        }
    }

    /// A source that fails part way ends the block with its own error, an
    /// `Interrupted` one too, whichever way the coder is fed; and no read is
    /// longer than a writer's own.
    #[test]
    fn a_failed_source_is_reported_as_it_failed() {
        for (method, pulls) in [
            (Lzma2Options::from_level(5), true),
            (Lzma2Options::from_level_mt(1, 2, 1 << 20), false),
        ] {
            for kind in [
                std::io::ErrorKind::PermissionDenied,
                std::io::ErrorKind::Interrupted,
            ] {
                let longest = Rc::new(Cell::new(0));
                let source = Failing {
                    bytes: Cursor::new(data(5 << 19)),
                    kind,
                    longest: Rc::clone(&longest),
                };
                let mut entry = ArchiveEntry::new_file("member");
                entry.size = 64 << 20;
                let error = stream_block(
                    Arc::new(vec![method.clone().into()]),
                    vec![entry],
                    vec![SourceReader::new(source)],
                    IV,
                    std::io::sink(),
                )
                .unwrap_err();
                let Error::Io(source, message) = error else {
                    panic!("not an I/O error: {error}");
                };
                assert_eq!(source.kind(), kind);
                assert_eq!(source.to_string(), "the source gave out");
                assert_eq!(message, "stream_block: read source:member;");
                if pulls {
                    assert!((1..=SOURCE_READ_LEN).contains(&longest.get()));
                }
            }
        }
    }

    /// An output that fails ends the block with the output's error.
    #[test]
    fn a_failed_output_is_reported_as_it_failed() {
        struct Refuses;
        impl Write for Refuses {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::StorageFull.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let bytes = data(5 << 19);
        for method in [
            Lzma2Options::from_level(3),
            Lzma2Options::from_level_mt(3, 2, 1 << 20),
        ] {
            let error = stream_block(
                Arc::new(vec![method.into()]),
                entries(&[bytes.as_slice()], true),
                vec![SourceReader::new(bytes.as_slice())],
                IV,
                Refuses,
            )
            .unwrap_err();
            let Error::Io(source, _) = error else {
                panic!("not an I/O error: {error}");
            };
            assert_eq!(source.kind(), std::io::ErrorKind::StorageFull);
        }
    }
}

#[cfg(test)]
mod solid_crc_tests {
    use super::*;
    use crate::{ArchiveReader, Password, encoder_options::Lzma2Options};
    use std::io::Cursor;

    #[test]
    fn folded_solid_crcs_preserve_pulled_pushed_and_prepared_archives() {
        let parts: Vec<Vec<u8>> = [17, 0, 65_553, 131_079]
            .into_iter()
            .map(|len| (0..len).map(|i| ((i * 29) ^ (i >> 7)) as u8).collect())
            .collect();
        let expected_crc = crc32_of(&parts.concat());
        let methods = [
            EncoderConfiguration::from(EncoderMethod::COPY),
            Lzma2Options::from_level(1).into(),
            Lzma2Options::from_level_mt(5, 4, 1 << 16).into(),
        ];
        for method in methods {
            for known in [false, true] {
                for prepared in [false, true] {
                    let entries = parts
                        .iter()
                        .enumerate()
                        .map(|(i, bytes)| {
                            let mut entry = ArchiveEntry::new_file(&format!("member-{i}"));
                            if known {
                                entry.size = bytes.len() as u64;
                            }
                            entry
                        })
                        .collect();
                    let readers = parts
                        .iter()
                        .map(|p| SourceReader::new(p.as_slice()))
                        .collect();
                    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
                    writer.set_content_methods(vec![method.clone()]);
                    if prepared {
                        let block = prepare_block(Arc::new(vec![method.clone()]), entries, readers)
                            .unwrap();
                        assert_eq!(block.crc, expected_crc);
                        assert_eq!(block.compressed_crc, crc32_of(&block.compressed));
                        writer.push_prepared_block(block).unwrap();
                    } else {
                        writer.push_archive_entries(entries, readers).unwrap();
                        assert_eq!(writer.unpack_info.blocks[0].crc, expected_crc);
                    }
                    let archive = writer.finish().unwrap().into_inner();
                    let mut reader =
                        ArchiveReader::new(Cursor::new(archive), Password::empty()).unwrap();
                    for (i, bytes) in parts.iter().enumerate() {
                        assert_eq!(reader.read_file(&format!("member-{i}")).unwrap(), *bytes);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod stored_crc_tests {
    use std::io::{Cursor, SeekFrom};

    use super::*;
    use crate::{ArchiveReader, Password, encoder_options::DeltaOptions};

    /// CRC-32 a bit at a time, sharing nothing with the writer's.
    fn reference_crc(data: &[u8]) -> u32 {
        !data.iter().fold(!0u32, |crc, byte| {
            (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
                (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg())
            })
        })
    }

    /// The most [`ShortWrites`] takes a call, where a test asks for that.
    const SHORT: usize = 4093;

    /// An output that takes at most `most` bytes a call and `room` in all.
    struct ShortWrites {
        inner: Cursor<Vec<u8>>,
        most: usize,
        room: usize,
    }

    impl ShortWrites {
        fn new(most: usize, room: usize) -> Self {
            Self {
                inner: Cursor::new(Vec::new()),
                most,
                room,
            }
        }
    }

    impl Write for ShortWrites {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let len = buf.len().min(self.most).min(self.room);
            if len == 0 && !buf.is_empty() {
                return Err(std::io::ErrorKind::StorageFull.into());
            }
            self.room -= len;
            self.inner.write(&buf[..len])
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Seek for ShortWrites {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    /// Empty, one byte, no multiple of any buffer, and just over 1 MiB.
    fn parts() -> Vec<Vec<u8>> {
        [0, 1, 300_007, (1 << 20) + 1]
            .into_iter()
            .map(|len| (0..len).map(|i| ((i * 29) ^ (i >> 7)) as u8 | 1).collect())
            .collect()
    }

    fn entries(parts: &[Vec<u8>], known: bool) -> Vec<ArchiveEntry> {
        let entry = |(i, part): (usize, &Vec<u8>)| {
            let mut entry = ArchiveEntry::new_file(&format!("member-{i}"));
            if known {
                entry.size = part.len() as u64;
            }
            entry
        };
        parts.iter().enumerate().map(entry).collect()
    }

    fn sources(parts: &[Vec<u8>]) -> Vec<SourceReader<&[u8]>> {
        parts.iter().map(|p| SourceReader::new(&p[..])).collect()
    }

    type Writer = ArchiveWriter<ShortWrites>;
    type Push = fn(&mut Writer, Vec<ArchiveEntry>, &[Vec<u8>]) -> Result<()>;

    fn non_solid(
        writer: &mut Writer,
        entries: Vec<ArchiveEntry>,
        parts: &[Vec<u8>],
        threads: u32,
    ) -> Result<()> {
        let open = |i: usize, _: &ArchiveEntry| Ok(Some(&parts[i][..]));
        writer.push_archive_entries_non_solid(entries, open, threads)?;
        Ok(())
    }

    /// Each route that codes a folder a file, then each that codes one block.
    const NON_SOLID: [Push; 4] = [
        |writer, entries, parts| {
            for (entry, part) in entries.into_iter().zip(parts) {
                writer.push_archive_entry(entry, Some(&part[..]))?;
            }
            Ok(())
        },
        |writer, entries, parts| {
            for (entry, part) in entries.into_iter().zip(parts) {
                writer.push_archive_entry_send(entry, Some(&part[..]))?;
            }
            Ok(())
        },
        |writer, entries, parts| non_solid(writer, entries, parts, 1),
        |writer, entries, parts| non_solid(writer, entries, parts, 4),
    ];
    const SOLID: [Push; 3] = [
        |writer, entries, parts| {
            writer.push_archive_entries(entries, sources(parts))?;
            Ok(())
        },
        |writer, entries, parts| {
            writer.push_archive_entries_send(entries, sources(parts))?;
            Ok(())
        },
        |writer, entries, parts| {
            let methods = Arc::clone(&writer.content_methods);
            writer.push_prepared_block(prepare_block(methods, entries, sources(parts))?)?;
            Ok(())
        },
    ];

    fn writer(methods: Vec<EncoderConfiguration>, most: usize, room: usize) -> Writer {
        let mut writer = ArchiveWriter::new(ShortWrites::new(most, room)).unwrap();
        writer.set_content_methods(methods);
        writer
    }

    /// Checks the members of `bytes`, and that every pack stream's stored
    /// checksum is that of the bytes stored there. Returns the pack streams.
    fn check(bytes: &[u8], parts: &[Vec<u8>], password: Password) -> Vec<Vec<u8>> {
        let mut reader = ArchiveReader::new(Cursor::new(bytes), password).unwrap();
        for (i, part) in parts.iter().enumerate() {
            let name = format!("member-{i}");
            assert_eq!(reader.read_file(&name).unwrap(), *part, "{name}");
        }
        let archive = reader.archive();
        for (file, part) in archive.files.iter().zip(parts) {
            assert_eq!(file.size, part.len() as u64);
            assert_eq!(file.crc, u64::from(reference_crc(part)), "{}", file.name);
        }
        let mut at = (SIGNATURE_HEADER_SIZE + archive.pack_pos) as usize;
        let mut streams = Vec::new();
        for (i, &size) in archive.pack_sizes.iter().enumerate() {
            let stream = &bytes[at..at + size as usize];
            let crc = reference_crc(stream);
            // The writer records a packed checksum of zero as undefined.
            assert_eq!(archive.pack_crcs_defined.contains(i), crc != 0);
            if crc != 0 {
                assert_eq!(archive.pack_crcs[i], u64::from(crc));
            }
            streams.push(stream.to_vec());
            at += size as usize;
        }
        streams
    }

    #[test]
    fn stored_folders_record_the_checksum_of_what_they_hold() {
        assert_eq!(reference_crc(b"123456789"), 0xCBF4_3926);
        let parts = parts();
        let solid = vec![parts.concat()];
        for (pushes, expected) in [(&NON_SOLID[..], &parts), (&SOLID[..], &solid)] {
            for push in pushes {
                for known in [false, true] {
                    let mut writer = writer(vec![EncoderMethod::COPY.into()], SHORT, usize::MAX);
                    push(&mut writer, entries(&parts, known), &parts).unwrap();
                    let crcs: Vec<u32> = expected.iter().map(|p| reference_crc(p)).collect();
                    let blocks = &writer.unpack_info.blocks;
                    let unpacked: Vec<u32> = blocks.iter().map(|b| b.crc).collect();
                    assert_eq!(unpacked, crcs);
                    assert_eq!(writer.pack_info.crcs, crcs);
                    let bytes = writer.finish().unwrap().inner.into_inner();
                    assert_eq!(&check(&bytes, &parts, Password::empty()), expected);
                }
            }
        }
    }

    /// A chain with anything beside one COPY coder packs other bytes, and
    /// their checksum is their own.
    #[test]
    fn other_chains_checksum_their_packed_bytes() {
        let copy = || EncoderConfiguration::from(EncoderMethod::COPY);
        let delta = || EncoderConfiguration::from(DeltaOptions::from_distance(4));
        assert!(copies_only(&[copy()]));
        #[cfg_attr(not(feature = "aes256"), allow(unused_mut))]
        let mut chains = vec![
            (vec![copy(), delta()], Password::empty()),
            (vec![copy(), copy()], Password::empty()),
            (vec![EncoderMethod::LZMA2.into()], Password::empty()),
        ];
        #[cfg(feature = "aes256")]
        {
            let password = || Password::new("stored-crc-fixture");
            let aes = crate::encoder_options::AesEncoderOptions::new(password());
            let aes = aes.with_num_cycles_power(4);
            chains.push((vec![aes.clone().into(), copy()], password()));
            chains.push((vec![aes.into()], password()));
        }
        let parts = parts();
        for (methods, password) in chains {
            assert!(!copies_only(&methods));
            for push in NON_SOLID.iter().chain(&SOLID) {
                let mut writer = writer(methods.clone(), usize::MAX, usize::MAX);
                push(&mut writer, entries(&parts, true), &parts).unwrap();
                let bytes = writer.finish().unwrap().inner.into_inner();
                check(&bytes, &parts, password.clone());
            }
        }
    }

    /// Bytes read from a source before it is pushed are in its checksum and
    /// not in the folder.
    #[test]
    fn a_source_read_before_it_is_pushed_keeps_the_packed_checksum() {
        let data = b"a few bytes taken early";
        let mut source = SourceReader::new(&data[..]);
        source.read_exact(&mut [0; 5]).unwrap();
        let mut writer = writer(vec![EncoderMethod::COPY.into()], SHORT, usize::MAX);
        writer
            .push_archive_entries(vec![ArchiveEntry::new_file("early")], vec![source])
            .unwrap();
        assert_eq!(writer.pack_info.crcs, [reference_crc(&data[5..])]);
        assert_eq!(writer.unpack_info.blocks[0].crc, reference_crc(data));
    }

    /// An output that fills up returns its error, and the folder is not
    /// recorded.
    #[test]
    fn a_failed_write_records_no_checksum() {
        let parts = vec![vec![b'x'; 2 << 20]];
        for push in NON_SOLID.iter().chain(&SOLID) {
            let mut writer = writer(vec![EncoderMethod::COPY.into()], SHORT, 300_000);
            let error = push(&mut writer, entries(&parts, true), &parts).unwrap_err();
            let full = std::io::ErrorKind::StorageFull;
            assert!(
                matches!(&error, Error::Io(e, _) if e.kind() == full),
                "{error:?}"
            );
            assert_eq!(writer.pack_info.len(), 0);
            assert!(writer.unpack_info.blocks.is_empty());
            assert!(writer.files.is_empty());
        }
    }
}

#[cfg(test)]
mod bcj2_tests {
    use std::io::Cursor;

    use crate::{
        ArchiveEntry, ArchiveReader, ArchiveWriter, EncoderConfiguration, EncoderMethod, Password,
        block::BindPair, encoder_options::DeltaOptions,
    };

    fn pseudo_x86(len: usize) -> Vec<u8> {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut out: Vec<u8> = (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect();
        let mut i = 0;
        while i + 5 <= out.len() {
            out[i] = if i % 3 == 0 { 0xE9 } else { 0xE8 };
            out[i + 1..i + 5].copy_from_slice(&((i as u32 * 5) % 0x8000).to_le_bytes());
            i += 11;
        }
        out
    }

    fn archive(methods: Vec<EncoderConfiguration>, data: &[u8]) -> Vec<u8> {
        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        writer.set_content_methods(methods);
        writer
            .push_archive_entry(ArchiveEntry::new_file("amber_quarry/tool.exe"), Some(data))
            .unwrap();
        writer.finish().unwrap().into_inner()
    }

    fn bp(in_index: u64, out_index: u64) -> BindPair {
        BindPair {
            in_index,
            out_index,
        }
    }

    /// The folder is the one 7-Zip writes for `-mf=BCJ2`: two LZMA coders
    /// with `lc0 lp2` and a 1 MiB dictionary for jump and call, the main
    /// coder, then BCJ2 with four inputs; BCJ2's inputs bound to coders 2, 1
    /// and 0; pack streams main, rc, call, jump.
    #[test]
    fn the_folder_is_seven_zips_four_stream_layout() {
        let data = pseudo_x86(200 * 1024);
        let bytes = archive(
            vec![
                EncoderMethod::LZMA2.into(),
                EncoderMethod::BCJ2_FILTER.into(),
            ],
            &data,
        );
        let reader = ArchiveReader::new(Cursor::new(bytes.as_slice()), Password::empty()).unwrap();
        let block = &reader.archive().blocks[0];

        let ids: Vec<&[u8]> = block.coders.iter().map(|c| c.encoder_method_id()).collect();
        assert_eq!(
            ids,
            [
                EncoderMethod::ID_LZMA,
                EncoderMethod::ID_LZMA,
                EncoderMethod::ID_LZMA2,
                EncoderMethod::ID_BCJ2
            ]
        );
        for side in &block.coders[..2] {
            assert_eq!(side.properties(), [0x6C, 0x00, 0x00, 0x10, 0x00]);
            assert_eq!((side.num_in_streams(), side.num_out_streams()), (1, 1));
        }
        let bcj2 = &block.coders[3];
        assert_eq!((bcj2.num_in_streams(), bcj2.num_out_streams()), (4, 1));
        assert!(bcj2.properties().is_empty());
        assert_eq!(block.total_input_streams(), 7);
        assert_eq!(block.total_output_streams(), 4);
        assert_eq!(block.bind_pairs(), &[bp(5, 0), bp(4, 1), bp(3, 2)]);
        assert_eq!(block.packed_streams(), &[2, 6, 1, 0]);

        let [jump, call, main, total] = block.unpack_sizes()[..] else {
            panic!("four unpack sizes: {:?}", block.unpack_sizes());
        };
        assert_eq!(total, data.len() as u64);
        assert!(jump > 0 && call > 0, "jump {jump} call {call}");
        assert_eq!(jump % 4, 0);
        assert_eq!(call % 4, 0);
        // Every converted branch moves its four-byte target out of main.
        assert_eq!(main + call + jump, total);
        assert_eq!(reader.archive().block_pack_streams(0).len(), 4);
    }

    /// Two coders on the main stream chain to each other below BCJ2, and the
    /// archive still decodes.
    #[test]
    fn a_main_chain_of_two_coders_is_bound_in_line() {
        let data = pseudo_x86(64 * 1024);
        let bytes = archive(
            vec![
                EncoderMethod::LZMA2.into(),
                DeltaOptions::from_distance(4).into(),
                EncoderMethod::BCJ2_FILTER.into(),
            ],
            &data,
        );
        let mut reader =
            ArchiveReader::new(Cursor::new(bytes.as_slice()), Password::empty()).unwrap();
        let block = &reader.archive().blocks[0];
        assert_eq!(block.coders.len(), 5);
        assert_eq!(block.coders[4].num_in_streams(), 4);
        assert_eq!(
            block.bind_pairs(),
            &[bp(6, 0), bp(5, 1), bp(4, 3), bp(3, 2)]
        );
        assert_eq!(block.packed_streams(), &[2, 7, 1, 0]);
        assert!(reader.read_file("amber_quarry/tool.exe").unwrap() == data);
    }
}

#[cfg(test)]
mod header_coder_tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn pulled_headers_match_the_writer_chain_bytes_and_sizes() {
        let chains = [
            vec![EncoderConfiguration::new(EncoderMethod::LZMA)],
            #[cfg(feature = "aes256")]
            vec![
                crate::encoder_options::AesEncoderOptions {
                    password: "header-test".into(),
                    iv: [0x31; 16],
                    salt: [0x72; 16],
                    num_cycles_power: 4,
                }
                .into(),
                EncoderConfiguration::new(EncoderMethod::LZMA),
            ],
        ];
        for chain in chains {
            for len in [0, 1, 17, 65_537, 524_289] {
                let raw: Vec<u8> = (0..len).map(|i| (i ^ (i >> 9)) as u8).collect();
                let methods = sized_methods(&Arc::new(chain.clone()), Some(len));
                let mut old = Vec::new();
                let mut old_sizes = Vec::new();
                {
                    let mut writer = ArchiveWriter::<Cursor<Vec<u8>>>::create_writer(
                        &methods,
                        &mut old,
                        &mut old_sizes,
                        &mut None,
                        encoder::Bcj2Sides::Threads,
                    )
                    .unwrap();
                    writer.write_all(&raw).unwrap();
                    writer.flush().unwrap();
                    let _ = writer.write(&[]).unwrap();
                }
                let pulled = encoder::FolderCoder::plan(&methods).unwrap().unwrap();
                let mut new = Vec::new();
                let mut new_sizes = Vec::new();
                let (crc, size) = encode_pulled::<true, _>(
                    &methods,
                    &pulled,
                    &mut encoder::FolderCoder::default(),
                    &mut FolderInput::Local(&mut raw.as_slice()),
                    Vec::new(),
                    &mut new,
                    &mut new_sizes,
                    &mut None,
                    encoder::Bcj2Sides::Threads,
                    Error::from,
                )
                .unwrap();
                assert_eq!(new, old, "length {len}, methods {}", methods.len());
                assert_eq!(size, len);
                assert_eq!(crc, crc32_of(&raw));
                assert_eq!(
                    new_sizes.iter().map(|n| n.get()).collect::<Vec<_>>(),
                    old_sizes.iter().map(|n| n.get()).collect::<Vec<_>>()
                );
            }
        }
    }
}

#[cfg(test)]
mod folder_size_tests {
    use super::{READ_AHEAD, declared_size, exact_folder_size};
    use crate::ArchiveEntry;

    fn file(size: u64) -> ArchiveEntry {
        let mut entry = ArchiveEntry::new_file("f");
        entry.size = size;
        entry
    }

    #[test]
    fn a_folder_is_sized_only_when_every_file_declares_its_size() {
        assert_eq!(declared_size(&[file(10), file(20)]), Some(30));
        assert_eq!(
            declared_size(&[file(10), ArchiveEntry::new_directory("d"), file(5)]),
            Some(15)
        );
        // `new_file`'s zero is "unknown": the folder may hold far more than 10 bytes.
        assert_eq!(declared_size(&[file(10), file(0)]), None);
        assert_eq!(declared_size(&[file(0)]), None);
        assert_eq!(declared_size(&[ArchiveEntry::new_directory("d")]), None);
    }

    /// Only a folder read to its end is given an exact size: a declaration
    /// that disagrees with the bytes is overruled by them, and one too large
    /// to read ahead stays a hint.
    #[test]
    fn a_folder_size_is_exact_only_when_read_to_the_end() {
        let big = READ_AHEAD as usize;
        let exact = |entries: &[ArchiveEntry], len: usize| {
            let data = vec![7u8; len];
            let (head, size, exact) = exact_folder_size(entries, &mut data.as_slice()).unwrap();
            (head.len(), size, exact)
        };
        assert_eq!(exact(&[file(2048)], 2048), (2048, Some(2048), true));
        // Declared 10, holds 100: the 100 read is the size.
        assert_eq!(exact(&[file(10)], 100), (100, Some(100), true));
        assert_eq!(exact(&[file(0)], 100), (100, Some(100), true));
        // Exactly the read-ahead's length is told apart from a longer folder.
        assert_eq!(exact(&[file(0)], big), (big, Some(READ_AHEAD), true));
        assert_eq!(
            exact(&[file(READ_AHEAD)], big),
            (big, Some(READ_AHEAD), true)
        );
        assert_eq!(exact(&[file(0)], big + 1), (big + 1, None, false));
        // Declared under the read-ahead but holding more: the declaration, as a hint.
        assert_eq!(exact(&[file(10)], big + 1), (big + 1, Some(10), false));
        // Declared past the read-ahead: nothing is read and nothing promised.
        assert_eq!(
            exact(&[file(READ_AHEAD + 1)], big + 1),
            (0, Some(READ_AHEAD + 1), false)
        );
    }

    /// A folder reads ahead only when its LZMA2 coder pulls the input and so
    /// can take the length as its limit. A threaded LZMA2 coder pulls a `Send`
    /// input but is pushed a local one, which it would never be told the
    /// length of, so a local input streams instead.
    #[cfg(all(
        feature = "compress",
        not(target_family = "wasm"),
        not(sevenz_turbo_unthreaded)
    ))]
    #[test]
    fn only_a_pulled_lzma2_folder_reads_ahead() {
        use std::sync::Arc;

        use super::{FolderInput, sizes_exactly};
        use crate::{
            EncoderConfiguration, EncoderMethod,
            encoder_options::{Lzma2Options, LzmaOptions},
        };

        let filtered = |coder: EncoderConfiguration| {
            let filter = EncoderMethod::BCJ_X86_FILTER.into();
            let input = &FolderInput::Local(&mut std::io::empty());
            sizes_exactly(&Arc::new(vec![coder, filter]), input).unwrap()
        };
        let methods = |mc: EncoderConfiguration| Arc::new(vec![mc]);
        let local = |mc: EncoderConfiguration| {
            sizes_exactly(&methods(mc), &FolderInput::Local(&mut std::io::empty())).unwrap()
        };
        let send = |mc: EncoderConfiguration| {
            sizes_exactly(&methods(mc), &FolderInput::Send(&mut std::io::empty())).unwrap()
        };
        let one_thread = || Lzma2Options::from_level(5).into();
        let threaded = || Lzma2Options::from_level_mt(5, 4, 4 << 20).into();
        assert!(local(one_thread()));
        assert!(send(one_thread()));
        assert!(!local(threaded()));
        assert!(send(threaded()));
        assert!(filtered(one_thread()));
        assert!(!filtered(threaded()));
        for mc in [
            EncoderConfiguration::new(EncoderMethod::COPY),
            LzmaOptions::from_level(5).into(),
        ] {
            assert!(!local(mc.clone()));
            assert!(!send(mc));
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod bcj2_tail_stage_tests {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use super::{Bcj2Packed, EncodeMessage, send_bcj2_tail};
    use crate::{ordered::run, writer::unpack_info::Bcj2SideSizes};

    fn tail(job: usize) -> Bcj2Packed {
        let stream = |len: usize, salt: u8| -> (Vec<u8>, u32) {
            (
                (0..len).map(|i| (i as u8) ^ salt ^ job as u8).collect(),
                salt.into(),
            )
        };
        Bcj2Packed {
            streams: [
                stream(40_000 + job, 1),
                stream(3_000, 2),
                stream(25_000 + 7 * job, 3),
            ],
            sizes: Bcj2SideSizes::default(),
        }
    }

    /// A BCJ2 folder's three side streams go through the stage like its main
    /// stream: whatever the writer's pace, what the workers have parked never
    /// passes the window times the cap, plus the one piece each worker and
    /// the writer may be holding between the queue and the count. Before,
    /// the streams rode whole on the folder's last message, which an empty
    /// queue takes at once, so each folder could park all of them.
    #[test]
    fn a_bcj2_tail_never_parks_more_than_the_window_times_the_cap() {
        let staged = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let (window, cap, chunk, workers, jobs) = (4, 8_192, 2_048, 2, 10);
        let got = Mutex::new(vec![Vec::new(); jobs]);
        let outcome = run::<EncodeMessage, (), _, _>(
            jobs,
            workers,
            window,
            cap,
            |job, tx| {
                let shipped = send_bcj2_tail(tail(job), chunk, |message, weight| {
                    assert!(weight <= chunk);
                    let now = staged.fetch_add(weight, Ordering::SeqCst) + weight;
                    peak.fetch_max(now, Ordering::SeqCst);
                    tx.send(message, weight)
                });
                assert!(shipped.is_ok());
            },
            |job, rx| {
                let mut streams = [Vec::new(), Vec::new(), Vec::new()];
                while let Some(message) = rx.recv() {
                    let EncodeMessage::Tail { stream, bytes } = message else {
                        unreachable!("only tails are sent here");
                    };
                    staged.fetch_sub(bytes.len(), Ordering::SeqCst);
                    streams[stream].extend_from_slice(&bytes);
                }
                got.lock().unwrap()[job] = streams.to_vec();
                Ok(())
            },
        );
        assert!(matches!(outcome, Some(Ok(()))));
        assert!(
            peak.load(Ordering::SeqCst) <= window * cap + (workers + 1) * chunk,
            "parked {} bytes",
            peak.load(Ordering::SeqCst)
        );
        // The writer gets every stream back whole and in pack order.
        let got = got.into_inner().unwrap();
        for (job, streams) in got.iter().enumerate() {
            let want = tail(job);
            for (i, (bytes, _)) in want.streams.iter().enumerate() {
                assert!(streams[i] == *bytes, "job {job} stream {i}");
            }
        }
    }
}

#[cfg(test)]
mod send_request_tests {
    use super::*;

    #[test]
    fn send_folder_requests_crc_and_count_bounded_pieces() {
        struct Observed<'a> {
            bytes: &'a [u8],
            requests: Vec<usize>,
        }
        impl Read for Observed<'_> {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                self.requests.push(out.len());
                self.bytes.read(out)
            }
        }
        let data: Vec<_> = (0..(3 << 20) + 19).map(|i| (i % 251) as u8).collect();
        let mut observed = Observed {
            bytes: &data,
            requests: Vec::new(),
        };
        let mut source = SourceReader::new(&mut observed);
        let mut count = 0;
        let crc = {
            let mut counted = CrcReader {
                inner: &mut source,
                crc: Some(Crc32::new()),
                read: &mut count,
            };
            let mut cap = FolderReadCap(&mut counted);
            let mut destination = vec![0; data.len()];
            let mut pos = 0;
            loop {
                // Deliberately request more than one chunk, as a finder
                // refill does; the underlying reader must see <= 1 MiB.
                let mut scratch = vec![0; 2 << 20];
                let n = cap.read(&mut scratch).unwrap();
                if n == 0 {
                    break;
                }
                destination[pos..pos + n].copy_from_slice(&scratch[..n]);
                pos += n;
            }
            assert_eq!(destination, data);
            counted.crc.unwrap().finalize()
        };
        assert_eq!(count, data.len() as u64);
        assert_eq!(crc, crc32_of(&data));
        assert_eq!(source.read_count_u64(), data.len() as u64);
        assert_eq!(source.crc_value(), crc);
        assert!(observed.requests.iter().all(|n| *n == 1 << 20));
        assert_eq!(observed.requests.len(), 5);
    }
}

#[cfg(test)]
mod wide_counter_tests {
    use super::*;
    #[test]
    fn crc_wrappers_count_past_32_bit_and_reject_overflow_before_io() {
        let mut count = u32::MAX as u64 - 1;
        let mut output = Vec::new();
        {
            let mut writer = CompressWrapWriter::new(&mut output, &mut count);
            writer.write_all(b"abcd").unwrap();
            assert_eq!(writer.crc_value(), crc32_of(b"abcd"));
        }
        assert_eq!(count, u32::MAX as u64 + 3);
        count = u64::MAX;
        assert!(
            CompressWrapWriter::new(&mut output, &mut count)
                .write(b"x")
                .is_err()
        );
        assert_eq!(output, b"abcd");
        let mut read = u32::MAX as u64 - 1;
        let mut reader = CrcReader {
            inner: b"abcd".as_slice(),
            crc: Some(Crc32::new()),
            read: &mut read,
        };
        assert_eq!(reader.read(&mut [0; 8]).unwrap(), 4);
        assert_eq!(reader.crc.unwrap().finalize(), crc32_of(b"abcd"));
        assert_eq!(read, u32::MAX as u64 + 3);
        let mut read = u64::MAX;
        let mut reader = CrcReader {
            inner: b"x".as_slice(),
            crc: None,
            read: &mut read,
        };
        assert!(reader.read(&mut [0; 1]).is_err());
        assert_eq!(reader.inner, b"x");
    }
}
