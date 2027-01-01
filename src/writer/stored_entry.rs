//! An entry stored (copied, or AES-encrypted and copied) a piece at a time,
//! with its progress exposed after each piece; the archive's length predicted
//! before its data is written; and a writer saved and rebuilt part way
//! through, so a half-written archive can be finished after a restart.

use super::*;
#[cfg(feature = "aes256")]
use crate::{encoder_options::EncoderOptions, encryption::InPlaceEncryptor};
#[cfg(feature = "aes256")]
use zeroize::Zeroizing;

/// The AES block length: a stored entry under AES is written, and can be
/// resumed, in whole blocks of this many bytes.
const AES_BLOCK: u64 = 16;

/// How much plaintext a stored entry under AES gathers before it encrypts and
/// writes it. A multiple of [`AES_BLOCK`].
#[cfg(feature = "aes256")]
const STORED_CHUNK: usize = 64 << 10;

/// Whether `methods` code a stored entry, and so may be written with
/// [`ArchiveWriter::start_stored_entry`] and predicted as
/// [`PlannedEntry::Stored`]: `[COPY]`, or `[AES-256, COPY]`, which is
/// encrypted. Returns whether AES is in the chain.
fn stored_route(methods: &[EncoderConfiguration]) -> Result<bool> {
    let ids: Vec<&[u8]> = methods.iter().map(|mc| mc.method.id()).collect();
    if ids == [EncoderMethod::ID_COPY] {
        return Ok(false);
    }
    #[cfg(feature = "aes256")]
    if ids == [EncoderMethod::ID_AES256_SHA256, EncoderMethod::ID_COPY] {
        return Ok(true);
    }
    Err(Error::unsupported(
        "a stored entry needs the content methods [COPY] or [AES-256, COPY]",
    ))
}

/// What a stored entry of `size` bytes takes in the archive under `aes`: its
/// pack stream's length, and its coders' unpack sizes.
fn stored_layout(aes: bool, size: u64) -> Result<(u64, Vec<u64>)> {
    if !aes {
        return Ok((size, vec![size]));
    }
    let packed = size
        .checked_next_multiple_of(AES_BLOCK)
        .ok_or_else(|| Error::invalid_argument("a stored entry ends past any file"))?;
    Ok((packed, vec![size, size]))
}

/// How far a stored entry has been written: what a caller saves to resume it
/// after a restart with [`ArchiveWriter::resume`].
///
/// Every count is of bytes already handed to the archive's output, never of
/// bytes the writer still holds: under AES the writer holds back the last
/// partial 16-byte block of plaintext until more arrives or the entry is
/// finished, so [`Self::plaintext_len`] is then a multiple of 16. The caller's
/// output may buffer in turn; flushing and syncing it before saving this is
/// the caller's part.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoredProgress {
    plaintext_len: u64,
    crc: u32,
    packed_crc: u32,
    last_block: Option<[u8; 16]>,
}

impl StoredProgress {
    /// Progress from its parts, as the accessors return them.
    pub fn new(
        plaintext_len: u64,
        crc: u32,
        packed_crc: u32,
        last_block: Option<[u8; 16]>,
    ) -> Self {
        Self {
            plaintext_len,
            crc,
            packed_crc,
            last_block,
        }
    }

    /// How many bytes of the entry's data have been written. As many bytes
    /// of the entry's pack stream are in the output, since a stored entry's
    /// pack stream grows byte for byte with its data (under AES, block for
    /// block).
    pub fn plaintext_len(&self) -> u64 {
        self.plaintext_len
    }

    /// The CRC-32 of those bytes of data: the standard CRC-32 of the first
    /// [`Self::plaintext_len`] bytes, which the header will record for the
    /// entry once the rest is folded in.
    pub fn crc(&self) -> u32 {
        self.crc
    }

    /// The CRC-32 of the pack stream written so far: the ciphertext under
    /// AES, the data itself otherwise.
    pub fn packed_crc(&self) -> u32 {
        self.packed_crc
    }

    /// The last 16 bytes of ciphertext written, under AES once any were:
    /// the CBC chain value the next block is encrypted with. They are also
    /// the 16 bytes of the output before the resume point, for a caller that
    /// would rather read them back.
    pub fn last_block(&self) -> Option<[u8; 16]> {
        self.last_block
    }
}

/// The entry [`ArchiveWriter::start_stored_entry`] opened.
pub(super) struct OpenStored {
    pub(super) entry: ArchiveEntry,
    /// The folder's methods, with its own IV: what the header records.
    methods: Arc<Vec<EncoderConfiguration>>,
    /// The folder's cipher, under AES, set to continue the chain from where
    /// [`Self::progress`] stands.
    #[cfg(feature = "aes256")]
    cipher: Option<Box<InPlaceEncryptor>>,
    /// Plaintext not yet a whole block, under AES; fewer than 16 bytes
    /// between writes. During one it is also where whole blocks are encrypted
    /// and written from, so the caller's bytes are copied once.
    #[cfg(feature = "aes256")]
    pending: Zeroizing<Vec<u8>>,
    pub(super) progress: StoredProgress,
}

impl OpenStored {
    /// An entry coded with `methods` (with its folder IV) that has reached
    /// `progress`.
    #[cfg_attr(not(feature = "aes256"), allow(unused_variables))]
    fn new(
        entry: ArchiveEntry,
        methods: Arc<Vec<EncoderConfiguration>>,
        aes: bool,
        progress: StoredProgress,
    ) -> Result<Self> {
        #[cfg(feature = "aes256")]
        let cipher = if aes {
            let Some(EncoderOptions::Aes(options)) = &methods[0].options else {
                return Err(Error::invalid_argument("the AES coder has no options"));
            };
            let mut options = options.clone();
            if progress.plaintext_len > 0 {
                // CBC from the middle: the previous ciphertext block is the
                // IV of the rest.
                options.iv = progress.last_block.ok_or_else(|| {
                    Error::invalid_argument(
                        "resuming an encrypted stored entry needs its last ciphertext block",
                    )
                })?;
            }
            Some(Box::new(InPlaceEncryptor::new(&options)?))
        } else {
            None
        };
        Ok(Self {
            entry,
            methods,
            #[cfg(feature = "aes256")]
            cipher,
            #[cfg(feature = "aes256")]
            pending: Zeroizing::new(Vec::new()),
            progress,
        })
    }

    /// Writes `buf` as the entry's next bytes: every whole block of it, under
    /// AES, and all of it otherwise.
    fn write<W: Write>(&mut self, out: &mut W, buf: &[u8]) -> std::io::Result<()> {
        #[cfg(feature = "aes256")]
        if let Some(cipher) = &mut self.cipher {
            let mut buf = buf;
            reserve_pending(&mut self.pending, buf.len());
            while !buf.is_empty() {
                let take = (STORED_CHUNK - self.pending.len()).min(buf.len());
                self.pending.extend_from_slice(&buf[..take]);
                buf = &buf[take..];
                let whole = self.pending.len() - self.pending.len() % AES_BLOCK as usize;
                if whole > 0 && (self.pending.len() == STORED_CHUNK || buf.is_empty()) {
                    seal(cipher, out, &mut self.pending[..whole], &mut self.progress)?;
                    self.pending.drain(..whole);
                }
            }
            return Ok(());
        }
        if buf.is_empty() {
            return Ok(());
        }
        let len = self.progress.counted(buf.len())?;
        out.write_all(buf)?;
        self.progress.crc = crc32_combine(self.progress.crc, crc32_of(buf), buf.len() as u64);
        self.progress.packed_crc = self.progress.crc;
        self.progress.plaintext_len = len;
        Ok(())
    }

    /// Writes what is held back, pads the last block under AES, and returns
    /// the folder as the writer records it.
    fn finish<W: Write>(
        self,
        #[cfg_attr(not(feature = "aes256"), allow(unused_variables))] out: &mut W,
    ) -> std::io::Result<EncodedFolder> {
        #[cfg_attr(not(feature = "aes256"), allow(unused_mut))]
        let mut this = self;
        #[cfg(feature = "aes256")]
        let aes = match this.cipher.take() {
            Some(mut cipher) => {
                let tail = &mut this.pending;
                let progress = &mut this.progress;
                let len = progress.counted(tail.len())?;
                progress.crc = crc32_combine(progress.crc, crc32_of(tail), tail.len() as u64);
                // The last block is padded with zeros. There is room for it:
                // the buffer is never smaller than a block.
                let padded = tail.len().next_multiple_of(AES_BLOCK as usize);
                tail.resize(padded, 0);
                cipher.encrypt(tail)?;
                out.write_all(tail)?;
                progress.packed_crc =
                    crc32_combine(progress.packed_crc, crc32_of(tail), tail.len() as u64);
                progress.plaintext_len = len;
                true
            }
            None => false,
        };
        #[cfg(not(feature = "aes256"))]
        let aes = false;
        let size = this.progress.plaintext_len;
        let (packed, sizes) = stored_layout(aes, size).map_err(std::io::Error::other)?;
        Ok(EncodedFolder {
            entry: this.entry,
            methods: this.methods,
            size,
            more_sizes: sizes[..sizes.len() - 1].to_vec(),
            crc: this.progress.crc,
            compressed_len: packed,
            compressed_crc: this.progress.packed_crc,
            bcj2: None,
        })
    }
}

impl StoredProgress {
    /// The data length after `more` bytes, or an error past `u64`.
    fn counted(&self, more: usize) -> std::io::Result<u64> {
        self.plaintext_len
            .checked_add(more as u64)
            .ok_or_else(|| std::io::Error::other("stored entry byte count overflow"))
    }
}

/// Makes room in `pending` for the next piece of a write of `more` bytes: a
/// chunk at most, and no more than the write needs, so a small entry does not
/// pay for a chunk. The old buffer is cleared when it is replaced, which
/// growing it in place would not do.
#[cfg(feature = "aes256")]
fn reserve_pending(pending: &mut Zeroizing<Vec<u8>>, more: usize) {
    let want = pending
        .len()
        .saturating_add(more)
        .clamp(AES_BLOCK as usize, STORED_CHUNK)
        .next_power_of_two();
    if more > 0 && pending.capacity() < want {
        let mut grown = Zeroizing::new(Vec::with_capacity(want));
        grown.extend_from_slice(pending);
        *pending = grown;
    }
}

/// Encrypts `blocks`, whole blocks of plaintext, where they lie and writes
/// them to `out`, advancing `progress`.
#[cfg(feature = "aes256")]
fn seal<W: Write>(
    cipher: &mut InPlaceEncryptor,
    out: &mut W,
    blocks: &mut [u8],
    progress: &mut StoredProgress,
) -> std::io::Result<()> {
    debug_assert!(blocks.len().is_multiple_of(AES_BLOCK as usize));
    let len = progress.counted(blocks.len())?;
    // Before the encryption, which leaves no plaintext to checksum.
    let crc = crc32_of(blocks);
    cipher.encrypt(blocks)?;
    out.write_all(blocks)?;
    progress.crc = crc32_combine(progress.crc, crc, blocks.len() as u64);
    progress.packed_crc = crc32_combine(progress.packed_crc, crc32_of(blocks), blocks.len() as u64);
    progress.plaintext_len = len;
    let mut last = [0u8; 16];
    last.copy_from_slice(&blocks[blocks.len() - 16..]);
    progress.last_block = Some(last);
    Ok(())
}

/// What a writer has recorded, saved so that [`ArchiveWriter::resume`] can
/// rebuild it on the half-written output: the entries so far, in order; the
/// blocks so far, in pack order; the AES IV seed; and the stored entry being
/// written, if any, with how far it got.
///
/// It is plain data. [`ArchiveWriter::checkpoint`] takes one from a writer,
/// and [`WriterCheckpoint::new`] builds one from parts a caller saved as it
/// went, through the accessors of [`ArchiveEntry`], [`BlockRecord`] and
/// [`StoredProgress`]. The content methods, and so any password, are not part
/// of it: [`ArchiveWriter::resume`] takes them again.
#[derive(Debug, Clone, Default)]
pub struct WriterCheckpoint {
    entries: Vec<ArchiveEntry>,
    blocks: Vec<BlockRecord>,
    iv_seed: Option<[u8; 32]>,
    open: Option<(ArchiveEntry, StoredProgress)>,
}

impl WriterCheckpoint {
    /// A checkpoint from its parts, as the accessors return them.
    pub fn new(
        entries: Vec<ArchiveEntry>,
        blocks: Vec<BlockRecord>,
        iv_seed: Option<[u8; 32]>,
        open: Option<(ArchiveEntry, StoredProgress)>,
    ) -> Self {
        Self {
            entries,
            blocks,
            iv_seed,
            open,
        }
    }

    /// Every entry recorded, in archive order, as the header will list them.
    pub fn entries(&self) -> &[ArchiveEntry] {
        &self.entries
    }

    /// Every block recorded, in pack order: the first block's pack stream
    /// starts right after the 32-byte start header, and each next one where
    /// the one before it ends.
    pub fn blocks(&self) -> &[BlockRecord] {
        &self.blocks
    }

    /// The AES IV seed: see [`ArchiveWriter::set_aes_iv_seed`].
    pub fn iv_seed(&self) -> Option<[u8; 32]> {
        self.iv_seed
    }

    /// The stored entry being written, as given to
    /// [`ArchiveWriter::start_stored_entry`], and how far it got.
    pub fn open_entry(&self) -> Option<&(ArchiveEntry, StoredProgress)> {
        self.open.as_ref()
    }

    /// The parts, as [`Self::new`] takes them.
    #[allow(clippy::type_complexity)]
    pub fn into_parts(
        self,
    ) -> (
        Vec<ArchiveEntry>,
        Vec<BlockRecord>,
        Option<[u8; 32]>,
        Option<(ArchiveEntry, StoredProgress)>,
    ) {
        (self.entries, self.blocks, self.iv_seed, self.open)
    }

    /// Where the output stands after what this records: the end of the last
    /// block's pack stream, and of the open entry's bytes.
    fn end(&self) -> Option<u64> {
        let blocks = self
            .blocks
            .iter()
            .try_fold(SIGNATURE_HEADER_SIZE, |end, block| {
                end.checked_add(block.packed_len())
            })?;
        blocks.checked_add(self.open.as_ref().map_or(0, |(_, p)| p.plaintext_len))
    }
}

/// One entry an archive will hold, for [`ArchiveWriter::predict_size`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum PlannedEntry<'a> {
    /// An entry stored in a folder of its own with the writer's content
    /// methods (`[COPY]` or `[AES-256, COPY]`), holding `size` bytes: one
    /// written with [`ArchiveWriter::start_stored_entry`], or pushed with
    /// [`ArchiveWriter::push_archive_entry`] with those methods.
    Stored(&'a ArchiveEntry),
    /// A block [`stream_block`] coded, pushed with
    /// [`ArchiveWriter::push_streamed_block`].
    Block(&'a StreamedBlock),
    /// An entry with no data, pushed with
    /// [`ArchiveWriter::push_archive_entry`] and no reader: a directory or an
    /// empty file.
    Unstreamed(&'a ArchiveEntry),
}

/// An archive's length, before it is written: see
/// [`ArchiveWriter::predict_size`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PredictedSize {
    end_header_len: u64,
    total_len: u64,
}

impl PredictedSize {
    /// What follows the last data pack stream: the end header, and when it
    /// is encrypted, its pack stream before it.
    pub fn end_header_len(&self) -> u64 {
        self.end_header_len
    }

    /// The archive file's length, from the start header to the end header.
    pub fn total_len(&self) -> u64 {
        self.total_len
    }
}

impl<W: Write + Seek> ArchiveWriter<W> {
    /// Opens an entry whose data is written a piece at a time with
    /// [`Self::write_stored`], stored in a folder of its own: copied, or
    /// encrypted with AES-256 and copied, as the content methods say, which
    /// must be `[COPY]` or `[AES-256, COPY]`.
    ///
    /// The archive gets the same bytes as
    /// [`push_archive_entry`](Self::push_archive_entry) with those methods
    /// and the same data, IV seed included, but the data comes from the
    /// caller as it has it, and [`Self::stored_progress`] says after each
    /// write how much of it is in the output, with its CRC: what a caller
    /// saves to resume the entry after a restart (see [`Self::checkpoint`]
    /// and [`Self::resume`]). The entry's `size` and CRC are set from the
    /// data when it is finished with [`Self::finish_stored_entry`]; until
    /// then no other entry may be pushed and the archive cannot be finished.
    ///
    /// # Errors
    ///
    /// `unsupported` for other content methods, `invalid_argument` for a
    /// directory or while another stored entry is open, an AES key
    /// derivation failure, or [`Error::WriterPoisoned`].
    pub fn start_stored_entry(&mut self, entry: ArchiveEntry) -> Result<()> {
        self.check_ready()?;
        if entry.is_directory {
            return Err(Error::invalid_argument(
                "start_stored_entry: a directory has no data",
            ));
        }
        let aes = stored_route(&self.content_methods)?;
        let methods = folder_methods(
            &self.content_methods,
            None,
            self.folder_iv(self.files.len()),
        )?;
        let open = OpenStored::new(entry, methods, aes, StoredProgress::default())?;
        self.stored = Some(Box::new(open));
        Ok(())
    }

    /// Writes `buf` as the next bytes of the entry
    /// [`Self::start_stored_entry`] opened.
    ///
    /// When this returns, every byte of `buf` has been handed to the output,
    /// but under AES the last partial 16-byte block of plaintext so far,
    /// which is held until more data or the end completes it. So
    /// [`Self::stored_progress`] then counts every whole block, and nothing
    /// else is held.
    ///
    /// # Errors
    ///
    /// `invalid_argument` when no stored entry is open; a failed write to
    /// the output, which poisons the writer (see [`ArchiveWriter`]): resume
    /// from the last saved progress instead.
    pub fn write_stored(&mut self, buf: &[u8]) -> Result<()> {
        self.check_poisoned()?;
        let Some(open) = self.stored.as_mut() else {
            return Err(Error::invalid_argument(
                "write_stored: no stored entry is open",
            ));
        };
        if let Err(error) = open.write(&mut self.output, buf) {
            let error = Error::io_msg(error, format!("write stored entry:{}", open.entry.name()));
            self.poisoned = Some(error.to_string());
            return Err(error);
        }
        Ok(())
    }

    /// How far the open stored entry has been written: see
    /// [`StoredProgress`]. `None` when none is open.
    pub fn stored_progress(&self) -> Option<StoredProgress> {
        self.stored.as_ref().map(|open| open.progress)
    }

    /// Ends the entry [`Self::start_stored_entry`] opened: writes the data
    /// held back, pads the last AES block, and records the entry and its
    /// folder, with the size and CRC of all the data it was given.
    ///
    /// # Errors
    ///
    /// `invalid_argument` when no stored entry is open; a failed write to
    /// the output, which poisons the writer.
    pub fn finish_stored_entry(&mut self) -> Result<&ArchiveEntry> {
        self.check_poisoned()?;
        let Some(open) = self.stored.take() else {
            return Err(Error::invalid_argument(
                "finish_stored_entry: no stored entry is open",
            ));
        };
        let name = open.entry.name().to_string();
        match open.finish(&mut self.output) {
            Ok(folder) => self.record_written_folder(folder, None),
            Err(error) => {
                let error = Error::io_msg(error, format!("finish stored entry:{name}"));
                self.poisoned = Some(error.to_string());
                Err(error)
            }
        }
    }

    /// The length a stored entry of `size` bytes takes in the output with the
    /// current content methods: `size`, or under AES `size` rounded up to a
    /// multiple of 16. The sum of these over the stored entries is where the
    /// blocks after them start.
    ///
    /// # Errors
    ///
    /// `unsupported` unless the content methods are `[COPY]` or
    /// `[AES-256, COPY]`.
    pub fn stored_packed_len(&self, size: u64) -> Result<u64> {
        let aes = stored_route(&self.content_methods)?;
        Ok(stored_layout(aes, size)?.0)
    }

    /// The length the archive will have once `planned` is pushed, in order,
    /// after what the writer holds now, and the archive finished: known
    /// before any of the planned data is written.
    ///
    /// The prediction is exact. It builds the end header
    /// [`finish`](Self::finish) would write from the records and `planned`,
    /// with each stored entry taken to hold its `size` bytes, and measures
    /// it; nothing in it depends on what the files hold, since with the
    /// header stored (see [`Self::set_store_header`]) every checksum in it
    /// has a fixed length and the pack streams' checksums are left out.
    /// Header encryption and the content methods are taken as they are now:
    /// change neither before `finish`. A stored entry must then hold exactly
    /// its `size` bytes, and the blocks be pushed as given.
    ///
    /// # Errors
    ///
    /// `unsupported` unless the header is stored, or when a
    /// [`PlannedEntry::Stored`] meets content methods other than `[COPY]`
    /// or `[AES-256, COPY]`; `invalid_argument` for a stored directory, or
    /// while a stored entry is open; [`Error::WriterPoisoned`].
    pub fn predict_size(&self, planned: &[PlannedEntry<'_>]) -> Result<PredictedSize> {
        self.check_ready()?;
        if !self.store_header {
            return Err(Error::unsupported(
                "predict_size: only a stored end header has a length known in advance",
            ));
        }
        let mut scratch = ArchiveWriter {
            output: std::io::Cursor::new(Vec::new()),
            files: self.files.clone(),
            content_methods: Arc::clone(&self.content_methods),
            pack_info: self.pack_info.clone(),
            unpack_info: self.unpack_info.clone(),
            encrypt_header: self.encrypt_header,
            iv_seed: self.iv_seed,
            store_header: self.store_header,
            stored: None,
            poisoned: None,
        };
        scratch.files.reserve(planned.len());
        for item in planned {
            match *item {
                PlannedEntry::Stored(entry) => {
                    if entry.is_directory {
                        return Err(Error::invalid_argument(
                            "predict_size: a stored entry is not a directory",
                        ));
                    }
                    let aes = stored_route(&self.content_methods)?;
                    let (packed, sizes) = stored_layout(aes, entry.size)?;
                    // Every checksum is a fixed four bytes: zero stands in.
                    scratch.pack_info.add_stream(packed, 0);
                    scratch
                        .unpack_info
                        .add(Arc::clone(&self.content_methods), sizes, 0);
                    let mut entry = entry.clone();
                    entry.has_stream = true;
                    entry.has_crc = true;
                    entry.compressed_size = packed;
                    scratch.files.push(entry);
                }
                PlannedEntry::Block(block) => {
                    scratch.add_block_record(block.record());
                    scratch.files.extend(block.entries().iter().cloned());
                }
                PlannedEntry::Unstreamed(entry) => scratch.files.push(unstreamed(entry.clone())),
            }
        }
        let packs = scratch
            .pack_info
            .sizes
            .iter()
            .try_fold(
                SIGNATURE_HEADER_SIZE + scratch.pack_info.pos,
                |end, &len| end.checked_add(len),
            )
            .ok_or_else(|| Error::invalid_argument("predict_size: the data ends past any file"))?;
        let mut raw = Vec::new();
        scratch.write_header(&mut raw)?;
        let raw = raw.len() as u64;
        let end_header_len = match self.header_aes_method() {
            None => raw,
            Some(aes) => {
                let padded = raw.next_multiple_of(AES_BLOCK);
                let mut pack_info = PackInfo {
                    pos: packs - SIGNATURE_HEADER_SIZE,
                    omit_digests: true,
                    ..PackInfo::default()
                };
                pack_info.add_stream(padded, 0);
                let mut record = Vec::new();
                write_encoded_header_record(
                    &mut record,
                    pack_info,
                    Arc::new(vec![aes]),
                    vec![raw],
                    0,
                )?;
                padded + record.len() as u64
            }
        };
        let total_len = packs
            .checked_add(end_header_len)
            .ok_or_else(|| Error::invalid_argument("the archive ends past any file"))?;
        Ok(PredictedSize {
            end_header_len,
            total_len,
        })
    }

    /// What the writer has recorded, and how far the open stored entry has
    /// been written: everything [`Self::resume`] needs, but the output and
    /// the content methods, to carry on.
    ///
    /// Taken right after [`Self::write_stored`] returns (and the output is
    /// flushed), it describes the output exactly; a caller that saves it
    /// there can resume from it after a crash, with the output truncated to,
    /// or holding at least, the bytes it counts.
    ///
    /// # Errors
    ///
    /// `unsupported` when a recorded block has more than one pack stream
    /// (BCJ2, or a block copied with [`Self::push_raw_block`] whose coders
    /// name several), or its coders are not one chain;
    /// [`Error::WriterPoisoned`].
    pub fn checkpoint(&self) -> Result<WriterCheckpoint> {
        self.check_poisoned()?;
        if self.unpack_info.pack_streams() != self.unpack_info.blocks.len() {
            return Err(Error::unsupported(
                "checkpoint: a block with more than one pack stream cannot be saved",
            ));
        }
        let mut blocks = Vec::with_capacity(self.unpack_info.blocks.len());
        for (index, block) in self.unpack_info.blocks.iter().enumerate() {
            let (coders, sizes, crc, sub_streams) = block.record_parts().ok_or_else(|| {
                Error::unsupported(
                    "checkpoint: a block with more than one pack stream cannot be saved",
                )
            })?;
            blocks.push(BlockRecord::from_parts(
                coders.to_vec(),
                sizes,
                crc,
                self.pack_info.sizes[index],
                self.pack_info.crcs[index],
                sub_streams,
            )?);
        }
        Ok(WriterCheckpoint {
            entries: self.files.clone(),
            blocks,
            iv_seed: self.iv_seed,
            open: self
                .stored
                .as_ref()
                .map(|open| (open.entry.clone(), open.progress)),
        })
    }

    /// Rebuilds a writer on a half-written archive from a `checkpoint`
    /// taken from the writer that was writing it, with that writer's
    /// `content_methods`. The writer carries on as if it had never stopped:
    /// what it writes from here is, byte for byte, what the first one would
    /// have written, the end header and the start header included.
    ///
    /// The output is positioned after the checkpoint's last byte: the 32-byte
    /// start header, every block's pack stream, and the open stored entry's
    /// bytes so far. Bytes beyond that are written over. If the checkpoint
    /// has an open stored entry, carry on with [`Self::write_stored`] from
    /// the byte after [`StoredProgress::plaintext_len`] and end it with
    /// [`Self::finish_stored_entry`]. Under AES the cipher continues the CBC
    /// chain from [`StoredProgress::last_block`] (from the folder's IV at
    /// the entry's start), and the folder's IV is derived again from the
    /// seed, which an encrypted open entry therefore needs.
    ///
    /// **The header settings are not in a checkpoint.** The rebuilt writer
    /// starts with the defaults (`store_header` off, `encrypt_header` on).
    /// Call [`Self::set_store_header`] and [`Self::set_encrypt_header`]
    /// again with the values the first writer had, before
    /// [`Self::predict_size`] or [`Self::finish`]. Otherwise the prediction
    /// and the finished archive's bytes are wrong: the end header differs
    /// from the one the first writer would have written, and no longer
    /// matches a length predicted before the restart.
    ///
    /// # Errors
    ///
    /// `invalid_argument` if `content_methods` is empty, the entries with
    /// data and the blocks' sub-streams differ in number, an encrypted open
    /// entry is not at a 16-byte boundary, lacks its last block, or has no
    /// seed; `unsupported` for an open entry whose content methods are not
    /// `[COPY]` or `[AES-256, COPY]`; a failed seek on the output.
    pub fn resume(
        output: W,
        content_methods: Vec<EncoderConfiguration>,
        checkpoint: WriterCheckpoint,
    ) -> Result<Self> {
        if content_methods.is_empty() {
            return Err(Error::invalid_argument(
                "resume: the content methods must not be empty",
            ));
        }
        let end = checkpoint
            .end()
            .ok_or_else(|| Error::invalid_argument("resume: the archive ends past any file"))?;
        let streams = checkpoint.entries.iter().filter(|e| e.has_stream).count();
        let sub_streams: usize = checkpoint
            .blocks
            .iter()
            .map(|block| block.sub_stream_sizes().len())
            .sum();
        if streams != sub_streams {
            return Err(Error::invalid_argument(format!(
                "resume: {streams} entries with data against {sub_streams} sub-streams"
            )));
        }
        let WriterCheckpoint {
            entries,
            blocks,
            iv_seed,
            open,
        } = checkpoint;
        let mut writer = Self {
            output,
            files: entries,
            content_methods: Arc::new(content_methods),
            pack_info: Default::default(),
            unpack_info: Default::default(),
            encrypt_header: true,
            iv_seed,
            store_header: false,
            stored: None,
            poisoned: None,
        };
        for block in &blocks {
            writer.add_block_record(block);
        }
        if let Some((entry, progress)) = open {
            if entry.is_directory {
                return Err(Error::invalid_argument("resume: a directory has no data"));
            }
            let aes = stored_route(&writer.content_methods)?;
            if aes {
                if !progress.plaintext_len.is_multiple_of(AES_BLOCK) {
                    return Err(Error::invalid_argument(
                        "resume: an encrypted stored entry resumes at a 16-byte boundary",
                    ));
                }
                if iv_seed.is_none() {
                    return Err(Error::invalid_argument(
                        "resume: an encrypted stored entry needs the IV seed to derive its IV",
                    ));
                }
            }
            let methods = folder_methods(
                &writer.content_methods,
                None,
                writer.folder_iv(writer.files.len()),
            )?;
            writer.stored = Some(Box::new(OpenStored::new(entry, methods, aes, progress)?));
        }
        writer
            .output
            .seek(std::io::SeekFrom::Start(end))
            .map_err(|e| Error::io_msg(e, "resume: seek".to_string()))?;
        Ok(writer)
    }
}

#[cfg(all(test, feature = "aes256"))]
mod in_place_tests {
    use super::*;
    use crate::{
        ArchiveReader, Password, encoder_options::AesEncoderOptions,
        encryption::Aes256Sha256Encoder,
    };

    fn bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31) ^ (i >> 7)) as u8).collect()
    }

    /// However the data is cut into writes, the entry is the ciphertext the
    /// gathering encoder makes of it, with the checksums of both sides, and
    /// reads back.
    #[test]
    fn encrypting_in_place_writes_the_encoders_ciphertext() {
        for (len, pieces) in [
            (1, &[1][..]),
            (16, &[16]),
            (1000, &[1, 15, 17, 400]),
            (STORED_CHUNK, &[STORED_CHUNK]),
            (3 * STORED_CHUNK + 5, &[3 * STORED_CHUNK + 5]),
            (
                3 * STORED_CHUNK + 5,
                &[7, STORED_CHUNK, 0, 2 * STORED_CHUNK],
            ),
        ] {
            let plain = bytes(len);
            let mut writer = ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
            writer.set_content_methods(vec![
                AesEncoderOptions::new(Password::new("in place")).into(),
                EncoderMethod::COPY.into(),
            ]);
            writer
                .start_stored_entry(ArchiveEntry::new_file("member"))
                .unwrap();
            let methods = Arc::clone(&writer.stored.as_ref().unwrap().methods);
            let Some(EncoderOptions::Aes(options)) = &methods[0].options else {
                panic!("the first coder is AES");
            };
            let mut expected = Vec::new();
            let mut encoder = Aes256Sha256Encoder::new(&mut expected, options).unwrap();
            encoder.write_all(&plain).unwrap();
            let _ended: usize = encoder.write(&[]).unwrap();
            drop(encoder);

            let mut rest = plain.as_slice();
            for &piece in pieces.iter().cycle() {
                if rest.is_empty() {
                    break;
                }
                let (now, later) = rest.split_at(piece.min(rest.len()));
                writer.write_stored(now).unwrap();
                rest = later;
                let progress = writer.stored_progress().unwrap();
                let done = len - rest.len();
                let sealed = done - done % AES_BLOCK as usize;
                assert_eq!(progress.plaintext_len, sealed as u64);
                assert_eq!(progress.crc, crc32_of(&plain[..sealed]));
                assert_eq!(progress.packed_crc, crc32_of(&expected[..sealed]));
            }
            writer.finish_stored_entry().unwrap();
            let archive = writer.finish().unwrap().into_inner();
            let start = SIGNATURE_HEADER_SIZE as usize;
            assert!(
                archive[start..start + expected.len()] == expected,
                "{len} bytes in {pieces:?}"
            );
            let mut reader =
                ArchiveReader::new(std::io::Cursor::new(archive), Password::new("in place"))
                    .unwrap();
            assert!(reader.read_file("member").unwrap() == plain);
        }
    }

    /// The one buffer is sized by the writes, and never past a chunk.
    #[test]
    fn the_buffer_is_no_larger_than_the_writes_need() {
        let mut pending = Zeroizing::new(Vec::new());
        reserve_pending(&mut pending, 0);
        assert_eq!(pending.capacity(), 0);
        reserve_pending(&mut pending, 1);
        assert!((AES_BLOCK as usize..4096).contains(&pending.capacity()));
        pending.extend_from_slice(b"held");
        reserve_pending(&mut pending, 4000);
        assert!((4004..STORED_CHUNK).contains(&pending.capacity()));
        assert_eq!(pending.as_slice(), b"held");
        reserve_pending(&mut pending, usize::MAX);
        let full = pending.capacity();
        assert!((STORED_CHUNK..2 * STORED_CHUNK).contains(&full));
        reserve_pending(&mut pending, usize::MAX);
        assert_eq!(pending.capacity(), full);
        assert_eq!(pending.as_slice(), b"held");
    }
}
