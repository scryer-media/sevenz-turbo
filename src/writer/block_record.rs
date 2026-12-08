//! A block coded away from the writer into the caller's own output, and the
//! record that lets the writer take it without the bytes: [`stream_block`],
//! [`BlockRecord`], [`StreamedBlock`] and [`ArchiveWriter::push_streamed_block`].

use super::*;

/// Where the AES IV of a block coded away from a writer comes from, for
/// [`prepare_block_with_iv`] and [`stream_block`].
///
/// Without AES in the block's methods there is no IV and this is not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlockIv {
    /// Drawn from the OS random source, as [`prepare_block`] draws it.
    Random,
    /// Derived from `seed`, exactly as [`ArchiveWriter::set_aes_iv_seed`]
    /// derives a folder's: the first 16 bytes of SHA-256 over the seed, the
    /// folder domain byte (0) and `index` as a little-endian `u64`. `index`
    /// is the position in the archive the block's first entry will have,
    /// counting every entry before it, with or without data; a writer under
    /// the same seed would give that folder the same IV. The salt is not
    /// derived: it is the one in the methods' AES options, as for the writer.
    Seeded {
        /// The archive's IV seed.
        seed: [u8; 32],
        /// The position of the block's first entry in the archive.
        index: u64,
    },
}

impl BlockIv {
    pub(super) fn folder_iv(self) -> FolderIv {
        match self {
            Self::Random => FolderIv::Random,
            Self::Seeded { seed, index } => FolderIv::Seeded {
                seed,
                domain: IV_DOMAIN_FOLDER,
                index,
            },
        }
    }
}

/// What the end header says of one block with a single pack stream: its
/// coders, sizes and checksums, without its bytes.
///
/// [`stream_block`] returns one for the block it coded into the caller's
/// output, and [`ArchiveWriter::checkpoint`] one for each block the writer
/// has recorded. It is plain data, kept by the caller as it likes (every
/// part has an accessor, and [`BlockRecord::new`] takes them back), so a
/// writer can be rebuilt from it after a restart: see
/// [`ArchiveWriter::resume`].
///
/// The coders are the folder's coder list as 7z writes it in the header
/// (`NumCoders`, each coder's flags, method ID and properties, then the bind
/// pairs); they carry no password, only what a reader needs, the AES salt
/// and IV included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRecord {
    coders: Vec<u8>,
    unpack_sizes: Vec<u64>,
    crc: u32,
    packed_len: u64,
    packed_crc: u32,
    sub_stream_sizes: Vec<u64>,
    sub_stream_crcs: Vec<u32>,
    /// Which coder is AES, found once by [`parse_coders`].
    aes_coder: Option<usize>,
    /// The coder whose output no pair binds: its unpack size is the block's.
    out_coder: usize,
}

impl BlockRecord {
    /// A record from its parts, as the accessors return them.
    ///
    /// # Errors
    ///
    /// `invalid_argument` if `coders` is not one linear chain of simple
    /// coders (one input and one output each, so one pack stream) with as
    /// many coders as `unpack_sizes` has entries, if the sub-stream sizes and
    /// CRCs differ in number, or if the sub-stream sizes do not add up to the
    /// block's unpacked size: the unpack size of the coder whose output no
    /// bind pair names. A block with no sub-stream unpacks to nothing.
    pub fn new(
        coders: Vec<u8>,
        unpack_sizes: Vec<u64>,
        crc: u32,
        packed_len: u64,
        packed_crc: u32,
        sub_stream_sizes: Vec<u64>,
        sub_stream_crcs: Vec<u32>,
    ) -> Result<Self> {
        Self::from_parts(
            coders,
            unpack_sizes,
            crc,
            packed_len,
            packed_crc,
            Some((sub_stream_sizes, sub_stream_crcs)),
        )
    }

    /// [`Self::new`], or with no `sub_streams` a block that is one
    /// sub-stream: its size the block's unpacked size, its CRC the block's.
    pub(crate) fn from_parts(
        coders: Vec<u8>,
        unpack_sizes: Vec<u64>,
        crc: u32,
        packed_len: u64,
        packed_crc: u32,
        sub_streams: Option<(Vec<u64>, Vec<u32>)>,
    ) -> Result<Self> {
        let invalid = |what: &str| Error::invalid_argument(format!("BlockRecord: {what}"));
        let (count, aes_coder, out_coder) = parse_coders(&coders)
            .ok_or_else(|| invalid("the coders are not one chain of single-stream coders"))?;
        if count != unpack_sizes.len() {
            return Err(invalid("one unpack size is needed per coder"));
        }
        let (sub_stream_sizes, sub_stream_crcs) =
            sub_streams.unwrap_or_else(|| (vec![unpack_sizes[out_coder]], vec![crc]));
        if sub_stream_sizes.len() != sub_stream_crcs.len() {
            return Err(invalid("each sub-stream has a size and a CRC"));
        }
        let total = sub_stream_sizes
            .iter()
            .try_fold(0u64, |sum, &size| sum.checked_add(size));
        if total != Some(unpack_sizes[out_coder]) {
            return Err(invalid(
                "the sub-stream sizes do not add up to the unpacked size",
            ));
        }
        Ok(Self {
            coders,
            unpack_sizes,
            crc,
            packed_len,
            packed_crc,
            sub_stream_sizes,
            sub_stream_crcs,
            aes_coder,
            out_coder,
        })
    }

    /// The folder's coder list as the header records it.
    pub fn coders(&self) -> &[u8] {
        &self.coders
    }

    /// Each coder's unpacked size, in coder order.
    pub fn unpack_sizes(&self) -> &[u64] {
        &self.unpack_sizes
    }

    /// The block's unpacked size: what its entries hold together.
    pub fn unpack_size(&self) -> u64 {
        self.unpack_sizes[self.out_coder]
    }

    /// The CRC-32 of the block's unpacked bytes.
    pub fn crc(&self) -> u32 {
        self.crc
    }

    /// The length of the block's pack stream.
    pub fn packed_len(&self) -> u64 {
        self.packed_len
    }

    /// The CRC-32 of the block's pack stream.
    pub fn packed_crc(&self) -> u32 {
        self.packed_crc
    }

    /// The unpacked size of each entry with data in the block, in order.
    pub fn sub_stream_sizes(&self) -> &[u64] {
        &self.sub_stream_sizes
    }

    /// The CRC-32 of each entry with data in the block, in order.
    pub fn sub_stream_crcs(&self) -> &[u32] {
        &self.sub_stream_crcs
    }

    /// The unpacked size of the AES coder, when the chain has one: the
    /// length of what it encrypted, before padding to whole 16-byte blocks.
    /// The pack stream of a block whose first coder is AES is that rounded up
    /// to a multiple of 16.
    pub fn aes_unpack_size(&self) -> Option<u64> {
        self.aes_coder.map(|index| self.unpack_sizes[index])
    }
}

/// How many coders a folder's coder list holds, which of them is AES, and
/// which one's output is the folder's own;
/// `None` unless it is exactly one chain of simple coders with nothing after
/// its bind pairs, the folder shape that has one pack stream and one unpack
/// size per coder.
fn parse_coders(mut bytes: &[u8]) -> Option<(usize, Option<usize>, usize)> {
    // More coders than this is no folder this crate writes.
    const MAX_CODERS: u64 = 64;
    let count = read_number(&mut bytes)?;
    if count == 0 || count > MAX_CODERS {
        return None;
    }
    let mut aes = None;
    for index in 0..count as usize {
        let (&flags, rest) = bytes.split_first()?;
        bytes = rest;
        // 0x10: several streams; 0x80: alternative methods (never written).
        if flags & 0x90 != 0 {
            return None;
        }
        let id_len = usize::from(flags & 0x0F);
        let id = bytes.get(..id_len)?;
        if id == EncoderMethod::ID_AES256_SHA256 {
            aes = Some(index);
        }
        bytes = &bytes[id_len..];
        if flags & 0x20 != 0 {
            let len = usize::try_from(read_number(&mut bytes)?).ok()?;
            bytes = bytes.get(len..)?;
        }
    }
    // A chain of n single-stream coders binds n - 1 pairs and leaves one
    // input for the pack stream, which is then implied. Each pair feeds one
    // coder's input from another coder's output; `feeds[c]` is the coder
    // whose output coder `c` reads.
    let count = count as usize;
    let mut feeds = [None::<usize>; MAX_CODERS as usize];
    let mut output_bound = [false; MAX_CODERS as usize];
    for _ in 1..count {
        let input = usize::try_from(read_number(&mut bytes)?).ok()?;
        let output = usize::try_from(read_number(&mut bytes)?).ok()?;
        if input >= count || output >= count || input == output {
            return None;
        }
        // No input is fed twice and no output feeds two inputs.
        if feeds[input].is_some() || std::mem::replace(&mut output_bound[output], true) {
            return None;
        }
        feeds[input] = Some(output);
    }
    if !bytes.is_empty() {
        return None;
    }
    // One coder's output is left unbound: the folder's own. Walking from it
    // through each coder's feed must visit every coder once, or the pairs
    // hold a cycle or leave coders apart.
    let out_coder = (0..count).find(|&coder| !output_bound[coder])?;
    let mut at = out_coder;
    for _ in 1..count {
        at = feeds[at]?;
    }
    feeds[at].is_none().then_some((count, aes, out_coder))
}

/// Reads one 7z variable-length number.
fn read_number(bytes: &mut &[u8]) -> Option<u64> {
    let (&first, rest) = bytes.split_first()?;
    *bytes = rest;
    let mut mask = 0x80u8;
    let mut value = 0u64;
    for i in 0..8 {
        if first & mask == 0 {
            let high = u64::from(first & mask.wrapping_sub(1));
            return Some(value | (high << (8 * i)));
        }
        let (&byte, rest) = bytes.split_first()?;
        *bytes = rest;
        value |= u64::from(byte) << (8 * i);
        mask >>= 1;
    }
    Some(value)
}

/// A block [`stream_block`] coded into the caller's output: its
/// [`BlockRecord`] and its entries, sizes and CRCs filled in. The bytes are
/// wherever the caller's output put them; push this with
/// [`ArchiveWriter::push_streamed_block`] once the archive's output holds them
/// where this block falls in pack order.
#[derive(Debug, Clone)]
pub struct StreamedBlock {
    record: BlockRecord,
    entries: Vec<ArchiveEntry>,
}

impl StreamedBlock {
    /// A block from its record and its entries: one entry with data per
    /// sub-stream, in order, and any number without data among them.
    ///
    /// # Errors
    ///
    /// `invalid_argument` if the entries with data and the record's
    /// sub-streams differ in number, or a directory claims data.
    pub fn new(record: BlockRecord, entries: Vec<ArchiveEntry>) -> Result<Self> {
        if entries
            .iter()
            .any(|entry| entry.is_directory && entry.has_stream)
        {
            return Err(Error::invalid_argument(
                "StreamedBlock: a directory has no data",
            ));
        }
        let streams = entries.iter().filter(|entry| entry.has_stream).count();
        if streams != record.sub_stream_sizes.len() {
            return Err(Error::invalid_argument(format!(
                "StreamedBlock: {streams} entries with data against {} sub-streams",
                record.sub_stream_sizes.len()
            )));
        }
        Ok(Self { record, entries })
    }

    /// What the header says of the block.
    pub fn record(&self) -> &BlockRecord {
        &self.record
    }

    /// The block's entries, in order.
    pub fn entries(&self) -> &[ArchiveEntry] {
        &self.entries
    }

    /// The record and the entries.
    pub fn into_parts(self) -> (BlockRecord, Vec<ArchiveEntry>) {
        (self.record, self.entries)
    }
}

impl<W: Write + Seek> ArchiveWriter<W> {
    /// Records a block [`stream_block`] coded, whose pack stream is already
    /// in the output at the place this push gives it, without writing or
    /// copying a byte of it.
    ///
    /// The block takes the next place in pack order, as a pushed block
    /// would: its pack stream is taken to run from the output's current
    /// position for [`BlockRecord::packed_len`] bytes, and the output is
    /// moved past it, so what is pushed next lands after it. Its entries
    /// follow those already recorded.
    ///
    /// This is how an archive is assembled out of order: code a compressed
    /// block straight into the output file at the offset it will have, write
    /// what comes before it, then push it here when the writer reaches that
    /// offset. Nothing checks that the bytes there are the block's: the
    /// caller placed them.
    ///
    /// # Errors
    ///
    /// A failed seek on the output; the writer is poisoned if the output's
    /// position then disagrees with the records (see [`ArchiveWriter`]).
    pub fn push_streamed_block(&mut self, block: StreamedBlock) -> Result<&mut Self> {
        self.check_ready()?;
        let pushed = self.push_streamed(block);
        self.pushed_self(pushed)
    }

    fn push_streamed(&mut self, block: StreamedBlock) -> Result<()> {
        let len = block.record.packed_len;
        self.add_block_record(&block.record);
        self.files.extend(block.entries);
        let at = self
            .output
            .stream_position()
            .map_err(|e| Error::io_msg(e, "push_streamed_block: position".to_string()))?;
        let end = at.checked_add(len).ok_or_else(|| {
            Error::invalid_argument("push_streamed_block: the block ends past any file")
        })?;
        self.output
            .seek(std::io::SeekFrom::Start(end))
            .map_err(|e| Error::io_msg(e, "push_streamed_block: seek".to_string()))?;
        Ok(())
    }

    /// Takes `record` into the pack and block records: one pack stream, one
    /// block.
    pub(super) fn add_block_record(&mut self, record: &BlockRecord) {
        self.pack_info
            .add_stream(record.packed_len, record.packed_crc);
        self.unpack_info.add_described(
            Arc::from(record.coders.as_slice()),
            record.unpack_sizes.clone(),
            record.crc,
            record.sub_stream_sizes.clone(),
            record.sub_stream_crcs.clone(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn number(value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        write_u64(&mut out, value).unwrap();
        out
    }

    #[test]
    fn bind_pairs_must_form_one_chain() {
        // Three COPY coders: count, then (flags, id) each, then two pairs.
        let coders = |pairs: [u8; 4]| {
            let mut bytes = vec![3, 1, 0, 1, 0, 1, 0];
            bytes.extend(pairs);
            bytes
        };
        // 0 reads 1, 1 reads 2: one chain, and coder 0's output is the folder's.
        assert_eq!(parse_coders(&coders([0, 1, 1, 2])), Some((3, None, 0)));
        // The same pair twice.
        assert_eq!(parse_coders(&coders([1, 0, 1, 0])), None);
        // One output feeding two inputs.
        assert_eq!(parse_coders(&coders([0, 2, 1, 2])), None);
        // A cycle of two, the third coder apart.
        assert_eq!(parse_coders(&coders([0, 1, 1, 0])), None);
        // A coder reading itself.
        assert_eq!(parse_coders(&coders([0, 0, 1, 2])), None);
    }

    #[test]
    fn the_unpacked_size_is_the_unbound_coders() {
        // Two COPY coders, coder 0 reading coder 1: coder 0's output is the
        // block's, though it is not last in coder order.
        let coders = vec![2, 1, 0, 1, 0, 0, 1];
        let record =
            BlockRecord::new(coders.clone(), vec![100, 14], 1, 14, 2, vec![100], vec![1]).unwrap();
        assert_eq!(record.unpack_size(), 100);
        assert!(BlockRecord::new(coders, vec![100, 14], 1, 14, 2, vec![14], vec![1]).is_err());
    }

    #[test]
    fn numbers_read_back_at_every_length() {
        for shift in 0..64 {
            for value in [1u64 << shift, (1u64 << shift) - 1, (1u64 << shift) + 1] {
                let bytes = number(value);
                let mut rest = bytes.as_slice();
                assert_eq!(read_number(&mut rest), Some(value), "{value}");
                assert!(rest.is_empty());
            }
        }
        assert_eq!(read_number(&mut [0x80].as_slice()), None);
    }

    #[test]
    fn written_folders_parse_and_find_their_aes_coder() {
        let copy = vec![EncoderConfiguration::new(EncoderMethod::COPY)];
        assert_eq!(
            parse_coders(&unpack_info::folder_descriptor(&copy)),
            Some((1, None, 0))
        );
        #[cfg(feature = "aes256")]
        {
            let aes = crate::encoder_options::AesEncoderOptions::new(crate::Password::new("pw"));
            let chain = vec![
                EncoderConfiguration::from(aes),
                EncoderConfiguration::new(EncoderMethod::LZMA2),
            ];
            assert_eq!(
                parse_coders(&unpack_info::folder_descriptor(&chain)),
                Some((2, Some(0), 1))
            );
        }
        // Truncated, trailing bytes, a multi-stream coder, no coders.
        let one = unpack_info::folder_descriptor(&copy);
        assert_eq!(parse_coders(&one[..one.len() - 1]), None);
        assert_eq!(parse_coders(&[one.as_slice(), &[0]].concat()), None);
        assert_eq!(parse_coders(&[1, 0x14, 3, 3, 1, 27, 4, 1]), None);
        assert_eq!(parse_coders(&[0]), None);
    }

    #[test]
    fn a_record_refuses_parts_that_do_not_fit() {
        let coders =
            unpack_info::folder_descriptor(&[EncoderConfiguration::new(EncoderMethod::COPY)]);
        let record = |sizes: Vec<u64>, subs: Vec<u64>, crcs: Vec<u32>| {
            BlockRecord::new(coders.clone(), sizes, 1, 10, 2, subs, crcs)
        };
        assert!(record(vec![10], vec![4, 6], vec![1, 2]).is_ok());
        assert!(record(vec![10, 10], vec![10], vec![1]).is_err());
        assert!(record(vec![10], vec![], vec![]).is_err());
        // No sub-stream: a block that unpacks to nothing.
        assert!(record(vec![0], vec![], vec![]).is_ok());
        assert!(record(vec![10], vec![10], vec![1, 2]).is_err());
        assert!(record(vec![10], vec![4, 5], vec![1, 2]).is_err());
        assert!(record(vec![u64::MAX], vec![u64::MAX, 1], vec![1, 2]).is_err());
    }
}
