use std::{fmt::Debug, num::NonZeroU64};

#[cfg(feature = "aes256")]
use crate::Password;
#[cfg(feature = "compress")]
use crate::{EncoderConfiguration, encoder::LzmaSettings};

#[cfg(feature = "compress")]
#[derive(Debug, Clone)]
/// Options for LZMA compression.
pub struct LzmaOptions(pub(crate) LzmaSettings);

#[cfg(feature = "compress")]
impl Default for LzmaOptions {
    fn default() -> Self {
        Self(LzmaSettings::xz(6))
    }
}

#[cfg(feature = "compress")]
impl LzmaOptions {
    /// Creates LZMA options with the specified compression level.
    ///
    /// # Arguments
    /// * `level` - Compression level (0-9, clamped to this range)
    pub fn from_level(level: u32) -> Self {
        Self(LzmaSettings::xz(level))
    }

    /// Sets the dictionary size used when encoding.
    ///
    /// Will be clamped between 4096..=4294967280.
    ///
    /// Encoding returns an invalid-input error for dictionary sizes above 1073741823 bytes
    /// on 64-bit targets or 268435454 bytes on 32-bit targets.
    pub fn set_dictionary_size(&mut self, dict_size: u32) {
        self.0.set_dict_size(dict_size);
    }

    /// Sets the nice length of a match.
    ///
    /// Will be clamped between 8..=273.
    pub fn set_nice_len(&mut self, nice_len: u32) {
        self.0.set_nice_len(nice_len);
    }
}

#[cfg(feature = "compress")]
#[derive(Debug, Clone)]
/// Options for LZMA2 compression. Defaults to the 7-Zip SDK level 5 preset on one thread.
pub struct Lzma2Options {
    pub(crate) settings: LzmaSettings,
    pub(crate) threads: u32,
    /// How much input one independently compressed block covers when
    /// `threads` is above one; `None` is one solid stream.
    pub(crate) chunk_size: Option<NonZeroU64>,
    /// See [`Lzma2Options::set_store_incompressible`].
    pub(crate) store_incompressible: bool,
    /// See [`Lzma2Options::set_memory_limit`]; `u64::MAX` is no limit.
    pub(crate) memory_limit: u64,
}

#[cfg(feature = "compress")]
impl Default for Lzma2Options {
    fn default() -> Self {
        Self::from_level(5)
    }
}

#[cfg(feature = "compress")]
impl Lzma2Options {
    /// Creates LZMA2 options with the specified 7-Zip SDK compression level.
    /// Encoded using a single thread.
    ///
    /// The dictionary is 64 KiB at level 0, 256 KiB at 1, 1 MiB at 2, 4 MiB
    /// at 3, 16 MiB at 4, 32 MiB at 5 and 64 MiB at 6. Levels 7, 8 and 9 take
    /// 128, 256 and 256 MiB on a 64-bit target and 64 MiB on a 32-bit one, as
    /// the SDK does.
    ///
    /// # Arguments
    /// * `level` - Compression level (0-9, clamped to this range)
    pub fn from_level(level: u32) -> Self {
        Self {
            settings: LzmaSettings::sdk(level),
            threads: 1,
            chunk_size: None,
            store_incompressible: false,
            memory_limit: u64::MAX,
        }
    }

    /// Creates LZMA2 options with the specified 7-Zip SDK compression level.
    /// Encoded using a multi-threading. The dictionary is as for
    /// [`Self::from_level`].
    ///
    /// # Arguments
    /// * `level` - Compression level (0-9, clamped to this range)
    /// * `threads` - Count of threads used to compress the data
    /// * `chunk_size` - Size of each independent chunk of uncompressed data.
    ///   The more streams can be created, the more effective is
    ///   the multi threading, but the worse the compression ratio
    ///   will be (value will be clamped to have at least the size of the dictionary).
    pub fn from_level_mt(level: u32, threads: u32, chunk_size: u64) -> Self {
        Self {
            settings: LzmaSettings::sdk(level),
            threads,
            // Zero is "the dictionary's size", as it always was:
            // `block_size` raises anything smaller to the dictionary.
            chunk_size: NonZeroU64::new(chunk_size.max(1)),
            store_incompressible: false,
            memory_limit: u64::MAX,
        }
    }

    /// Uses the xz-style preset table from sevenz-turbo 0.30 on one thread.
    /// Pass level 6 to reproduce the previous default settings.
    pub fn from_xz_level(level: u32) -> Self {
        Self {
            settings: LzmaSettings::xz(level),
            ..Self::from_level(level)
        }
    }

    /// Uses the 0.30 xz-style preset and the block plan of [`Self::from_level_mt`].
    pub fn from_xz_level_mt(level: u32, threads: u32, chunk_size: u64) -> Self {
        Self {
            settings: LzmaSettings::xz(level),
            ..Self::from_level_mt(level, threads, chunk_size)
        }
    }

    /// Sets the dictionary size used when encoding.
    ///
    /// Will be clamped between 4096..=4294967280.
    ///
    /// Encoding returns an invalid-input error for dictionary sizes above 1073741823 bytes
    /// on 64-bit targets or 268435454 bytes on 32-bit targets.
    pub fn set_dictionary_size(&mut self, dict_size: u32) {
        self.settings.set_dict_size(dict_size);
    }

    /// Sets the nice length of a match.
    ///
    /// Will be clamped between 8..=273.
    pub fn set_nice_len(&mut self, nice_len: u32) {
        self.settings.set_nice_len(nice_len);
    }

    /// Whether chunks that follow stored chunks and look as incompressible
    /// are stored without being compressed first. On by default: input that
    /// does not compress is written several times faster, and decodes the
    /// same. 7-Zip tries every chunk, so with this on the packed bytes of
    /// such input are not 7-Zip's, and a chunk that repeats earlier data can
    /// be stored where 7-Zip would have matched it. Turn it off for 7-Zip's
    /// bytes.
    pub fn set_skip_incompressible(&mut self, skip: bool) {
        self.settings.set_skip_incompressible(skip);
    }

    /// Stores a chunk unless compressing it saves more than `per_mille`
    /// thousandths of its size; values over 1000 are taken as 1000. A stored
    /// chunk decodes at the speed of a copy, so data that barely compresses
    /// is read back far faster for a little more archive. Zero, the default,
    /// is 7-Zip's rule.
    pub fn set_min_chunk_saving(&mut self, per_mille: u16) {
        self.settings.set_min_chunk_saving(per_mille);
    }

    /// Whether a file that looks incompressible from its start is stored
    /// whole, as the COPY method stores it, with no encoder built for it. Off
    /// by default. A file that does not look so is coded as with this off.
    ///
    /// It holds for a folder of one file, coded with LZMA2 alone or with
    /// AES-256 after it: from [`stream_block`](crate::stream_block),
    /// [`prepare_block`](crate::prepare_block) and
    /// [`prepare_block_with_iv`](crate::prepare_block_with_iv) given one file
    /// with data, and from the methods of
    /// [`ArchiveWriter`](crate::ArchiveWriter) that make each file a folder:
    /// `push_archive_entry`, `push_archive_entry_send`,
    /// `push_archive_entries_non_solid` and `push_source_path_non_solid`.
    /// Blocks of several files, other chains, and everything pushed with
    /// `push_archive_entries` or `push_archive_entries_send` are coded.
    /// `push_source_path` makes solid blocks, and so stores only a file of
    /// 4 GiB or more, which it gives a folder to itself.
    ///
    /// The choice is made from the file's first 1 MiB, or all of a shorter
    /// one, whatever size its entry declares, before anything of it is written;
    /// the bytes are read once. The file is stored if its byte values are
    /// spread evenly in all but one in sixteen of the sample's 64 KiB chunks,
    /// and no more than about a sixteenth of the sample repeats earlier parts
    /// of it. A file shorter than 64 KiB is always coded.
    ///
    /// What follows the sample is not looked at: a file that starts
    /// incompressible and turns compressible later, or repeats itself further
    /// apart than the sample is long, is stored whole and takes its full size
    /// in the archive. So is one whose byte values are spread evenly although
    /// each depends on those before it, as in some raw audio or tables of
    /// numbers. Leave this off where that matters more than the time.
    ///
    /// The other settings are not checked for a file that is stored. The
    /// sample of one that is coded is held until the encoder has read it.
    pub fn set_store_incompressible(&mut self, store: bool) {
        self.store_incompressible = store;
    }

    /// Bounds what the block threads of a multi-threaded encode take together,
    /// in bytes, by running fewer of them. There is no limit unless this is
    /// called, and `u64::MAX` is none.
    ///
    /// The encoder estimates what one block thread holds: the match finder's
    /// tables and window, the coder's state, a copy of the block being read
    /// and a buffer for its output. It then runs as many of the threads asked
    /// for as fit the limit, **and never fewer than one**.
    /// [`stream_block_at`](crate::stream_block_at) makes no copy of a block,
    /// and is estimated with the finder's window on it instead. A limit below one
    /// thread's estimate is not an error: the encode runs on one block thread
    /// and takes more than the limit. Options with one thread, or one solid
    /// stream, have no block threads to take away and are not affected; a
    /// smaller dictionary or block size is what makes those smaller.
    ///
    /// While two or more block threads are left the packed bytes are those of
    /// an encode without the limit. On one they can differ, and decode to the
    /// same data.
    ///
    /// The limit does not cover what this crate holds beside the encoder: the
    /// input queued for it (two buffers, up to 1 MiB each), packed output on
    /// its way to the archive (up to 4 MiB, or one finished block if that is
    /// larger), finished blocks waiting for an earlier one, and the other
    /// coders of the chain. Nor is it shared: blocks coded side by side each
    /// have a limit of their own, and the folders a non-solid push codes in
    /// parallel, one thread to each, are not held to it. It has no effect on a
    /// build without threads.
    pub fn set_memory_limit(&mut self, bytes: u64) {
        self.memory_limit = bytes;
    }

    /// The block size in force: the chunk size, but never below the
    /// dictionary, so that a block is never smaller than what its coder could
    /// look back over.
    pub(crate) fn block_size(&self) -> Option<u64> {
        self.chunk_size
            .map(|chunk| chunk.get().max(u64::from(self.settings.dict_size())))
    }
}

#[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
#[derive(Debug, Copy, Clone)]
/// Options for BZIP2 compression.
pub struct Bzip2Options {
    pub(crate) level: u32,
    pub(crate) threads: u32,
    pub(crate) block_size: Option<u32>,
    pub(crate) passes: Option<u32>,
}

#[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
impl Bzip2Options {
    /// Creates BZIP2 options with the specified compression level.
    ///
    /// # Arguments
    /// * `level` - Compression level (typically 1-9)
    pub const fn from_level(level: u32) -> Self {
        Self {
            level,
            threads: 1,
            block_size: None,
            passes: None,
        }
    }

    /// Uses up to `threads` block encoders, with output in input order.
    /// Zero requests one thread; the codec supports at most 64. Under
    /// `bzip2-permissive` the encoder is single-threaded and ignores this.
    pub const fn from_level_mt(level: u32, threads: u32) -> Self {
        Self {
            threads,
            ..Self::from_level(level)
        }
    }

    /// Sets the BZip2 block size in bytes, rounded down to a 100,000-byte
    /// step and clamped to 100,000 through 900,000. The default follows 7-Zip's
    /// level mapping: 100k/300k/500k/700k/900k at levels 1/2/3/4/5 and above.
    pub fn set_block_size(&mut self, bytes: u32) {
        self.block_size = Some(bytes);
    }

    /// Sets recursive block optimization passes, clamped to 1 through 10.
    /// The default is one at levels 0–6, two at 7–8, and seven at 9. Under
    /// `bzip2-permissive` libbzip2 has no such passes and ignores this.
    pub fn set_passes(&mut self, passes: u32) {
        self.passes = Some(passes);
    }

    /// The block size in units of 100,000 bytes, 1 through 9: the one set,
    /// rounded down and clamped as `set_block_size` says, or else 7-Zip's
    /// level mapping. libbzip2 takes the block size in this form.
    #[cfg(any(test, all(feature = "bzip2-permissive", not(feature = "bzip2"))))]
    pub(crate) fn block_size_100k(&self) -> u32 {
        match self.block_size {
            Some(bytes) => (bytes / 100_000).clamp(1, 9),
            None => match self.level {
                0 | 1 => 1,
                2 => 3,
                3 => 5,
                4 => 7,
                _ => 9,
            },
        }
    }
}

#[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
impl Default for Bzip2Options {
    /// Level 9 (900,000-byte blocks) with one optimization pass.
    fn default() -> Self {
        Self {
            passes: Some(1),
            ..Self::from_level(9)
        }
    }
}

#[cfg(any(feature = "brotli", feature = "mbrotli", feature = "lz4"))]
const MINIMAL_SKIPPABLE_FRAME_SIZE: u32 = 64 * 1024;
#[cfg(any(feature = "brotli", feature = "mbrotli"))]
const DEFAULT_SKIPPABLE_FRAME_SIZE: u32 = 128 * 1024;

#[cfg(any(feature = "brotli", feature = "mbrotli"))]
#[derive(Debug, Copy, Clone)]
/// Options for Brotli compression.
pub struct BrotliOptions {
    pub(crate) quality: u32,
    pub(crate) window: u32,
    pub(crate) skippable_frame_size: u32,
}

#[cfg(any(feature = "brotli", feature = "mbrotli"))]
impl BrotliOptions {
    /// Creates Brotli options with the specified quality and window size.
    ///
    /// # Arguments
    /// * `quality` - Compression quality (0-11, clamped to this range)
    /// * `window` - Window size (10-24, clamped to this range)
    pub const fn from_quality_window(quality: u32, window: u32) -> Self {
        let quality = if quality > 11 { 11 } else { quality };
        let window = if window > 24 { 24 } else { window };
        Self {
            quality,
            window,
            skippable_frame_size: DEFAULT_SKIPPABLE_FRAME_SIZE,
        }
    }

    /// Set's the skippable frame size. The size is defined as the size of uncompressed data a frame
    /// contains. A value of 0 deactivates skippable frames and uses the native brotli bitstream.
    /// If a value is set, then a similar skippable frame format used by LZ4 and ZSTD is used.
    ///
    /// Af value between 1..=64KiB will be set to 64KiB.
    ///
    /// This was first implemented by zstdmt. The default value is 128 KiB.
    pub fn with_skippable_frame_size(mut self, skippable_frame_size: u32) -> Self {
        if skippable_frame_size == 0 {
            self.skippable_frame_size = 0;
        } else {
            self.skippable_frame_size =
                u32::max(skippable_frame_size, MINIMAL_SKIPPABLE_FRAME_SIZE);
        }

        self
    }
}

#[cfg(any(feature = "brotli", feature = "mbrotli"))]
impl Default for BrotliOptions {
    fn default() -> Self {
        Self {
            quality: 11,
            window: 22,
            skippable_frame_size: DEFAULT_SKIPPABLE_FRAME_SIZE,
        }
    }
}

#[cfg(feature = "compress")]
#[derive(Debug, Copy, Clone)]
/// Options for Delta filter compression.
pub struct DeltaOptions(pub(crate) u32);

#[cfg(feature = "compress")]
impl DeltaOptions {
    /// Creates Delta options with the specified distance.
    ///
    /// # Arguments
    /// * `distance` - Delta distance (1-256, clamped to this range, 0 becomes 1)
    pub const fn from_distance(distance: u32) -> Self {
        let distance = if distance == 0 {
            1
        } else if distance > 256 {
            256
        } else {
            distance
        };
        Self(distance)
    }
}

#[cfg(feature = "compress")]
impl Default for DeltaOptions {
    fn default() -> Self {
        Self(1)
    }
}

#[cfg(feature = "deflate")]
#[derive(Debug, Copy, Clone)]
/// Options for Deflate compression.
pub struct DeflateOptions(pub(crate) u32);

#[cfg(feature = "deflate")]
impl DeflateOptions {
    /// Creates Deflate options with the specified compression level.
    ///
    /// # Arguments
    /// * `level` - Compression level (0-9, clamped to this range)
    pub const fn from_level(level: u32) -> Self {
        let level = if level > 9 { 9 } else { level };
        Self(level)
    }
}

#[cfg(feature = "deflate")]
impl Default for DeflateOptions {
    fn default() -> Self {
        Self(6)
    }
}

#[cfg(feature = "lz4")]
#[derive(Debug, Copy, Clone, Default)]
/// Options for LZ4 compression.
pub struct Lz4Options {
    pub(crate) skippable_frame_size: u32,
}

#[cfg(feature = "lz4")]
impl Lz4Options {
    /// Set's the skippable frame size. The size is defined as the size of uncompressed data a frame
    /// contains. A value of 0 deactivates skippable frames and uses the native LZ4 bitstream.
    /// If a value is set, then the similar skippable frame format is used.
    ///
    /// Af value between 1..=64KiB will be set to 64KiB.
    ///
    /// This was first implemented by zstdmt.
    ///
    /// Defaults to not use the skippable frame format at all, since LZ4 is extremely fast and will
    /// most likely saturate IO even on a single thread.
    pub fn with_skippable_frame_size(mut self, skippable_frame_size: u32) -> Self {
        if skippable_frame_size == 0 {
            self.skippable_frame_size = 0;
        } else {
            self.skippable_frame_size =
                u32::max(skippable_frame_size, MINIMAL_SKIPPABLE_FRAME_SIZE);
        }

        self
    }
}

#[cfg(feature = "ppmd")]
#[derive(Debug, Copy, Clone)]
/// Options for PPMD compression.
pub struct PpmdOptions {
    pub(crate) order: u32,
    pub(crate) memory_size: u32,
}

#[cfg(feature = "ppmd")]
impl PpmdOptions {
    /// Creates PPMD options with the specified compression level.
    ///
    /// # Arguments
    /// * `level` - Compression level (0-9, clamped to this range)
    pub const fn from_level(level: u32) -> Self {
        const ORDERS: [u32; 10] = [3, 4, 4, 5, 5, 6, 8, 16, 24, 32];

        let level = if level > 9 { 9 } else { level };
        let order = ORDERS[level as usize];
        let memory_size = 1 << (level + 19);

        Self { order, memory_size }
    }

    /// Creates PPMD options with specific order and memory size parameters.
    ///
    /// # Arguments
    /// * `order` - Model order (clamped to valid PPMD range)
    /// * `memory_size` - Memory size in bytes (clamped to valid PPMD range)
    pub const fn from_order_memory_size(order: u32, memory_size: u32) -> Self {
        let params = ppmd_turbo::Params::clamped(order, memory_size);
        Self {
            order: params.order(),
            memory_size: params.mem_size(),
        }
    }
}

#[cfg(feature = "ppmd")]
impl Default for PpmdOptions {
    fn default() -> Self {
        Self::from_level(6)
    }
}

#[cfg(any(feature = "zstd", feature = "mzstd"))]
#[derive(Debug, Copy, Clone)]
/// Options for Zstandard compression.
pub struct ZstandardOptions(pub(crate) u32);

#[cfg(any(feature = "zstd", feature = "mzstd"))]
impl ZstandardOptions {
    /// Creates Zstandard options with the specified compression level.
    ///
    /// # Arguments
    /// * `level` - Compression level (typically 1-22)
    pub const fn from_level(level: u32) -> Self {
        let level = if level > 22 { 22 } else { level };
        Self(level)
    }
}

#[cfg(any(feature = "zstd", feature = "mzstd"))]
impl Default for ZstandardOptions {
    fn default() -> Self {
        Self(3)
    }
}

#[cfg(feature = "aes256")]
#[derive(Debug, Clone)]
/// Options for AES256 encryption.
pub struct AesEncoderOptions {
    /// Password for encryption.
    pub password: Password,
    /// Initialization vector for encryption.
    pub iv: [u8; 16],
    /// Salt for key derivation.
    pub salt: [u8; 16],
    /// The key-derivation work factor: the key is `2^num_cycles_power`
    /// SHA-256 rounds over the salt and password. Defaults to
    /// [`Self::DEFAULT_NUM_CYCLES_POWER`]; see [`Self::with_num_cycles_power`].
    pub num_cycles_power: u8,
}

#[cfg(feature = "aes256")]
impl AesEncoderOptions {
    /// The default key-derivation work factor, 19 (`2^19` SHA-256 rounds):
    /// 7-Zip's `kNumCyclesPower`, what every archive 7-Zip writes uses.
    ///
    /// The key is derived once per archive, not per folder, so this is a
    /// one-off cost of a fraction of a second when an archive is written, and
    /// the same again for whoever opens it. It is the price a password
    /// guesser pays per guess too, which is what it is for.
    pub const DEFAULT_NUM_CYCLES_POWER: u8 = 19;

    /// Creates new AES encoder options with the specified password.
    ///
    /// Generates random IV and salt values automatically, and derives the key
    /// with [`Self::DEFAULT_NUM_CYCLES_POWER`] rounds.
    ///
    /// # Arguments
    /// * `password` - Password for encryption
    pub fn new(password: Password) -> Self {
        let mut iv = [0; 16];
        getrandom::fill(&mut iv).expect("Can't generate IV");

        let mut salt = [0; 16];
        getrandom::fill(&mut salt).expect("Can't generate salt");

        Self {
            password,
            iv,
            salt,
            num_cycles_power: Self::DEFAULT_NUM_CYCLES_POWER,
        }
    }

    /// Sets the key-derivation work factor to `2^power` SHA-256 rounds.
    ///
    /// Each step down halves what one password guess costs an attacker, so
    /// lowering it trades the archive's resistance to guessing for a faster
    /// first read; below the default it is a deliberate choice. Readers
    /// (this crate's default `ArchiveLimits`, and 7-Zip) refuse a power above
    /// 24, and so does the encoder. 63 is not a work factor: the format
    /// reads it as "the key is the salt and password themselves, unhashed".
    ///
    /// The format has six bits for the value. Anything above 24 other than
    /// 63 is refused when the archive is written, with
    /// [`Limit::AesCyclesPower`](crate::Limit::AesCyclesPower); a value over
    /// 63 is never cut down to the six bits it would leave.
    pub fn with_num_cycles_power(mut self, power: u8) -> Self {
        self.num_cycles_power = power;
        self
    }

    /// What the format reads as "no derivation": see
    /// [`Self::with_num_cycles_power`].
    #[cfg(feature = "compress")]
    const RAW_KEY_POWER: u8 = 0x3F;

    /// The work factor, refused when the coder properties cannot say it.
    ///
    /// They hold its low six bits, so a larger value written as it stands
    /// would be another work factor altogether: 64 would be written as zero,
    /// one round, and 127 as 63, no derivation at all. The field is public,
    /// so this is checked where the value is used and not where it is set.
    #[cfg(feature = "compress")]
    pub(crate) fn checked_num_cycles_power(&self) -> Result<u8, crate::Error> {
        let power = self.num_cycles_power;
        let max = crate::encryption::MAX_AES_CYCLES_POWER;
        if power > max && power != Self::RAW_KEY_POWER {
            return Err(crate::Error::limit(
                crate::Limit::AesCyclesPower,
                u64::from(max),
                u64::from(power),
            ));
        }
        Ok(power)
    }

    pub(crate) fn properties(&self) -> [u8; 34] {
        let mut props = [0u8; 34];
        self.write_properties(&mut props);
        props
    }

    #[inline]
    pub(crate) fn write_properties(&self, props: &mut [u8]) {
        assert!(props.len() >= 34);
        props[0] = (self.num_cycles_power & 0x3F) | 0xC0;
        props[1] = 0xFF;
        props[2..18].copy_from_slice(&self.salt);
        props[18..34].copy_from_slice(&self.iv);
    }
}

/// Encoder-specific options for various compression and encryption methods.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum EncoderOptions {
    #[cfg(feature = "compress")]
    /// Delta filter options.
    Delta(DeltaOptions),
    #[cfg(feature = "compress")]
    /// LZMA compression options.
    Lzma(LzmaOptions),
    #[cfg(feature = "compress")]
    /// LZMA2 compression options.
    Lzma2(Lzma2Options),
    #[cfg(any(feature = "brotli", feature = "mbrotli"))]
    /// Brotli compression options.
    Brotli(BrotliOptions),
    #[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
    /// BZIP2 compression options.
    Bzip2(Bzip2Options),
    #[cfg(feature = "deflate")]
    /// Deflate compression options.
    Deflate(DeflateOptions),
    #[cfg(feature = "lz4")]
    /// LZ4 compression options.
    Lz4(Lz4Options),
    #[cfg(feature = "ppmd")]
    /// PPMD compression options.
    Ppmd(PpmdOptions),
    #[cfg(any(feature = "zstd", feature = "mzstd"))]
    /// Zstandard compression options.
    Zstd(ZstandardOptions),
    #[cfg(feature = "aes256")]
    /// AES256 encryption options.
    Aes(AesEncoderOptions),
}

#[cfg(feature = "aes256")]
impl From<AesEncoderOptions> for EncoderOptions {
    fn from(value: AesEncoderOptions) -> Self {
        Self::Aes(value)
    }
}

#[cfg(all(feature = "aes256", feature = "compress"))]
impl From<AesEncoderOptions> for EncoderConfiguration {
    fn from(value: AesEncoderOptions) -> Self {
        Self::new(crate::EncoderMethod::AES256_SHA256).with_options(EncoderOptions::Aes(value))
    }
}

#[cfg(feature = "compress")]
impl From<DeltaOptions> for EncoderConfiguration {
    fn from(options: DeltaOptions) -> Self {
        Self::new(crate::EncoderMethod::DELTA_FILTER).with_options(EncoderOptions::Delta(options))
    }
}

#[cfg(feature = "compress")]
impl From<LzmaOptions> for EncoderConfiguration {
    fn from(options: LzmaOptions) -> Self {
        Self::new(crate::EncoderMethod::LZMA).with_options(EncoderOptions::Lzma(options))
    }
}

#[cfg(feature = "compress")]
impl From<Lzma2Options> for EncoderConfiguration {
    fn from(options: Lzma2Options) -> Self {
        Self::new(crate::EncoderMethod::LZMA2).with_options(EncoderOptions::Lzma2(options))
    }
}

#[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
impl From<Bzip2Options> for EncoderConfiguration {
    fn from(options: Bzip2Options) -> Self {
        Self::new(crate::EncoderMethod::BZIP2).with_options(EncoderOptions::Bzip2(options))
    }
}

#[cfg(any(feature = "brotli", feature = "mbrotli"))]
impl From<BrotliOptions> for EncoderConfiguration {
    fn from(options: BrotliOptions) -> Self {
        Self::new(crate::EncoderMethod::BROTLI).with_options(EncoderOptions::Brotli(options))
    }
}

#[cfg(feature = "deflate")]
impl From<DeflateOptions> for EncoderConfiguration {
    fn from(options: DeflateOptions) -> Self {
        Self::new(crate::EncoderMethod::DEFLATE).with_options(EncoderOptions::Deflate(options))
    }
}

#[cfg(feature = "lz4")]
impl From<Lz4Options> for EncoderConfiguration {
    fn from(options: Lz4Options) -> Self {
        Self::new(crate::EncoderMethod::LZ4).with_options(EncoderOptions::Lz4(options))
    }
}

#[cfg(feature = "ppmd")]
impl From<PpmdOptions> for EncoderConfiguration {
    fn from(options: PpmdOptions) -> Self {
        Self::new(crate::EncoderMethod::PPMD).with_options(EncoderOptions::Ppmd(options))
    }
}

#[cfg(any(feature = "zstd", feature = "mzstd"))]
impl From<ZstandardOptions> for EncoderConfiguration {
    fn from(options: ZstandardOptions) -> Self {
        Self::new(crate::EncoderMethod::ZSTD).with_options(EncoderOptions::Zstd(options))
    }
}

#[cfg(feature = "compress")]
impl From<DeltaOptions> for EncoderOptions {
    fn from(o: DeltaOptions) -> Self {
        Self::Delta(o)
    }
}

#[cfg(feature = "compress")]
impl From<Lzma2Options> for EncoderOptions {
    fn from(o: Lzma2Options) -> Self {
        Self::Lzma2(o)
    }
}

#[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
impl From<Bzip2Options> for EncoderOptions {
    fn from(o: Bzip2Options) -> Self {
        Self::Bzip2(o)
    }
}

#[cfg(any(feature = "brotli", feature = "mbrotli"))]
impl From<BrotliOptions> for EncoderOptions {
    fn from(o: BrotliOptions) -> Self {
        Self::Brotli(o)
    }
}

#[cfg(feature = "deflate")]
impl From<DeflateOptions> for EncoderOptions {
    fn from(o: DeflateOptions) -> Self {
        Self::Deflate(o)
    }
}

#[cfg(feature = "lz4")]
impl From<Lz4Options> for EncoderOptions {
    fn from(o: Lz4Options) -> Self {
        Self::Lz4(o)
    }
}

#[cfg(feature = "ppmd")]
impl From<PpmdOptions> for EncoderOptions {
    fn from(o: PpmdOptions) -> Self {
        Self::Ppmd(o)
    }
}

#[cfg(any(feature = "zstd", feature = "mzstd"))]
impl From<ZstandardOptions> for EncoderOptions {
    fn from(o: ZstandardOptions) -> Self {
        Self::Zstd(o)
    }
}

impl EncoderOptions {
    /// Gets the LZMA & LZMA2 dictionary size for this encoder option.
    ///
    /// Returns the dictionary size if this is an LZMA & LZMA2 option, or a default value otherwise.
    pub fn get_lzma_dict_size(&self) -> u32 {
        match self {
            #[cfg(feature = "compress")]
            EncoderOptions::Lzma(o) => o.0.dict_size(),
            #[cfg(feature = "compress")]
            EncoderOptions::Lzma2(o) => o.settings.dict_size(),
            // Every other codec. A wildcard rather than one arm per feature:
            // with no codec feature on, the enum has no variants at all, and
            // this arm is what keeps that build's `match` well formed. No
            // lint fires on it in any feature set, so it needs no `allow`.
            _ => 0,
        }
    }
}

impl EncoderConfiguration {
    /// This coder told that its input is `size` bytes; `None` when the coder
    /// is not LZMA or LZMA2, which have no use for it.
    ///
    /// 7-Zip does the same per folder through `reduceSize`: a dictionary
    /// larger than the data costs its whole match-finder allocation and hash
    /// initialisation and can never be reached into, so a small folder is
    /// coded, and its coder record written, with a dictionary its own size.
    /// A folder that fits one LZMA2 block is coded on one thread rather than
    /// through the block-parallel coder, which would start a thread pool and
    /// buffer the whole block to code it in the same single block. An input
    /// at least the dictionary's size keeps the configured dictionary, and so
    /// codes to the same bytes as without the size. An unset option is the
    /// default the coder would have been built with.
    pub(crate) fn sized_for(&self, size: u64) -> Option<EncoderConfiguration> {
        let settings = match (self.method.id(), &self.options) {
            (crate::EncoderMethod::ID_LZMA, Some(EncoderOptions::Lzma(o))) => o.0,
            (crate::EncoderMethod::ID_LZMA, _) => LzmaOptions::default().0,
            (crate::EncoderMethod::ID_LZMA2, Some(EncoderOptions::Lzma2(o))) => o.settings,
            (crate::EncoderMethod::ID_LZMA2, _) => Lzma2Options::default().settings,
            _ => return None,
        };
        let mut settings = settings;
        settings.set_input_size(size);
        let options = match (self.method.id(), &self.options) {
            (crate::EncoderMethod::ID_LZMA, _) => EncoderOptions::Lzma(LzmaOptions(settings)),
            (_, Some(EncoderOptions::Lzma2(o))) => EncoderOptions::Lzma2(Lzma2Options {
                settings,
                ..o.clone()
            }),
            _ => EncoderOptions::Lzma2(Lzma2Options {
                settings,
                ..Lzma2Options::default()
            }),
        };
        Some(EncoderConfiguration {
            method: self.method,
            options: Some(options),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EncoderMethod;

    fn dict(config: &EncoderConfiguration) -> u32 {
        config
            .options
            .as_ref()
            .expect("options")
            .get_lzma_dict_size()
    }

    #[test]
    fn a_folder_smaller_than_the_dictionary_gets_one_its_size() {
        let config: EncoderConfiguration = Lzma2Options::from_level(5).into();
        let sized = config.sized_for(100_000).expect("shrunk");
        assert_eq!(dict(&sized), 100_000);
        assert_eq!(sized.method, EncoderMethod::LZMA2);
    }

    #[test]
    fn the_dictionary_never_drops_below_4_kib() {
        let config: EncoderConfiguration = LzmaOptions::from_level(9).into();
        for size in [0, 1, 4095, 4096] {
            let sized = config.sized_for(size).expect("shrunk");
            assert_eq!(dict(&sized), 4096, "size {size}");
            assert_eq!(sized.method, EncoderMethod::LZMA);
        }
    }

    #[test]
    fn a_folder_no_smaller_than_the_dictionary_keeps_it() {
        let mut options = Lzma2Options::from_level(5);
        options.set_dictionary_size(1 << 16);
        let config: EncoderConfiguration = options.into();
        for size in [1 << 16, (1 << 16) + 1, u64::MAX] {
            let sized = config.sized_for(size).expect("LZMA2");
            assert_eq!(dict(&sized), 1 << 16, "size {size}");
        }
        assert_eq!(
            dict(&config.sized_for((1 << 16) - 1).unwrap()),
            (1 << 16) - 1
        );
    }

    #[test]
    fn an_unset_option_is_shrunk_from_the_default() {
        for method in [EncoderMethod::LZMA, EncoderMethod::LZMA2] {
            let sized = EncoderConfiguration::new(method)
                .sized_for(5000)
                .expect("shrunk");
            assert_eq!(dict(&sized), 5000);
        }
    }

    #[test]
    fn lzma2_threads_and_chunk_survive_the_shrink() {
        let config: EncoderConfiguration = Lzma2Options::from_level_mt(5, 4, 1 << 22).into();
        let sized = config.sized_for(1 << 20).expect("shrunk");
        match sized.options {
            Some(EncoderOptions::Lzma2(o)) => {
                assert_eq!(o.threads, 4);
                assert_eq!(o.chunk_size.map(NonZeroU64::get), Some(1 << 22));
                assert_eq!(o.settings.dict_size(), 1 << 20);
            }
            other => panic!("not LZMA2 options: {other:?}"),
        }
    }

    #[test]
    fn other_coders_are_left_alone() {
        assert!(
            EncoderConfiguration::new(EncoderMethod::COPY)
                .sized_for(1)
                .is_none()
        );
        let delta: EncoderConfiguration = DeltaOptions::from_distance(4).into();
        assert!(delta.sized_for(1).is_none());
    }

    #[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
    #[test]
    fn bzip2_block_size_follows_the_7zip_level_mapping() {
        let size = |level: u32| Bzip2Options::from_level(level).block_size_100k();
        assert_eq!([0, 1, 2, 3, 4, 5, 9].map(size), [1, 1, 3, 5, 7, 9, 9]);
        let mut options = Bzip2Options::from_level(1);
        for (bytes, expected) in [(0, 1), (199_999, 1), (450_000, 4), (2_000_000, 9)] {
            options.set_block_size(bytes);
            assert_eq!(options.block_size_100k(), expected, "{bytes}");
        }
    }

    #[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
    #[test]
    fn bzip2_defaults_to_level_9_with_one_pass() {
        let options = Bzip2Options::default();
        assert_eq!(
            (options.level, options.passes, options.threads),
            (9, Some(1), 1)
        );
    }
}
