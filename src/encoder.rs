use std::{cell::RefCell, io::Write, rc::Rc};

use crate::codec::lzma_turbo::writer::{
    self, AtError, Coder, LzmaTurboWriter, PullCoder, SideCoder,
};

use crate::codec::filter::{
    bcj::{BcjFilter, BcjWriter},
    bcj2::{Bcj2Finished, Bcj2Writer},
    delta::{Delta, DeltaWriter},
    pull::{FilterReader, InputFilter},
};

#[cfg(any(feature = "brotli", feature = "mbrotli"))]
use crate::codec::brotli::BrotliEncoder;
#[cfg(feature = "lz4")]
use crate::codec::lz4::Lz4Encoder;
#[cfg(any(feature = "brotli", feature = "mbrotli"))]
use crate::encoder_options::BrotliOptions;
#[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
use crate::encoder_options::Bzip2Options;
#[cfg(feature = "deflate")]
use crate::encoder_options::DeflateOptions;
#[cfg(feature = "lz4")]
use crate::encoder_options::Lz4Options;
#[cfg(feature = "ppmd")]
use crate::encoder_options::PpmdOptions;
#[cfg(any(feature = "zstd", feature = "mzstd"))]
use crate::encoder_options::ZstandardOptions;
#[cfg(feature = "aes256")]
use crate::encryption::Aes256Sha256Encoder;
use crate::{
    Error,
    archive::{EncoderConfiguration, EncoderMethod},
    encoder_options::{DeltaOptions, EncoderOptions, Lzma2Options, LzmaOptions},
    writer::CountingWriter,
};

/// A BCJ2 coder in a chain: its main stream goes on down the chain, and its
/// call and jump streams into coders of their own.
pub(crate) type Bcj2ChainWriter<W> = Bcj2Writer<CountingWriter<W>, Box<dyn Write>>;

#[cfg(feature = "bzip2")]
type Bzip2Writer<W> = bzip2_turbo::Encoder<W>;
// `not(bzip2)`: with both on, only the exclusivity error is reported.
#[cfg(all(feature = "bzip2-permissive", not(feature = "bzip2")))]
type Bzip2Writer<W> = libbzip2::write::BzEncoder<W>;

// One of these is built per coder in a chain and boxed there as a
// `dyn Write`; its variants range from a counting writer to a brotli state
// of several KiB, and the difference costs nothing.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Encoder<W: Write> {
    Copy(CountingWriter<W>),
    Bcj(Option<BcjWriter<CountingWriter<W>>>),
    Bcj2(Option<Box<Bcj2ChainWriter<W>>>, Bcj2Side),
    Delta(DeltaWriter<CountingWriter<W>>),
    // LZMA and LZMA2 are `lzma-turbo`'s encoders, one front for both.
    Lzma(Option<LzmaTurboWriter<CountingWriter<W>>>),
    Lzma2(Option<LzmaTurboWriter<CountingWriter<W>>>),
    #[cfg(feature = "ppmd")]
    Ppmd(Option<Box<ppmd_turbo::io::SevenZWriter<CountingWriter<W>>>>),
    #[cfg(any(feature = "brotli", feature = "mbrotli"))]
    Brotli(Option<BrotliEncoder<CountingWriter<W>>>),
    #[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
    Bzip2(Option<Bzip2Writer<CountingWriter<W>>>),
    #[cfg(feature = "deflate")]
    Deflate(Option<flate2::write::DeflateEncoder<CountingWriter<W>>>),
    #[cfg(feature = "lz4")]
    Lz4(Option<Lz4Encoder<CountingWriter<W>>>),
    #[cfg(any(feature = "zstd", feature = "mzstd"))]
    Zstd(Option<crate::codec::zstandard::Encoder<CountingWriter<W>>>),
    #[cfg(feature = "aes256")]
    Aes(Aes256Sha256Encoder<CountingWriter<W>>),
}

impl<W: Write> Encoder<W> {
    /// The coder itself, if it reads its input out of buffers lent to it: see
    /// [`LzmaTurboWriter::lend`].
    pub(crate) fn lending(&mut self) -> Option<&mut LzmaTurboWriter<CountingWriter<W>>> {
        match self {
            Encoder::Lzma(Some(w)) | Encoder::Lzma2(Some(w)) if w.lends() => Some(w),
            _ => None,
        }
    }
}

impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        // Some encoder need to finish the encoding process. Because of lifetime limitations on
        // dynamic dispatch, we need to implement an implicit contract, where empty writes with
        // "&[]" trigger the call to "finish()". We need to also make sure to propagate the empty
        // write into the inner writer, so that the whole chain of encoders can properly finish
        // their data stream. Not a great way to do it, but I couldn't get a proper dynamic
        // dispatch based approach to work.
        match self {
            Encoder::Copy(w) => w.write(buf),
            Encoder::Delta(w) => w.write(buf),
            Encoder::Bcj(w) => match buf.is_empty() {
                true => {
                    let writer = w.take().unwrap();
                    let mut inner = writer.finish()?;
                    inner.write(buf)?;
                    Ok(0)
                }
                false => w.as_mut().unwrap().write(buf),
            },
            Encoder::Bcj2(w, side) => match buf.is_empty() {
                true => {
                    let writer = w.take().unwrap();
                    let Bcj2Finished {
                        mut main,
                        mut call,
                        mut jump,
                        rc,
                        call_len,
                        jump_len,
                    } = writer.finish()?;
                    // Finish the call and jump coders, whose output lands in
                    // the buffers `side` shares with them, before the main
                    // chain: the archive writer appends these streams after
                    // the main one, once the chain has unwound.
                    call.write(&[])?;
                    jump.write(&[])?;
                    drop((call, jump));
                    *side.tail.borrow_mut() = Some(Bcj2Tail {
                        rc,
                        call: side.call.take(),
                        jump: side.jump.take(),
                        call_size: call_len,
                        jump_size: jump_len,
                    });
                    main.write(buf)?;
                    Ok(0)
                }
                false => w.as_mut().unwrap().write(buf),
            },
            Encoder::Lzma(w) => match buf.is_empty() {
                true => {
                    let writer = w.take().unwrap();
                    let mut inner = writer.finish()?;
                    inner.write(buf)?;
                    Ok(0)
                }
                false => w.as_mut().unwrap().write(buf),
            },
            Encoder::Lzma2(w) => match buf.is_empty() {
                true => {
                    let writer = w.take().unwrap();
                    let mut inner = writer.finish()?;
                    inner.write(buf)?;
                    Ok(0)
                }
                false => w.as_mut().unwrap().write(buf),
            },
            #[cfg(feature = "ppmd")]
            Encoder::Ppmd(w) => match buf.is_empty() {
                true => {
                    // 7-Zip writes no end marker in a `.7z`; the writer's
                    // finish is the coder's flush, written once.
                    let mut writer = w.take().unwrap();
                    writer.finish()?;
                    let mut inner = writer.into_inner();
                    inner.write(buf)?;
                    Ok(0)
                }
                false => w.as_mut().unwrap().write(buf),
            },
            #[cfg(any(feature = "brotli", feature = "mbrotli"))]
            Encoder::Brotli(w) if buf.is_empty() => w.take().unwrap().finish()?.write(buf),
            #[cfg(any(feature = "brotli", feature = "mbrotli"))]
            Encoder::Brotli(w) => w.as_mut().unwrap().write(buf),
            #[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
            Encoder::Bzip2(w) => match buf.is_empty() {
                true => {
                    let writer = w.take().unwrap();
                    let mut inner = writer.finish()?;
                    inner.write(buf)?;
                    Ok(0)
                }
                false => w.as_mut().unwrap().write(buf),
            },
            #[cfg(feature = "deflate")]
            Encoder::Deflate(w) => match buf.is_empty() {
                true => {
                    let writer = w.take().unwrap();
                    let mut inner = writer.finish()?;
                    inner.write(buf)?;
                    Ok(0)
                }
                false => w.as_mut().unwrap().write(buf),
            },
            #[cfg(feature = "lz4")]
            Encoder::Lz4(w) => match buf.is_empty() {
                true => {
                    let writer = w.take().unwrap();
                    let mut inner = writer.finish()?;
                    inner.write(buf)?;
                    Ok(0)
                }
                false => w.as_mut().unwrap().write(buf),
            },
            #[cfg(any(feature = "zstd", feature = "mzstd"))]
            Encoder::Zstd(w) => match buf.is_empty() {
                true => {
                    let writer = w.take().unwrap();
                    let mut inner = writer.finish()?;
                    inner.write(buf)?;
                    Ok(0)
                }
                false => w.as_mut().unwrap().write(buf),
            },
            #[cfg(feature = "aes256")]
            Encoder::Aes(w) => w.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Encoder::Copy(w) => w.flush(),
            Encoder::Bcj(w) => w.as_mut().unwrap().flush(),
            Encoder::Bcj2(w, _) => w.as_mut().unwrap().flush(),
            Encoder::Delta(w) => w.flush(),
            Encoder::Lzma(w) => w.as_mut().unwrap().flush(),
            Encoder::Lzma2(w) => w.as_mut().unwrap().flush(),
            #[cfg(any(feature = "brotli", feature = "mbrotli"))]
            Encoder::Brotli(w) => w.as_mut().unwrap().flush(),
            // Only passes down to the sink: the writer's flush never ends the
            // range coder, so the stream's tail is written once, by finish,
            // and `7zz t` accepts it.
            #[cfg(feature = "ppmd")]
            Encoder::Ppmd(w) => w.as_mut().unwrap().flush(),
            #[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
            Encoder::Bzip2(w) => w.as_mut().unwrap().flush(),
            #[cfg(feature = "deflate")]
            Encoder::Deflate(w) => w.as_mut().unwrap().flush(),
            #[cfg(feature = "lz4")]
            Encoder::Lz4(w) => w.as_mut().unwrap().flush(),
            #[cfg(any(feature = "zstd", feature = "mzstd"))]
            Encoder::Zstd(w) => w.as_mut().unwrap().flush(),
            #[cfg(feature = "aes256")]
            Encoder::Aes(w) => w.flush(),
        }
    }
}

/// A byte buffer that outlives the writer it is handed to: the call and jump
/// coders of a BCJ2 block write into one each, and the block's tail is taken
/// out of them once those coders are finished.
#[derive(Clone, Default)]
pub(crate) struct SharedBuf(Rc<RefCell<Vec<u8>>>);

impl SharedBuf {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.0.borrow_mut())
    }
}

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What a BCJ2 block produces besides its main stream, available once the
/// coder chain has been finished.
#[derive(Debug, Default)]
pub(crate) struct Bcj2Tail {
    /// The range-coded stream, which 7-Zip stores without a coder.
    pub(crate) rc: Vec<u8>,
    /// The call stream, LZMA-coded.
    pub(crate) call: Vec<u8>,
    /// The jump stream, LZMA-coded.
    pub(crate) jump: Vec<u8>,
    /// The call stream's size before its coder.
    pub(crate) call_size: u64,
    /// The jump stream's size before its coder.
    pub(crate) jump_size: u64,
}

/// Where a BCJ2 coder leaves its [`Bcj2Tail`] when it is finished.
pub(crate) type Bcj2Slot = Rc<RefCell<Option<Bcj2Tail>>>;

/// The handles a BCJ2 coder in the chain keeps on the buffers its call and
/// jump coders write into, and on the slot its tail goes to.
pub(crate) struct Bcj2Side {
    call: SharedBuf,
    jump: SharedBuf,
    tail: Bcj2Slot,
}

/// The dictionary 7-Zip gives the call and jump streams' LZMA coders.
///
/// `AddBcj2Methods` in 7-Zip's `CPP/7zip/Archive/7z/7zUpdate.cpp` sets
/// `kDictionarySize = 1 << 20`, `kNumFastBytes = 128`, `kNumThreads = 1`,
/// `kLitPosBits = 2` and `kLitContextBits = 0` (pb stays at its 2): the two
/// streams are four-byte big-endian addresses, which a byte of literal
/// context does not predict and their position in the word does.
pub(crate) const BCJ2_SIDE_DICT_SIZE: u32 = 1 << 20;
const BCJ2_SIDE_FAST_BYTES: u32 = 128;
const BCJ2_SIDE_LC: u8 = 0;
const BCJ2_SIDE_LP: u8 = 2;
const BCJ2_SIDE_PB: u8 = 2;

/// The LZMA property bytes of the call and jump coders: `(pb * 5 + lp) * 9 +
/// lc`, then the dictionary.
pub(crate) fn bcj2_side_properties() -> [u8; 5] {
    let mut props = [0u8; 5];
    props[0] = (BCJ2_SIDE_PB * 5 + BCJ2_SIDE_LP) * 9 + BCJ2_SIDE_LC;
    props[1..].copy_from_slice(&BCJ2_SIDE_DICT_SIZE.to_le_bytes());
    props
}

/// Where the LZMA coders of a BCJ2 chain's call and jump streams run.
///
/// The streams are the same bytes either way: the choice is only whether the
/// two coders overlap the main stream's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bcj2Sides {
    /// Each on a thread of its own, beside the main stream's coder: what a
    /// folder coded by itself does.
    Threads,
    /// On the thread that writes into the chain. For folders coded several at
    /// once on a thread budget, where two more threads to a folder would be
    /// threads nobody asked for.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    Inline,
}

/// An LZMA coder for a BCJ2 call or jump stream, writing into `sink`.
fn bcj2_side_encoder(sink: SharedBuf, sides: Bcj2Sides) -> Result<Box<dyn Write>, Error> {
    let input = CountingWriter::new(sink);
    let lz = {
        // 7-Zip's side coders run its default level (5, the binary-tree
        // match finder) with the settings above.
        let coder = SideCoder {
            level: 5,
            dict_size: BCJ2_SIDE_DICT_SIZE,
            fast_bytes: BCJ2_SIDE_FAST_BYTES,
            lc: BCJ2_SIDE_LC,
            lp: BCJ2_SIDE_LP,
            pb: BCJ2_SIDE_PB,
        };
        match sides {
            Bcj2Sides::Threads => coder.writer(input)?,
            Bcj2Sides::Inline => coder.inline_writer(input)?,
        }
    };
    Ok(Box::new(Encoder::Lzma(Some(lz))))
}

/// A BCJ2 coder whose main stream goes on to `main`, with the call and jump
/// streams' LZMA coders built here, to run where `sides` says. The returned
/// slot is filled when the coder is finished.
pub(crate) fn add_bcj2_encoder<W: Write>(
    main: CountingWriter<W>,
    sides: Bcj2Sides,
) -> Result<(Encoder<W>, Bcj2Slot), Error> {
    let call = SharedBuf::default();
    let jump = SharedBuf::default();
    let tail = Bcj2Slot::default();
    let writer = Bcj2Writer::new(
        main,
        bcj2_side_encoder(call.clone(), sides)?,
        bcj2_side_encoder(jump.clone(), sides)?,
    );
    let side = Bcj2Side {
        call,
        jump,
        tail: Rc::clone(&tail),
    };
    Ok((Encoder::Bcj2(Some(Box::new(writer)), side), tail))
}

fn validate_lzma_dictionary_size(dict_size: u32) -> Result<(), Error> {
    // Keep the binary tree's two indices per dictionary position within i32,
    // and its Vec<i32> allocation within the platform's isize::MAX bytes.
    // This also leaves room for the encoder's lookahead and reserve buffers.
    let max_dict_size = ((1u64 << 30) - 1).min(isize::MAX as u64 / 8 - 1);
    if !(u64::from(LzmaSettings::DICT_SIZE_MIN)..=max_dict_size).contains(&u64::from(dict_size)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("unsupported LZMA dictionary size: {dict_size} (maximum {max_dict_size})"),
        )
        .into());
    }
    Ok(())
}

/// The LZMA2 property byte for `dict_size`: the smallest of the table's 41
/// dictionaries that is at least as large.
///
/// The encoder's window is exactly `dict_size`, so the byte must never name a
/// smaller dictionary, or a decoder allocates less than a match can reach
/// back over. A size that is not a power of two or three times one is rounded
/// up, as `Lzma2Enc_WriteProperties` does.
fn lzma2_property_for(dict_size: u32) -> u8 {
    (0..=40u8)
        .find(|&prop| {
            crate::codec::lzma_turbo::lzma2_dictionary_size(&[prop]).is_ok_and(|d| d >= dict_size)
        })
        .unwrap_or(40)
}

/// The folder planner and the coder both resolve presets through the SDK.
#[derive(Debug, Copy, Clone)]
pub(crate) struct LzmaSettings {
    props: lzma_turbo::LzmaEncProps,
    input_size: Option<u64>,
}

impl LzmaSettings {
    pub(crate) const DICT_SIZE_MIN: u32 = 4096;

    pub(crate) fn sdk(level: u32) -> Self {
        let level = level.min(9);
        Self {
            props: lzma_turbo::LzmaEncProps::new()
                .with_level(level)
                .with_flat_chunk_skip(true),
            input_size: None,
        }
    }

    pub(crate) fn xz(level: u32) -> Self {
        let level = level.min(9);
        let mut props = lzma_turbo::LzmaEncProps::xz_preset(level, false).expect("clamped preset");
        if level >= 4 {
            // 0.30 derives BT search depth from the final nice length, including overrides.
            props = props.with_match_cycles(0);
        }
        Self {
            props: props.with_flat_chunk_skip(true),
            input_size: None,
        }
    }

    pub(crate) fn set_dict_size(&mut self, bytes: u32) {
        self.props = self
            .props
            .with_dict_size(bytes.clamp(Self::DICT_SIZE_MIN, 4_294_967_280));
    }

    /// LZMA2 only; LZMA has no stored chunks and ignores both.
    pub(crate) fn set_skip_incompressible(&mut self, skip: bool) {
        self.props = self.props.with_flat_chunk_skip(skip);
    }

    pub(crate) fn set_min_chunk_saving(&mut self, per_mille: u16) {
        self.props = self.props.with_min_chunk_saving(per_mille);
    }

    pub(crate) fn set_nice_len(&mut self, bytes: u32) {
        self.props = self.props.with_fast_bytes(bytes.clamp(8, 273));
    }

    pub(crate) fn dict_size(&self) -> u32 {
        turbo_props(self, 1).dict_size()
    }

    pub(crate) fn set_input_size(&mut self, size: u64) {
        self.input_size = Some(size);
    }

    pub(crate) fn match_finder_threads(&self, threads: u32) -> u32 {
        if threads > 1 && self.props.normalized().bt_mode != 0 {
            2
        } else {
            1
        }
    }

    pub(crate) const fn props_byte() -> u8 {
        // The public options use lc=3, lp=0, pb=2 throughout.
        (2 * 5) * 9 + 3
    }
}

fn turbo_props(settings: &LzmaSettings, threads: u32) -> lzma_turbo::LzmaEncProps {
    let mut props = settings
        .props
        .with_num_threads(settings.match_finder_threads(threads));
    // C: `props.reduceSize`. Only where it shrinks the dictionary, so an
    // input at least the dictionary's size is coded exactly as before.
    //
    // Raised to `LzmaEncProps_Normalize`'s floor, below which it shrinks
    // nothing further: the coder is the same, and so are the settings, which
    // is what lets one kept coder serve every folder under the floor (see
    // `FolderCoder`). The size is read nowhere else on this path.
    if let Some(size) = settings.input_size
        && size < u64::from(settings.props.dict_size())
    {
        props = props.with_reduce_size(size.max(REDUCE_SIZE_FLOOR));
    }
    props
}

/// C: `kReduceMin` in `LzmaEncProps_Normalize`: a dictionary is never shrunk
/// below 4 KiB to fit the input.
const REDUCE_SIZE_FLOOR: u64 = 1 << 12;

/// A folder's data-facing LZMA or LZMA2 encoder, retaining its window,
/// tables and state between streams. `plan` accepts a local input;
/// `plan_send` additionally permits scoped finder and block workers.
/// Output and the rest of the coder chain stay on the caller. Each worker
/// reads directly into its owned input window.
/// Reconfiguration keeps reusable allocations; a failed stream is discarded.
#[derive(Default)]
pub(crate) struct FolderCoder {
    pull: PullCoder,
}

/// A coder [`FolderCoder::plan`] accepted, ready for [`FolderCoder::encode`].
pub(crate) struct PulledCoder {
    props: lzma_turbo::LzmaEncProps,
    coder: Coder,
    data_limit: Option<u64>,
    /// The filter the input goes through as the coder reads it.
    filter: Option<EncoderConfiguration>,
}

impl PulledCoder {
    /// Whether the coder reads its input through a filter, which is then the
    /// chain's last method and the coder the one before it.
    pub(crate) fn filters(&self) -> bool {
        self.filter.is_some()
    }

    /// The folder's exact length, when it is known as a fact and not as a
    /// declaration: the encoder's window is then no longer than the folder,
    /// which is the same bytes out (see [`PullCoder::set_data_limit`]).
    pub(crate) fn with_data_limit(mut self, limit: Option<u64>) -> Self {
        self.data_limit = limit;
        self
    }
}

// C++: CHandler::SetHeaderMethod. Header compression has its own settings;
// it must not inherit the data coder's larger dictionary or BT4 hash tables.
//
// The SDK also sets the header's fast bytes (nice_len) to 273. That is not
// copied: the header is serialised on the calling thread after every folder
// is done, so its encode is serial at every thread count, and a header is
// thousands of near-identical member records, on which a BT2 walk to 273
// bytes (and its depth of 16 + 273/2) runs long. Measured on an M-series
// Mac, level 5 non-solid encodes of 2 KiB members, header encode time and
// archive size against 273:
//
//   members  level default (32)        273
//   2048     5.0 ms, +227 B (0.008%)   36 ms
//   8192     37 ms, +15,308 B (0.13%)  224 ms
//
// Fast bytes 64 took 86 ms at 8192 members (+11 KB) and 128 took 145 ms
// (the same size as 273); 273 with the depth cut to 8 kept the size within
// 0.003% but still took ~1.8x the default's time. All were rejected for the
// default. 0.27.0, which coded the header as a default LZMA folder, wrote
// 12,033,743 B at 8192 members against the default's 12,040,977 B here.
// Archives of up to 32 such members are the same bytes either way.
pub(crate) fn header_coder(size: u64) -> (EncoderConfiguration, PulledCoder) {
    let mut options = LzmaOptions::from_level(5);
    options.set_dictionary_size(1 << 20);
    options.0.set_input_size(size);
    let props = turbo_props(&options.0, 1).with_match_finder(lzma_turbo::MatchFinderKind::Bt2);
    (
        options.into(),
        PulledCoder {
            props,
            coder: Coder::Lzma,
            data_limit: None,
            filter: None,
        },
    )
}

/// The end of a chain the data meets, if it is LZMA or LZMA2, alone or behind
/// one branch converter or delta filter.
pub(crate) struct DataEnd<'a> {
    /// The methods after the coder.
    pub(crate) rest: &'a [EncoderConfiguration],
    pub(crate) coder: &'a EncoderConfiguration,
    filter: Option<&'a EncoderConfiguration>,
}

impl<'a> DataEnd<'a> {
    pub(crate) fn of(methods: &'a [EncoderConfiguration]) -> Option<Self> {
        let (last, before) = methods.split_last()?;
        let (rest, coder, filter) = match before.split_last() {
            Some((coder, rest)) if input_filter(last).is_some() => (rest, coder, Some(last)),
            _ => (before, last, None),
        };
        matches!(
            coder.method.id(),
            EncoderMethod::ID_LZMA | EncoderMethod::ID_LZMA2
        )
        .then_some(Self {
            rest,
            coder,
            filter,
        })
    }

    /// A new filter, if the data meets one before the coder.
    pub(crate) fn input_filter(&self) -> Option<InputFilter> {
        self.filter.and_then(input_filter)
    }
}

/// The filter `mc` is, as [`add_encoder`] sets it up, for a coder that reads
/// its input through it; `None` if `mc` is no filter of one stream.
fn input_filter(mc: &EncoderConfiguration) -> Option<InputFilter> {
    Some(InputFilter::Bcj(match mc.method.id() {
        EncoderMethod::ID_BCJ_X86 => BcjFilter::new_x86(0, true),
        EncoderMethod::ID_BCJ_ARM => BcjFilter::new_arm(0, true),
        EncoderMethod::ID_BCJ_ARM_THUMB => BcjFilter::new_arm_thumb(0, true),
        EncoderMethod::ID_BCJ_ARM64 => BcjFilter::new_arm64(0, true),
        EncoderMethod::ID_BCJ_IA64 => BcjFilter::new_ia64(0, true),
        EncoderMethod::ID_BCJ_SPARC => BcjFilter::new_sparc(0, true),
        EncoderMethod::ID_BCJ_PPC => BcjFilter::new_power_pc(0, true),
        EncoderMethod::ID_BCJ_RISCV => BcjFilter::new_riscv(0, true),
        EncoderMethod::ID_DELTA => {
            let options = match mc.options {
                Some(EncoderOptions::Delta(options)) => options,
                _ => DeltaOptions::default(),
            };
            return Some(InputFilter::Delta(Box::new(Delta::new(options.0 as usize))));
        }
        _ => return None,
    }))
}

impl FolderCoder {
    /// The coder [`FolderCoder::encode`] would run for the end of `methods`
    /// the data meets (see [`DataEnd`]), if that is LZMA or LZMA2 on one
    /// thread: one block thread and no match-finder thread.
    ///
    /// # Errors
    ///
    /// A dictionary size the encoder refuses, as [`add_encoder`] refuses it.
    pub(crate) fn plan(methods: &[EncoderConfiguration]) -> Result<Option<PulledCoder>, Error> {
        Self::plan_input(methods, false)
    }

    pub(crate) fn plan_send(
        methods: &[EncoderConfiguration],
    ) -> Result<Option<PulledCoder>, Error> {
        Self::plan_input(methods, true)
    }

    fn plan_input(
        methods: &[EncoderConfiguration],
        send: bool,
    ) -> Result<Option<PulledCoder>, Error> {
        let Some(DataEnd {
            coder: mc, filter, ..
        }) = DataEnd::of(methods)
        else {
            return Ok(None);
        };
        let (props, coder) = match (mc.method.id(), &mc.options) {
            (EncoderMethod::ID_LZMA, options) => {
                let options = match options {
                    Some(EncoderOptions::Lzma(options)) => options.clone(),
                    _ => LzmaOptions::default(),
                };
                validate_lzma_dictionary_size(options.0.dict_size())?;
                (turbo_props(&options.0, 1), Coder::Lzma)
            }
            (EncoderMethod::ID_LZMA2, options) => lzma2_coder(options.as_ref())?,
            _ => return Ok(None),
        };
        // `drives_send` already includes every plan `drives` accepts, except
        // on wasm and under `sevenz_turbo_unthreaded`, where it accepts none
        // (there is no block thread to hand a `Send` source to). The `||` is
        // what keeps the one-thread plan on this thread on those targets.
        let drives = if send {
            PullCoder::drives_send(&props, coder) || PullCoder::drives(&props, coder)
        } else {
            PullCoder::drives(&props, coder)
        };
        Ok(drives.then_some(PulledCoder {
            props,
            coder,
            data_limit: None,
            filter: filter.cloned(),
        }))
    }

    /// Codes everything `input` yields, through the coder's filter if it has
    /// one, with `coder` into `out`, on this thread.
    ///
    /// # Errors
    ///
    /// What `input` or `out` returned, or the encoder's own failure.
    pub(crate) fn encode(
        &mut self,
        coder: &PulledCoder,
        input: &mut dyn std::io::Read,
        out: &mut dyn Write,
    ) -> std::io::Result<()> {
        if let Some(limit) = coder.data_limit {
            self.pull.set_data_limit(limit);
        }
        let mut filtered;
        let input: &mut dyn std::io::Read = match coder.filter.as_ref().and_then(input_filter) {
            Some(filter) => {
                filtered = FilterReader::new(input, filter);
                &mut filtered
            }
            None => input,
        };
        self.pull.encode(&coder.props, coder.coder, input, out)
    }

    pub(crate) fn encode_send(
        &mut self,
        coder: &PulledCoder,
        input: &mut (dyn std::io::Read + Send),
        out: &mut dyn Write,
    ) -> std::io::Result<()> {
        if let Some(limit) = coder.data_limit {
            self.pull.set_data_limit(limit);
        }
        let mut filtered;
        let input: &mut (dyn std::io::Read + Send) =
            match coder.filter.as_ref().and_then(input_filter) {
                Some(filter) => {
                    filtered = FilterReader::new(input, filter);
                    &mut filtered
                }
                None => input,
            };
        if PullCoder::drives_send(&coder.props, coder.coder) {
            self.pull.encode_send(&coder.props, coder.coder, input, out)
        } else {
            self.pull.encode(&coder.props, coder.coder, input, out)
        }
    }
}

/// The settings an LZMA2 coder configured with `options` runs with.
///
/// # Errors
///
/// A dictionary size the encoder refuses.
fn lzma2_coder(
    options: Option<&EncoderOptions>,
) -> Result<(lzma_turbo::LzmaEncProps, Coder), Error> {
    let options = match options {
        Some(EncoderOptions::Lzma2(options)) => options.clone(),
        _ => Lzma2Options::default(),
    };
    validate_lzma_dictionary_size(options.settings.dict_size())?;
    let (block_size, threads) = lzma2_block_plan(&options);
    Ok((
        turbo_props(&options.settings, options.threads),
        Coder::Lzma2 {
            block_size,
            threads,
            memory_limit: options.memory_limit,
        },
    ))
}

/// Why [`encode_lzma2_at`] stopped.
pub(crate) enum EncodeAtError {
    /// A setting was refused before anything was read.
    Setting(Error),
    Read(std::io::Error),
    Write(std::io::Error),
    Codec(std::io::Error),
}

/// Whether the LZMA2 coder `mc` is estimated to take more memory coding a
/// block by position than from a stream.
pub(crate) fn lzma2_at_takes_more(mc: &EncoderConfiguration) -> Result<bool, Error> {
    debug_assert_eq!(mc.method.id(), EncoderMethod::ID_LZMA2);
    let (props, coder) = lzma2_coder(mc.options.as_ref())?;
    writer::at_takes_more(&props, coder).map_err(|error| Error::from(std::io::Error::from(error)))
}

/// Codes the first `len` bytes of `source` into `out` with the LZMA2 coder
/// `mc`, each block thread reading its own block.
///
/// # Errors
///
/// See [`EncodeAtError`].
pub(crate) fn encode_lzma2_at(
    mc: &EncoderConfiguration,
    source: &dyn crate::ReadAt,
    len: u64,
    out: &mut (dyn Write + Send),
) -> Result<(), EncodeAtError> {
    debug_assert_eq!(mc.method.id(), EncoderMethod::ID_LZMA2);
    let (props, coder) = lzma2_coder(mc.options.as_ref()).map_err(EncodeAtError::Setting)?;
    writer::encode_at(&props, coder, source, len, out).map_err(|error| match error {
        AtError::Read(e) => EncodeAtError::Read(e),
        AtError::Write(e) => EncodeAtError::Write(e),
        AtError::Codec(e) => EncodeAtError::Codec(e),
    })
}

/// Whether the folder these options were sized for is known to fit one LZMA2
/// block.
///
/// Such a folder is that block on one thread: the same bytes the block-parallel coder would produce, without starting its
/// pool and buffering the block per folder.
fn lzma2_fits_one_block(options: &Lzma2Options) -> bool {
    options.block_size().is_some_and(|block_size| {
        options
            .settings
            .input_size
            .is_some_and(|size| size <= block_size)
    })
}

/// The block size and block-thread count `lzma-turbo`'s LZMA2 coder runs with.
///
/// One thread is the solid stream; block threads need a block size, and a
/// chunk size without threads changes nothing. A folder that fits one block
/// (see [`lzma2_fits_one_block`]) runs on one thread.
///
/// Each block thread's coder runs its match finder on a thread of its own
/// when `LzmaSettings::match_finder_threads` says two, so the thread count
/// is divided by that, as `Lzma2EncProps_Normalize` divides
/// `numTotalThreads` by `numThreads`: block threads times match-finder
/// threads stays within the caller's count.
fn lzma2_block_plan(options: &Lzma2Options) -> (u64, usize) {
    match (options.threads, options.block_size()) {
        (0 | 1, _) | (_, None) => (lzma_turbo::BLOCK_SIZE_SOLID, 1),
        (_, Some(block_size)) if lzma2_fits_one_block(options) => (block_size, 1),
        (threads, Some(block_size)) => {
            let per_block = options.settings.match_finder_threads(threads);
            let mut blocks = u64::from((threads / per_block).max(1));
            if let Some(size) = options.settings.input_size {
                // C: Lzma2Enc_Encode2 reduces block threads to the input's
                // block count. Keep the hash-size hint unchanged: only the
                // number of workers changes, not how each block is coded.
                blocks = blocks.min(size.div_ceil(block_size).max(1));
            }
            (block_size, blocks as usize)
        }
    }
}

/// The coder's thread reservation: a block-parallel LZMA2 coder's block
/// threads, every other LZMA/LZMA2 coder's one, or BZip2's total block budget.
/// BZip2 includes the caller, conservatively counting it again if another
/// compressor shares that thread. Other coders run on the writing thread.
fn coder_threads(mc: &EncoderConfiguration) -> u32 {
    match (mc.method.id(), &mc.options) {
        #[cfg(feature = "bzip2")]
        (EncoderMethod::ID_BZIP2, Some(EncoderOptions::Bzip2(options))) => {
            if cfg!(target_arch = "wasm32") || options.threads <= 1 {
                0
            } else {
                options.threads.min(64)
            }
        }
        (EncoderMethod::ID_LZMA2, Some(EncoderOptions::Lzma2(options))) => {
            lzma2_block_plan(options).1 as u32
        }
        (EncoderMethod::ID_LZMA | EncoderMethod::ID_LZMA2, _) => 1,
        _ => 0,
    }
}

/// Whether `method` compresses, where a filter or the cipher only transforms
/// what passes through it.
fn compresses(method: EncoderMethod) -> bool {
    matches!(
        method.id(),
        EncoderMethod::ID_LZMA
            | EncoderMethod::ID_LZMA2
            | EncoderMethod::ID_PPMD
            | EncoderMethod::ID_BZIP2
            | EncoderMethod::ID_DEFLATE
            | EncoderMethod::ID_BROTLI
            | EncoderMethod::ID_ZSTD
            | EncoderMethod::ID_LZ4
    )
}

/// The threads coding one folder with `methods` keeps busy. `methods` are the
/// folder's, already sized for it.
///
/// The coders of a chain run at once, so the threads they run on add up (see
/// [`coder_threads`]). Every other coder runs on the thread writing into the
/// chain, which is the one thread a chain with no such coder keeps busy.
///
/// Beside such a coder that thread is counted only where a compressor codes
/// on it. A second compressor is at work while the coders' threads are: eight
/// folders of PPMd or BZip2 with LZMA2 measured at up to 12.7 cores. A filter
/// or the cipher is not counted: the thread passes the coders' bytes through
/// it and waits for them, and eight folders of LZMA2 measured at 7.7 to 7.9
/// cores with AES-256 over it and 7.7 to 8.0 without.
///
/// BCJ2's call and jump coders are not counted here: a caller that counts its
/// folders against a thread budget builds the chain with
/// [`Bcj2Sides::Inline`], which starts no thread for them.
pub(crate) fn folder_threads(methods: &[EncoderConfiguration]) -> u32 {
    let own = methods
        .iter()
        .map(coder_threads)
        .fold(0, u32::saturating_add);
    if own == 0 {
        return 1;
    }
    let writing_thread_compresses = methods
        .iter()
        .any(|mc| coder_threads(mc) == 0 && compresses(mc.method));
    own.saturating_add(u32::from(writing_thread_compresses))
}

/// `methods` for a folder coded on one worker of a parallel non-solid write:
/// every LZMA2 coder on one thread.
///
/// The workers are the thread budget, and such a folder already keeps busy
/// the threads [`folder_threads`] counts for it; left at more than one, a
/// coder would still start a match-finder thread of its own and double the
/// threads in use.
pub(crate) fn one_thread_each(methods: &[EncoderConfiguration]) -> Vec<EncoderConfiguration> {
    methods
        .iter()
        .map(|mc| match &mc.options {
            Some(EncoderOptions::Lzma2(options)) if options.threads > 1 => EncoderConfiguration {
                method: mc.method,
                options: Some(EncoderOptions::Lzma2(Lzma2Options {
                    threads: 1,
                    ..options.clone()
                })),
            },
            #[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
            Some(EncoderOptions::Bzip2(options)) if options.threads > 1 => EncoderConfiguration {
                method: mc.method,
                options: Some(EncoderOptions::Bzip2(Bzip2Options {
                    threads: 1,
                    ..*options
                })),
            },
            _ => mc.clone(),
        })
        .collect()
}

pub(crate) fn add_encoder<W: Write>(
    input: CountingWriter<W>,
    method_config: &EncoderConfiguration,
) -> Result<Encoder<W>, Error> {
    let method = method_config.method;

    match method.id() {
        EncoderMethod::ID_COPY => Ok(Encoder::Copy(input)),
        EncoderMethod::ID_DELTA => {
            let options = match method_config.options {
                Some(EncoderOptions::Delta(options)) => options,
                _ => DeltaOptions::default(),
            };
            let dw = DeltaWriter::new(input, options.0 as usize);
            Ok(Encoder::Delta(dw))
        }
        EncoderMethod::ID_BCJ_X86 => Ok(Encoder::Bcj(Some(BcjWriter::new_x86(input, 0)))),
        EncoderMethod::ID_BCJ_ARM => Ok(Encoder::Bcj(Some(BcjWriter::new_arm(input, 0)))),
        EncoderMethod::ID_BCJ_ARM_THUMB => {
            Ok(Encoder::Bcj(Some(BcjWriter::new_arm_thumb(input, 0))))
        }
        EncoderMethod::ID_BCJ_ARM64 => Ok(Encoder::Bcj(Some(BcjWriter::new_arm64(input, 0)))),
        EncoderMethod::ID_BCJ_IA64 => Ok(Encoder::Bcj(Some(BcjWriter::new_ia64(input, 0)))),
        EncoderMethod::ID_BCJ_SPARC => Ok(Encoder::Bcj(Some(BcjWriter::new_sparc(input, 0)))),
        EncoderMethod::ID_BCJ_PPC => Ok(Encoder::Bcj(Some(BcjWriter::new_ppc(input, 0)))),
        EncoderMethod::ID_BCJ_RISCV => Ok(Encoder::Bcj(Some(BcjWriter::new_riscv(input, 0)))),
        EncoderMethod::ID_LZMA => {
            let options = match &method_config.options {
                Some(EncoderOptions::Lzma(options)) => options.clone(),
                _ => LzmaOptions::default(),
            };
            validate_lzma_dictionary_size(options.0.dict_size())?;
            let lz = LzmaTurboWriter::new(input, &turbo_props(&options.0, 1), Coder::Lzma)?;
            Ok(Encoder::Lzma(Some(lz)))
        }
        EncoderMethod::ID_LZMA2 => {
            let lzma2_options = match &method_config.options {
                Some(EncoderOptions::Lzma2(options)) => options.clone(),
                _ => Lzma2Options::default(),
            };

            validate_lzma_dictionary_size(lzma2_options.settings.dict_size())?;
            let encoder = {
                let (block_size, threads) = lzma2_block_plan(&lzma2_options);
                Encoder::Lzma2(Some(LzmaTurboWriter::new(
                    input,
                    &turbo_props(&lzma2_options.settings, lzma2_options.threads),
                    Coder::Lzma2 {
                        block_size,
                        threads,
                        memory_limit: lzma2_options.memory_limit,
                    },
                )?))
            };

            Ok(encoder)
        }
        #[cfg(feature = "ppmd")]
        EncoderMethod::ID_PPMD => {
            let options = match method_config.options {
                Some(EncoderOptions::Ppmd(options)) => options,
                _ => PpmdOptions::default(),
            };

            // The options are clamped into range when built, so these are the
            // parameters the coder's properties record.
            let params = ppmd_turbo::Params::clamped(options.order, options.memory_size);
            let ppmd_encoder = ppmd_turbo::io::SevenZWriter::new(input, params)
                .map_err(|err| Error::from(std::io::Error::from(err)))?;

            Ok(Encoder::Ppmd(Some(Box::new(ppmd_encoder))))
        }
        #[cfg(any(feature = "brotli", feature = "mbrotli"))]
        EncoderMethod::ID_BROTLI => {
            let options = match method_config.options {
                Some(EncoderOptions::Brotli(options)) => options,
                _ => BrotliOptions::default(),
            };

            let brotli_encoder = BrotliEncoder::new(
                input,
                options.quality,
                options.window,
                options.skippable_frame_size as usize,
            )?;

            Ok(Encoder::Brotli(Some(brotli_encoder)))
        }
        #[cfg(feature = "bzip2")]
        EncoderMethod::ID_BZIP2 => {
            let options = match method_config.options {
                Some(EncoderOptions::Bzip2(options)) => options,
                _ => Bzip2Options::default(),
            };

            let bzip2_encoder = bzip2_turbo::Encoder::new(
                input,
                bzip2_turbo::EncoderOptions {
                    level: options.level,
                    threads: options.threads as usize,
                    block_size: options.block_size,
                    passes: options.passes,
                },
            );

            Ok(Encoder::Bzip2(Some(bzip2_encoder)))
        }
        #[cfg(all(feature = "bzip2-permissive", not(feature = "bzip2")))]
        EncoderMethod::ID_BZIP2 => {
            let options = match method_config.options {
                Some(EncoderOptions::Bzip2(options)) => options,
                _ => Bzip2Options::default(),
            };
            let compression = libbzip2::Compression::new(options.block_size_100k());
            Ok(Encoder::Bzip2(Some(libbzip2::write::BzEncoder::new(
                input,
                compression,
            ))))
        }
        #[cfg(feature = "deflate")]
        EncoderMethod::ID_DEFLATE => {
            let options = match method_config.options {
                Some(EncoderOptions::Deflate(options)) => options,
                _ => DeflateOptions::default(),
            };

            let deflate_encoder =
                flate2::write::DeflateEncoder::new(input, flate2::Compression::new(options.0));
            Ok(Encoder::Deflate(Some(deflate_encoder)))
        }
        #[cfg(feature = "lz4")]
        EncoderMethod::ID_LZ4 => {
            let options = match method_config.options.as_ref() {
                Some(EncoderOptions::Lz4(options)) => *options,
                _ => Lz4Options::default(),
            };

            let lz4_encoder = Lz4Encoder::new(input, options.skippable_frame_size as usize)?;

            Ok(Encoder::Lz4(Some(lz4_encoder)))
        }
        #[cfg(any(feature = "zstd", feature = "mzstd"))]
        EncoderMethod::ID_ZSTD => {
            let options = match method_config.options.as_ref() {
                Some(EncoderOptions::Zstd(options)) => *options,
                _ => ZstandardOptions::default(),
            };

            let zstd_encoder = crate::codec::zstandard::encoder(input, options.0 as i32)?;

            Ok(Encoder::Zstd(Some(zstd_encoder)))
        }
        #[cfg(feature = "aes256")]
        EncoderMethod::ID_AES256_SHA256 => {
            let options = match method_config.options.as_ref() {
                Some(EncoderOptions::Aes(p)) => p,
                _ => return Err(Error::PasswordRequired),
            };
            Ok(Encoder::Aes(Aes256Sha256Encoder::new(input, options)?))
        }
        _ => Err(Error::UnsupportedCompressionMethod(
            method.name().to_string(),
        )),
    }
}

/// The Zstandard version written into an `mzstd` coder's properties.
///
/// `mzstd` exposes no version of its own. Its encoder ports zstd 1.6.0, and
/// its stated contract is byte identity with that release, which is also the
/// C library the `zstd` provider bundles (`zstd` 0.14.5 and later) and writes
/// through `zstd_safe::VERSION_MAJOR` and `VERSION_MINOR`.
#[cfg(all(feature = "mzstd", not(feature = "zstd")))]
const MZSTD_CODER_VERSION: (u32, u32) = (1, 6);

pub(crate) fn get_options_as_properties<'a>(
    method: EncoderMethod,
    options: Option<&EncoderOptions>,
    out: &'a mut [u8],
) -> &'a [u8] {
    match method.id() {
        EncoderMethod::ID_DELTA => {
            let options = match options {
                Some(EncoderOptions::Delta(options)) => *options,
                _ => DeltaOptions::default(),
            };

            out[0] = options.0.saturating_sub(1) as u8;
            &out[0..1]
        }
        EncoderMethod::ID_LZMA2 => {
            let options = match options {
                Some(EncoderOptions::Lzma2(options)) => options,
                _ => &Lzma2Options::default(),
            };
            out[0] = lzma2_property_for(options.settings.dict_size());
            &out[0..1]
        }
        EncoderMethod::ID_LZMA => {
            let options = match options {
                Some(EncoderOptions::Lzma(options)) => options,
                _ => &LzmaOptions::default(),
            };
            let dict_size = options.0.dict_size();
            out[0] = LzmaSettings::props_byte();
            out[1..5].copy_from_slice(dict_size.to_le_bytes().as_ref());
            &out[0..5]
        }
        #[cfg(feature = "ppmd")]
        EncoderMethod::ID_PPMD => {
            let options = match options {
                Some(EncoderOptions::Ppmd(options)) => *options,
                _ => PpmdOptions::default(),
            };

            out[0] = options.order as u8;
            out[1..5].copy_from_slice(&options.memory_size.to_le_bytes());
            &out[0..5]
        }
        #[cfg(any(feature = "brotli", feature = "mbrotli"))]
        EncoderMethod::ID_BROTLI => {
            #[cfg(feature = "brotli")]
            let version_major = brotli::VERSION;
            // `mbrotli` exposes no version, so its streams are tagged 1.0,
            // the value the `brotli` provider writes (`brotli::VERSION` is 1).
            #[cfg(not(feature = "brotli"))]
            let version_major = 1;
            let version_minor = 0;
            let options = match options {
                Some(EncoderOptions::Brotli(options)) => *options,
                _ => BrotliOptions::default(),
            };

            out[0] = version_major;
            out[1] = version_minor;
            out[2] = options.quality as u8;
            &out[0..3]
        }
        #[cfg(feature = "lz4")]
        EncoderMethod::ID_LZ4 => {
            // Since we use lz4_flex, we only support one compression level
            // and set the version to 1.0 for best compatibility.
            out[0] = 1; // Major version
            out[1] = 0; // Minor version
            out[2] = 3; // Fast compression
            &out[0..3]
        }
        #[cfg(any(feature = "zstd", feature = "mzstd"))]
        EncoderMethod::ID_ZSTD => {
            #[cfg(feature = "zstd")]
            let (version_major, version_minor) = (
                zstd::zstd_safe::VERSION_MAJOR,
                zstd::zstd_safe::VERSION_MINOR,
            );
            #[cfg(not(feature = "zstd"))]
            let (version_major, version_minor) = MZSTD_CODER_VERSION;
            let options = match options {
                Some(EncoderOptions::Zstd(options)) => *options,
                _ => ZstandardOptions::default(),
            };

            out[0] = version_major as u8;
            out[1] = version_minor as u8;
            out[2] = options.0 as u8;
            &out[0..3]
        }
        #[cfg(feature = "aes256")]
        EncoderMethod::ID_AES256_SHA256 => {
            let options = match options.as_ref() {
                Some(EncoderOptions::Aes(p)) => p,
                _ => return &[],
            };
            options.write_properties(out);
            &out[..34]
        }
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    /// Both Zstandard providers tag the coder with the same version, so an
    /// archive's coder properties do not depend on which one wrote it.
    #[cfg(any(feature = "zstd", feature = "mzstd"))]
    #[test]
    fn every_zstandard_provider_writes_the_same_coder_properties() {
        use super::{EncoderMethod, EncoderOptions, get_options_as_properties};
        use crate::encoder_options::ZstandardOptions;
        let options = EncoderOptions::Zstd(ZstandardOptions::from_level(7));
        let mut out = [0u8; 16];
        let written = get_options_as_properties(EncoderMethod::ZSTD, Some(&options), &mut out);
        assert_eq!(written, [1, 6, 7]);
    }

    use super::lzma2_block_plan;
    use super::lzma2_property_for;
    use crate::codec::lzma_turbo::lzma2_dictionary_size;

    /// Each level's dictionary is `lzma-turbo`'s default for it, which
    /// follows `LzmaEncProps_Normalize`: levels 7 to 9 are 64 MiB on a 32-bit
    /// target.
    #[test]
    fn level_dictionaries_are_the_lzma_defaults_for_the_target_width() {
        let wide = [16, 18, 20, 22, 24, 25, 26, 27, 28, 28];
        let narrow = [16, 18, 20, 22, 24, 25, 26, 26, 26, 26];
        let want = if usize::BITS == 64 { wide } else { narrow };
        for (level, bits) in (0u32..).zip(want) {
            let default = lzma_turbo::LzmaEncProps::new()
                .with_level(level)
                .dict_size();
            let asked = super::LzmaSettings::sdk(level).dict_size();
            assert_eq!(asked, default, "level {level}");
            assert_eq!(asked, 1 << bits, "level {level}");
        }
    }

    #[test]
    fn downstream_finalization_errors_are_returned_by_every_finishing_codec() {
        use super::{CountingWriter, EncoderConfiguration, EncoderMethod, add_encoder};
        use std::io::{self, Write};
        struct RefuseFinish;
        impl Write for RefuseFinish {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if bytes.is_empty() {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "downstream finish refused",
                    ))
                } else {
                    Ok(bytes.len())
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let methods = [
            EncoderMethod::LZMA,
            EncoderMethod::LZMA2,
            #[cfg(feature = "ppmd")]
            EncoderMethod::PPMD,
            #[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
            EncoderMethod::BZIP2,
            #[cfg(feature = "deflate")]
            EncoderMethod::DEFLATE,
            #[cfg(feature = "lz4")]
            EncoderMethod::LZ4,
            #[cfg(any(feature = "zstd", feature = "mzstd"))]
            EncoderMethod::ZSTD,
        ];
        for method in methods {
            let mut encoder = add_encoder(
                CountingWriter::new(RefuseFinish),
                &EncoderConfiguration::from(method),
            )
            .unwrap();
            encoder
                .write_all(b"a payload with a partial final block")
                .unwrap();
            encoder.flush().unwrap();
            let error = encoder
                .write(&[])
                .expect_err("must retain downstream error");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn header_properties_describe_the_actual_coder_at_every_size_boundary() {
        for size in [
            0,
            1,
            4095,
            4096,
            4097,
            65_537,
            1 << 20,
            (1 << 20) + 1,
            8 << 20,
        ] {
            let (method, pulled) = super::header_coder(size);
            let encoder = lzma_turbo::LzmaEncoder::new(&pulled.props).unwrap();
            let mut storage = [0u8; 16];
            let properties = super::get_options_as_properties(
                method.method,
                method.options.as_ref(),
                &mut storage,
            );
            assert_eq!(properties[0], encoder.properties()[0], "header size {size}");
            let dictionary = u32::from_le_bytes(properties[1..5].try_into().unwrap());
            // LzmaEnc_WriteProperties rounds its serialized dictionary up;
            // a 7z coder can name the exact dictionary the encoder uses.
            assert_eq!(dictionary, encoder.dict_size(), "header size {size}");
            assert_eq!(dictionary, size.clamp(4096, 1 << 20) as u32);
        }
    }

    #[test]
    fn the_lzma2_property_never_names_a_smaller_dictionary() {
        for dict in [
            4096u32,
            1 << 18,
            (1 << 20) + 1,
            3 << 20,
            5 << 20,
            (3 << 20) + 1,
            1 << 26,
            (1 << 30) - 1,
            u32::MAX,
        ] {
            let prop = lzma2_property_for(dict);
            let named = lzma2_dictionary_size(&[prop]).unwrap();
            assert!(named >= dict, "{dict}: property {prop} names {named}");
            if prop > 0 {
                let below = lzma2_dictionary_size(&[prop - 1]).unwrap();
                assert!(below < dict, "{dict}: property {} would do", prop - 1);
            }
        }
        assert_eq!(lzma2_property_for(1 << 20), 16);
        assert_eq!(lzma2_property_for(3 << 20), 19);
        assert_eq!(lzma2_property_for(5 << 20), 21);
    }

    // A known folder uses no more block workers than its blocks need;
    // an unknown one retains the requested concurrency.
    #[test]
    fn a_folder_that_fits_one_block_is_coded_on_one_thread() {
        use crate::{EncoderConfiguration, encoder_options::EncoderOptions};

        let options = crate::encoder_options::Lzma2Options::from_level_mt(5, 8, 32 << 20);
        let sized = |size: u64| {
            let config: EncoderConfiguration = options.clone().into();
            match config.sized_for(size).expect("LZMA2").options {
                Some(EncoderOptions::Lzma2(o)) => o,
                other => panic!("not LZMA2 options: {other:?}"),
            }
        };
        // Level 5's binary-tree finder takes a thread per block: 4 x 2.
        assert_eq!(lzma2_block_plan(&options), (32 << 20, 4));
        assert_eq!(lzma2_block_plan(&sized(16 << 20)), (32 << 20, 1));
        assert_eq!(lzma2_block_plan(&sized(32 << 20)), (32 << 20, 1));
        assert_eq!(lzma2_block_plan(&sized((32 << 20) + 1)), (32 << 20, 2));
        assert_eq!(lzma2_block_plan(&sized(64 << 20)), (32 << 20, 2));
        assert_eq!(lzma2_block_plan(&sized((64 << 20) + 1)), (32 << 20, 3));
        assert_eq!(lzma2_block_plan(&sized(u64::MAX)), (32 << 20, 4));
        // A small folder is one block of its own dictionary's size.
        assert_eq!(lzma2_block_plan(&sized(1000)), (32 << 20, 1));
        let solid = crate::encoder_options::Lzma2Options::from_level(5);
        assert_eq!(lzma2_block_plan(&solid), (lzma_turbo::BLOCK_SIZE_SOLID, 1));
    }

    #[test]
    fn reducing_block_workers_preserves_stream_bytes_even_with_a_short_size_hint() {
        use std::io::Write;

        use crate::codec::lzma_turbo::writer::{Coder, LzmaTurboWriter};
        use crate::encoder_options::Lzma2Options;

        let block = 64 << 10;
        let data: Vec<u8> = (0..4 * block + 17)
            .map(|i| ((i * 37 + i / 19) % 251) as u8)
            .collect();
        for level in [1, 5] {
            let mut options = Lzma2Options::from_level_mt(level, 8, block as u64);
            options.set_dictionary_size(1 << 15);
            let props = super::turbo_props(&options.settings, options.threads);
            let encode = |options: &Lzma2Options, len: usize| {
                let (block_size, threads) = lzma2_block_plan(options);
                let mut writer = LzmaTurboWriter::new(
                    Vec::new(),
                    &props,
                    Coder::Lzma2 {
                        block_size,
                        threads,
                        memory_limit: options.memory_limit,
                    },
                )
                .unwrap();
                writer.write_all(&data[..len]).unwrap();
                writer.finish().unwrap()
            };
            let mut sized = options.clone();
            sized.settings.set_input_size((2 * block) as u64);
            assert_eq!(lzma2_block_plan(&sized).1, 2);
            for len in [block + 1, 2 * block, 2 * block + 1, data.len()] {
                assert_eq!(encode(&sized, len), encode(&options, len), "{level}/{len}");
            }
        }
    }

    /// The LZMA2 options `config` holds once it is sized for a folder of
    /// `size` bytes.
    fn lzma2_sized_for(
        config: &crate::EncoderConfiguration,
        size: u64,
    ) -> crate::encoder_options::Lzma2Options {
        match config.sized_for(size).expect("LZMA2").options {
            Some(crate::encoder_options::EncoderOptions::Lzma2(o)) => o,
            other => panic!("not LZMA2 options: {other:?}"),
        }
    }

    /// The settings the encoder is built with agree with the coder record: a
    /// folder smaller than the dictionary is coded with one its size, and one
    /// no smaller with settings that do not move, so the same bytes come out.
    #[test]
    fn the_encoder_is_built_with_the_dictionary_the_coder_record_names() {
        use super::turbo_props;
        use crate::{EncoderConfiguration, encoder_options::Lzma2Options};

        let config: EncoderConfiguration = Lzma2Options::from_level(5).into();
        let sized = lzma2_sized_for(&config, 100_000);
        assert_eq!(turbo_props(&sized.settings, 1).dict_size(), 100_000);

        let mut options = Lzma2Options::from_level(5);
        options.set_dictionary_size(1 << 16);
        let config: EncoderConfiguration = options.clone().into();
        for size in [1 << 16, (1 << 16) + 1, u64::MAX] {
            let sized = lzma2_sized_for(&config, size);
            assert_eq!(
                turbo_props(&sized.settings, 1),
                turbo_props(&options.settings, 1),
                "size {size}"
            );
        }
    }

    /// `LzmaEncProps_Normalize` in 7-Zip 26.04 `C/LzmaEnc.c`, per level:
    /// dictionary, fast bytes, binary-tree mode (the SDK sets it from
    /// `algo`, so it is `algo` too), hash bytes and match cycles. lc 3, lp 0
    /// and pb 2 at every level.
    #[cfg(target_pointer_width = "64")]
    const SDK_LEVELS: [(u32, u32, u32, u32, u32); 10] = [
        (64 << 10, 32, 0, 5, 16),
        (256 << 10, 32, 0, 5, 16),
        (1 << 20, 32, 0, 5, 16),
        (4 << 20, 32, 0, 5, 16),
        (16 << 20, 32, 0, 5, 16),
        (32 << 20, 32, 1, 4, 32),
        (64 << 20, 32, 1, 4, 32),
        (128 << 20, 64, 1, 4, 48),
        (256 << 20, 64, 1, 4, 48),
        (256 << 20, 64, 1, 4, 48),
    ];

    /// The same on a 32-bit build, where levels 7 to 9 take 64 MiB.
    #[cfg(target_pointer_width = "32")]
    const SDK_LEVELS: [(u32, u32, u32, u32, u32); 10] = [
        (64 << 10, 32, 0, 5, 16),
        (256 << 10, 32, 0, 5, 16),
        (1 << 20, 32, 0, 5, 16),
        (4 << 20, 32, 0, 5, 16),
        (16 << 20, 32, 0, 5, 16),
        (32 << 20, 32, 1, 4, 32),
        (64 << 20, 32, 1, 4, 32),
        (64 << 20, 64, 1, 4, 48),
        (64 << 20, 64, 1, 4, 48),
        (64 << 20, 64, 1, 4, 48),
    ];

    /// sevenz-turbo 0.30's xz-style table: dictionary, fast bytes,
    /// binary-tree mode, hash bytes and match cycles.
    const XZ_LEVELS: [(u32, u32, u32, u32, u32); 10] = [
        (256 << 10, 128, 0, 4, 4),
        (1 << 20, 128, 0, 4, 8),
        (2 << 20, 273, 0, 4, 24),
        (4 << 20, 273, 0, 4, 48),
        (4 << 20, 16, 1, 4, 24),
        (8 << 20, 32, 1, 4, 32),
        (8 << 20, 64, 1, 4, 48),
        (16 << 20, 64, 1, 4, 48),
        (32 << 20, 64, 1, 4, 48),
        (64 << 20, 64, 1, 4, 48),
    ];

    fn preset(settings: &super::LzmaSettings) -> (u32, u32, u32, u32, u32) {
        let p = super::turbo_props(settings, 1).normalized();
        assert_eq!((p.lc, p.lp, p.pb), (3, 0, 2));
        (p.dict_size, p.fb, p.bt_mode, p.num_hash_bytes, p.mc)
    }

    #[test]
    fn lzma2_presets_match_sdk_properties_across_levels_and_overrides() {
        use crate::encoder_options::{Lzma2Options, LzmaOptions};

        for level in 0..=10u32 {
            let at = level.min(9) as usize;
            let mut current = Lzma2Options::from_level(level);
            assert_eq!(
                preset(&current.settings),
                SDK_LEVELS[at],
                "SDK level {level}"
            );
            // Every level's default dictionary is one this target encodes with.
            super::validate_lzma_dictionary_size(SDK_LEVELS[at].0).unwrap();
            assert_eq!(
                preset(&Lzma2Options::from_level_mt(level, 4, 1 << 20).settings),
                SDK_LEVELS[at],
                "SDK level {level}, threaded"
            );
            assert_eq!(
                preset(&Lzma2Options::from_xz_level_mt(level, 4, 1 << 20).settings),
                XZ_LEVELS[at],
                "xz level {level}"
            );
            assert_eq!(
                preset(&LzmaOptions::from_level(level).0),
                XZ_LEVELS[at],
                "LZMA level {level}"
            );
            current.set_dictionary_size(8 << 20);
            current.set_nice_len(125);
            let (_, _, bt, hash, _) = SDK_LEVELS[at];
            let mc = (16 + 125 / 2) >> u32::from(bt == 0);
            assert_eq!(
                preset(&current.settings),
                (8 << 20, 125, bt, hash, mc),
                "SDK level {level}, overridden"
            );
        }
        assert_eq!(preset(&Lzma2Options::default().settings), SDK_LEVELS[5]);
        let mut legacy = Lzma2Options::from_xz_level(6);
        legacy.set_nice_len(80);
        assert_eq!(preset(&legacy.settings).4, 56);
    }

    #[test]
    fn more_than_one_thread_gives_the_binary_tree_finder_a_thread_of_its_own() {
        use crate::encoder_options::Lzma2Options;

        let mf_threads = |level: u32, threads: u32| {
            super::turbo_props(&Lzma2Options::from_level(level).settings, threads)
                .normalized()
                .num_threads
        };
        assert_eq!(mf_threads(5, 1), 1);
        assert_eq!(mf_threads(5, 2), 2);
        assert_eq!(mf_threads(9, 18), 2);
        // The fast levels' hash chain has no threaded finder, as in 7-Zip.
        assert_eq!(mf_threads(1, 18), 1);
    }

    /// Block threads times match-finder threads never exceeds the caller's
    /// count: halved for the binary-tree finder, as 7-Zip does, and whole for
    /// the fast levels' hash chain, which has no thread of its own.
    #[test]
    fn block_threads_leave_room_for_the_match_finder_threads() {
        use crate::encoder_options::Lzma2Options;

        for (level, threads, blocks) in [
            (6, 2, 1),
            (6, 3, 1),
            (6, 8, 4),
            (9, 9, 4),
            (1, 8, 8),
            (3, 5, 5),
        ] {
            let options = Lzma2Options::from_level_mt(level, threads, 1 << 20);
            let (_, got) = lzma2_block_plan(&options);
            assert_eq!(got, blocks, "level {level}, {threads} threads");
            let mf = options.settings.match_finder_threads(threads) as usize;
            assert!(
                got * mf <= threads as usize,
                "level {level}, {threads} threads"
            );
        }
    }

    /// A chain's LZMA and LZMA2 coders each run on a thread of their own, all
    /// at once, so a folder costs their sum; a filter beside them costs
    /// nothing more, and a chain with none of them costs the one thread
    /// writing into it.
    #[test]
    fn a_folder_costs_a_thread_for_each_lzma_coder_in_its_chain() {
        use super::{folder_threads, one_thread_each};
        use crate::encoder_options::{Lzma2Options, LzmaOptions};
        use crate::{EncoderConfiguration, EncoderMethod};

        let lzma2 = || EncoderConfiguration::from(Lzma2Options::from_level(5));
        let lzma = || EncoderConfiguration::from(LzmaOptions::from_level(5));
        // Named without options, each still starts its coder's thread.
        let bare = |method: EncoderMethod| EncoderConfiguration::from(method);
        assert_eq!(folder_threads(&[bare(EncoderMethod::COPY)]), 1);
        assert_eq!(folder_threads(&[lzma2()]), 1);
        assert_eq!(
            folder_threads(&[lzma2(), bare(EncoderMethod::BCJ_X86_FILTER)]),
            1
        );
        assert_eq!(folder_threads(&[lzma2(), lzma()]), 2);
        assert_eq!(folder_threads(&[lzma2(), lzma(), lzma2()]), 3);
        assert_eq!(
            folder_threads(&[bare(EncoderMethod::LZMA2), bare(EncoderMethod::LZMA)]),
            2
        );

        // Four block threads (see the block plan above) and the other coder's
        // one; on a worker of the folder-parallel writer, one each.
        let wide = [
            EncoderConfiguration::from(Lzma2Options::from_level_mt(5, 8, 32 << 20)),
            lzma(),
        ];
        assert_eq!(folder_threads(&wide), 5);
        assert_eq!(folder_threads(&one_thread_each(&wide)), 2);
    }

    #[cfg(feature = "bzip2")]
    #[test]
    fn bzip2_workers_share_the_folder_thread_budget() {
        use super::{folder_threads, one_thread_each};
        use crate::EncoderConfiguration;
        use crate::encoder_options::Bzip2Options;

        for threads in [0, 1, 2, 4, 64, 100] {
            let chain = [EncoderConfiguration::from(Bzip2Options::from_level_mt(
                5, threads,
            ))];
            let expected = if cfg!(target_arch = "wasm32") {
                1
            } else {
                threads.clamp(1, 64)
            };
            assert_eq!(folder_threads(&chain), expected);
            assert_eq!(folder_threads(&one_thread_each(&chain)), 1);
        }
    }

    /// A compressor with no thread of its own codes on the thread writing
    /// into the chain, and beside an LZMA or LZMA2 coder that thread is at
    /// work while the coder's is: it counts. A filter or the cipher there
    /// does not, and neither does a chain that runs on the one thread anyway.
    #[test]
    fn a_second_compressor_costs_the_thread_writing_into_the_chain() {
        use super::{folder_threads, one_thread_each};
        use crate::encoder_options::{Lzma2Options, LzmaOptions};
        use crate::{EncoderConfiguration, EncoderMethod};

        let lzma2 = || EncoderConfiguration::from(Lzma2Options::from_level(5));
        let lzma = || EncoderConfiguration::from(LzmaOptions::from_level(5));
        let bare = |method: EncoderMethod| EncoderConfiguration::from(method);

        // Either side of the coder: the one that takes the data, or the one
        // that takes the coder's output.
        for other in [
            EncoderMethod::PPMD,
            EncoderMethod::BZIP2,
            EncoderMethod::DEFLATE,
            EncoderMethod::BROTLI,
            EncoderMethod::ZSTD,
            EncoderMethod::LZ4,
        ] {
            assert_eq!(folder_threads(&[lzma2(), bare(other)]), 2, "{other:?}");
            assert_eq!(folder_threads(&[bare(other), lzma2()]), 2, "{other:?}");
            assert_eq!(folder_threads(&[bare(other), lzma()]), 2, "{other:?}");
            // Alone, or under the cipher, it is the one thread.
            assert_eq!(folder_threads(&[bare(other)]), 1, "{other:?}");
            assert_eq!(
                folder_threads(&[bare(EncoderMethod::AES256_SHA256), bare(other)]),
                1,
                "{other:?}"
            );
        }
        // The writing thread is one thread, whatever codes on it.
        assert_eq!(
            folder_threads(&[
                lzma2(),
                bare(EncoderMethod::PPMD),
                bare(EncoderMethod::BZIP2)
            ]),
            2
        );
        assert_eq!(
            folder_threads(&[lzma2(), lzma(), bare(EncoderMethod::PPMD)]),
            3
        );

        // The cipher and the filters pass the coder's bytes on: no thread.
        for passing in [
            EncoderMethod::AES256_SHA256,
            EncoderMethod::COPY,
            EncoderMethod::DELTA_FILTER,
            EncoderMethod::BCJ_X86_FILTER,
            EncoderMethod::BCJ_ARM64_FILTER,
            EncoderMethod::BCJ2_FILTER,
        ] {
            assert_eq!(folder_threads(&[bare(passing), lzma2()]), 1, "{passing:?}");
            assert_eq!(folder_threads(&[lzma2(), bare(passing)]), 1, "{passing:?}");
            assert_eq!(
                folder_threads(&[bare(passing), lzma2(), lzma()]),
                2,
                "{passing:?}"
            );
        }

        // On a worker of the folder-parallel writer: its coder's one thread
        // and the worker's own.
        let wide = [
            EncoderConfiguration::from(Lzma2Options::from_level_mt(5, 8, 32 << 20)),
            bare(EncoderMethod::PPMD),
        ];
        assert_eq!(folder_threads(&wide), 5);
        assert_eq!(folder_threads(&one_thread_each(&wide)), 2);
    }
}
