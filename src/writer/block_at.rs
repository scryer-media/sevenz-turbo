//! [`stream_block_at`]: an LZMA2 block coded from sources read by position.

use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    sync::{Arc, Mutex, PoisonError},
};

use lzma_turbo::crc::{Crc32, CrcFolder};

use super::{
    BlockIv, CompressWrapWriter, EncodedBlock, OpenBlock, Result, SeqReader, SourceReader,
    StreamedBlock, encode_block, encode_open_block, entries_names, folder_methods,
    output_buffer_len, store_sample, stored_methods,
};
use crate::{
    ArchiveEntry, Error, ReadAt,
    archive::{EncoderConfiguration, EncoderMethod},
    encoder::{self, EncodeAtError},
};

const CALLER: &str = "stream_block_at";

/// [`stream_block`](crate::stream_block) for LZMA2 alone, with sources that
/// are read at an offset instead of in order.
///
/// Each block thread reads its own part of the input while it compresses it,
/// so it does not first gather a whole LZMA2 block in memory as it must from
/// a [`Read`]. The sources are read from several threads at once. Their
/// lengths are taken once, before anything is coded, from [`ReadAt::size`];
/// the sizes the entries declare are not used. A source that grows afterwards
/// is coded as far as that length, and one that turns out shorter is an
/// error.
///
/// `sources` has one source for each entry, in the same order; the source of
/// an entry without data must be empty. `out` is written as `stream_block`
/// writes it, from one thread at a time but not always the calling one.
///
/// The packed bytes do not depend on the number of block threads that run;
/// options for one thread make one solid stream, as they do there.
/// They decode to what those of `stream_block` decode to, but are not always
/// the same bytes: here the encoder knows how much input there is.
///
/// [`Lzma2Options::set_memory_limit`] is held against what a block thread
/// takes here: the match finder's window on its block, and no copy. Where
/// that window is estimated larger than the block, as with a small
/// dictionary and large blocks, the block is coded as `stream_block` codes
/// it, from the sources read in order on the calling thread, and is the
/// bytes `stream_block` writes. With
/// [`Lzma2Options::set_store_incompressible`] a block of one file with data
/// may be stored, as by `stream_block`; the sample of a file that is coded
/// after all is read twice.
///
/// # Errors
///
/// `unsupported` if `methods` is anything but one LZMA2 coder;
/// `invalid_argument` if `methods` is empty, `entries` and `sources` differ
/// in length, an entry without data has a source that is not empty, or no
/// entry has data. A source's or the output's own error is returned as it
/// was raised, and a source that ends early is an error of kind
/// [`UnexpectedEof`](io::ErrorKind::UnexpectedEof). What reached `out` by
/// then is the caller's to discard.
///
/// [`Lzma2Options::set_memory_limit`]: crate::encoder_options::Lzma2Options::set_memory_limit
/// [`Lzma2Options::set_store_incompressible`]: crate::encoder_options::Lzma2Options::set_store_incompressible
pub fn stream_block_at<S: ReadAt, O: Write + Send>(
    methods: Arc<Vec<EncoderConfiguration>>,
    mut entries: Vec<ArchiveEntry>,
    sources: Vec<S>,
    out: O,
) -> Result<StreamedBlock> {
    match methods.as_slice() {
        [] => {
            return Err(Error::invalid_argument(format!(
                "{CALLER}: `methods` must not be empty"
            )));
        }
        [only] if only.method.id() == EncoderMethod::ID_LZMA2 => {}
        _ => {
            return Err(Error::unsupported(format!(
                "{CALLER}: codes LZMA2 alone; use stream_block for other chains"
            )));
        }
    }
    if sources.len() != entries.len() {
        return Err(Error::invalid_argument(format!(
            "{CALLER}: {} entries against {} sources",
            entries.len(),
            sources.len()
        )));
    }
    if !entries.iter().any(|entry| entry.has_stream) {
        return Err(Error::invalid_argument(format!(
            "{CALLER}: no entry has data, so there is no block to record"
        )));
    }
    let members = Members::new(&mut entries, &sources)?;

    // Where the window on a block is larger than the block, the stream's copy
    // of it is the smaller of the two, and the sources are read in order.
    let sized = folder_methods(&methods, Some(members.len), BlockIv::Random.folder_iv())?;
    if encoder::lzma2_at_takes_more(&sized[0])? {
        let readers = members
            .list
            .iter()
            .map(|member| SourceReader::new(MemberReader { member, read: 0 }))
            .collect();
        return encode_block(
            CALLER,
            methods,
            entries,
            readers,
            BlockIv::Random,
            out,
            true,
        )?
        .streamed();
    }

    let one_file = entries.iter().filter(|entry| entry.has_stream).count() == 1;
    if one_file && let Some(stored) = stored_methods(&methods) {
        let readers = members
            .list
            .iter()
            .map(|member| SourceReader::new(MemberReader { member, read: 0 }))
            .collect();
        let mut readers = SeqReader::new(readers);
        let head = store_sample::read_sample(&mut readers, Some(members.len))
            .map_err(|e| read_error(e, &entries))?;
        if store_sample::looks_incompressible(&head) {
            let size = Some(members.len);
            let block = OpenBlock {
                methods: folder_methods(&Arc::new(stored), size, BlockIv::Random.folder_iv())?,
                entries,
                sources: readers,
                head,
                folder: size,
            };
            // Nothing was read before the sample, which the sources counted,
            // so the packed checksum is the unpacked one.
            return encode_open_block::<false, _, _>(CALLER, block, out, true)?.streamed();
        }
    }

    let methods = sized;
    let mut compressed_len = 0;
    let mut compressed = CompressWrapWriter::<_, true>::for_pack(out, &mut compressed_len);
    {
        let mut buffer =
            io::BufWriter::with_capacity(output_buffer_len(Some(members.len)), &mut compressed);
        encoder::encode_lzma2_at(&methods[0], &members, members.len, &mut buffer).map_err(
            |error| match error {
                EncodeAtError::Setting(error) => error,
                EncodeAtError::Read(e) => read_error(e, &entries),
                EncodeAtError::Write(e) => write_error(e, &entries),
                EncodeAtError::Codec(e) => {
                    Error::io_msg(e, format!("{CALLER}: encode:{}", entries_names(&entries)))
                }
            },
        )?;
        buffer.flush().map_err(|e| write_error(e, &entries))?;
    }
    let size = members.len;
    let (crcs, crc) = members.checksums()?;
    let compressed_crc = compressed.pack_crc(crc);

    let (mut sub_stream_sizes, mut sub_stream_crcs) = (Vec::new(), Vec::new());
    for (entry, crc) in entries.iter_mut().zip(crcs) {
        entry.crc = u64::from(crc);
        entry.has_crc = entry.has_stream;
        if entry.has_stream {
            sub_stream_sizes.push(entry.size);
            sub_stream_crcs.push(crc);
        }
    }
    EncodedBlock {
        compressed_len,
        compressed_crc,
        entries,
        methods,
        sizes: vec![size],
        crc,
        sub_stream_sizes,
        sub_stream_crcs,
        bcj2: None,
    }
    .streamed()
}

fn read_error(error: io::Error, entries: &[ArchiveEntry]) -> Error {
    Error::io_msg(
        error,
        format!("{CALLER}: read source:{}", entries_names(entries)),
    )
}

fn write_error(error: io::Error, entries: &[ArchiveEntry]) -> Error {
    Error::io_msg(error, format!("{CALLER}: write:{}", entries_names(entries)))
}

/// One entry's source and the place of its bytes in the block.
struct Member<'a, S> {
    source: &'a S,
    start: u64,
    len: u64,
}

impl<S: ReadAt> Member<'_, S> {
    /// Reads at `at`, which is inside the member, and not past its end. Never
    /// returns zero for a `buf` that is not empty.
    fn read_at(&self, buf: &mut [u8], at: u64) -> io::Result<usize> {
        let most = usize::try_from(self.len - at).map_or(buf.len(), |left| left.min(buf.len()));
        let n = self.source.read_at(&mut buf[..most], at)?;
        if n > most {
            return Err(io::Error::other(
                "a source returned more than was asked for",
            ));
        }
        if n == 0 && most != 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("a source of {} bytes ended after {at}", self.len),
            ));
        }
        Ok(n)
    }
}

/// A member read in order, for a block that is stored.
struct MemberReader<'a, S> {
    member: &'a Member<'a, S>,
    read: u64,
}

impl<S: ReadAt> Read for MemberReader<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.member.read_at(buf, self.read)?;
        self.read += n as u64;
        Ok(n)
    }
}

/// Checksums of the stretches read so far: by where each one ends, where it
/// starts and its checksum.
type Stretches = BTreeMap<u64, (u64, Crc32)>;

/// The members of a block, end to end, as the encoder reads them. Each byte
/// is checksummed by the thread that reads it, which relies on the encoder
/// reading each byte once.
struct Members<'a, S> {
    /// One for each entry, in order; those without bytes are zero long.
    list: Vec<Member<'a, S>>,
    len: u64,
    stretches: Mutex<Stretches>,
}

impl<'a, S: ReadAt> Members<'a, S> {
    /// Takes the length of each source, which becomes its entry's size.
    fn new(entries: &mut [ArchiveEntry], sources: &'a [S]) -> Result<Self> {
        let mut len = 0u64;
        let mut list = Vec::with_capacity(sources.len());
        for (entry, source) in entries.iter_mut().zip(sources) {
            let size = source.size().map_err(|e| {
                Error::io_msg(e, format!("{CALLER}: size of source:{}", entry.name))
            })?;
            if !entry.has_stream && size != 0 {
                return Err(Error::invalid_argument(format!(
                    "entry '{}' has no stream, but its source has {size} bytes",
                    entry.name
                )));
            }
            entry.size = size;
            list.push(Member {
                source,
                start: len,
                len: size,
            });
            len = len.checked_add(size).ok_or_else(|| {
                Error::invalid_argument(format!("{CALLER}: the sources' sizes overflow"))
            })?;
        }
        Ok(Self {
            list,
            len,
            stretches: Mutex::default(),
        })
    }

    /// The checksum of every member, and of all of them together.
    fn checksums(self) -> Result<(Vec<u32>, u32)> {
        let mut folder = CrcFolder::new();
        let stretches = self
            .stretches
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        for (end, (start, crc)) in stretches {
            folder.push(start, end - start, crc.finalize());
        }
        let range = |start, len| {
            folder.range(start, len).ok_or_else(|| {
                Error::internal(format!("{CALLER}: the encoder did not read its input once"))
            })
        };
        let crcs = self
            .list
            .iter()
            .map(|member| range(member.start, member.len))
            .collect::<Result<_>>()?;
        Ok((crcs, range(0, self.len)?))
    }

    fn stretches(&self) -> std::sync::MutexGuard<'_, Stretches> {
        self.stretches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl<S: ReadAt> ReadAt for Members<'_, S> {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        if buf.is_empty() || offset >= self.len {
            return Ok(0);
        }
        // The last member to start at or before `offset`: an empty one that
        // starts there too comes before it.
        let member = &self.list[self.list.partition_point(|m| m.start <= offset) - 1];
        let n = member.read_at(buf, offset - member.start)?;
        // A stretch stays within one member, so that the member's checksum
        // can be told from the next one's.
        let (start, mut crc) = (offset != member.start)
            .then(|| self.stretches().remove(&offset))
            .flatten()
            .unwrap_or((offset, Crc32::new()));
        crc.update(&buf[..n]);
        self.stretches().insert(offset + n as u64, (start, crc));
        Ok(n)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lzma_turbo::crc::crc32;

    /// A block thread's window is larger than its block where the dictionary
    /// is, and only then is the stream's copy the smaller.
    #[test]
    fn the_stream_is_taken_where_a_window_is_larger_than_its_block() {
        use crate::encoder_options::Lzma2Options;
        let takes_more = |level, threads, block: u64| {
            let mc: EncoderConfiguration =
                Lzma2Options::from_level_mt(level, threads, block).into();
            let sized = folder_methods(
                &Arc::new(vec![mc]),
                Some(1 << 30),
                BlockIv::Random.folder_iv(),
            )
            .unwrap();
            encoder::lzma2_at_takes_more(&sized[0]).unwrap()
        };
        let threaded = !cfg!(any(sevenz_turbo_unthreaded, target_family = "wasm"));
        assert_eq!(takes_more(5, 4, 1 << 20), threaded);
        assert!(!takes_more(5, 4, 64 << 20));
        assert!(!takes_more(5, 1, 1 << 20));
        assert!(!takes_more(1, 4, 1 << 20));
    }

    /// Reads that come out of order, in pieces and across member boundaries
    /// give each member's checksum and the block's.
    #[test]
    fn checksums_do_not_depend_on_the_order_of_the_reads() {
        let bytes: Vec<u8> = (0..1000u32).map(|i| (i * 7 + i / 13) as u8).collect();
        let sources = [&bytes[..0], &bytes[..300], &bytes[300..300], &bytes[300..]];
        let mut entries: Vec<_> = (0..4)
            .map(|n| ArchiveEntry::new_file(&n.to_string()))
            .collect();
        for starts in [[0u64, 250, 600], [600, 250, 0], [250, 0, 600]] {
            let members = Members::new(&mut entries, &sources).unwrap();
            for start in starts {
                let end = [250, 600, 1000].into_iter().find(|&end| end > start);
                let (mut at, end) = (start, end.unwrap());
                let mut buf = [0u8; 97];
                while at < end {
                    let most = buf.len().min((end - at) as usize);
                    let n = members.read_at(&mut buf[..most], at).unwrap();
                    assert_eq!(buf[..n], bytes[at as usize..at as usize + n]);
                    at += n as u64;
                }
            }
            let (crcs, whole) = members.checksums().unwrap();
            assert_eq!(crcs, sources.map(crc32));
            assert_eq!(whole, crc32(&bytes));
        }
        // A part that was never read is not passed off as checked.
        let members = Members::new(&mut entries, &sources).unwrap();
        members.read_at(&mut [0; 10], 0).unwrap();
        assert!(members.checksums().is_err());
    }
}
