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
                    prepare_block_with_iv(Arc::clone(&methods), vec![entry], sources, IV).unwrap();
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
                for (declared, most) in [(true, usize::MAX), (false, usize::MAX), (true, 70_001)] {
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
        for (chain, (methods, pulls)) in chains(bytes.len() as u64, skip).into_iter().enumerate() {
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
    let block = prepare_block_with_iv(Arc::clone(&methods), entries(&parts, declared), sources, IV)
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
