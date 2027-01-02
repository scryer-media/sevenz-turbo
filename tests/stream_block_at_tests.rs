//! `stream_block_at` against `stream_block`: what it codes reads back to the
//! same entries, whatever the thread count and memory limit, and what it
//! refuses or cannot read comes back as a typed error.
#![cfg(feature = "compress")]

use std::{
    io::{self, Cursor, Write},
    sync::Arc,
};

use sevenz_turbo::{
    ArchiveEntry, ArchiveReader, ArchiveWriter, BlockIv, EncoderConfiguration, EncoderMethod,
    Error, Password, ReadAt, SourceReader, StreamedBlock,
    encoder_options::{DeltaOptions, Lzma2Options},
    stream_block, stream_block_at,
};

const MIB: usize = 1 << 20;

fn random_bytes(n: usize, mut state: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 8);
    while out.len() < n {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(n);
    out
}

fn text_bytes(n: usize, seed: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 64);
    let mut line = seed;
    while out.len() < n {
        out.extend_from_slice(format!("{line}: line {} of it\n", line * 7 % 1000).as_bytes());
        line += 1;
    }
    out.truncate(n);
    out
}

fn lzma2(level: u32, threads: u32) -> Lzma2Options {
    Lzma2Options::from_level_mt(level, threads, MIB as u64)
}

/// A file for each of `members`, or an entry without data for `None`.
fn entries(members: &[(&str, Option<Vec<u8>>)]) -> Vec<ArchiveEntry> {
    members
        .iter()
        .map(|(name, bytes)| match bytes {
            Some(bytes) => {
                let mut entry = ArchiveEntry::new_file(name);
                entry.size = bytes.len() as u64;
                entry
            }
            None => ArchiveEntry::new_directory(name),
        })
        .collect()
}

fn sources<'a>(members: &'a [(&str, Option<Vec<u8>>)]) -> Vec<&'a [u8]> {
    members
        .iter()
        .map(|(_, bytes)| bytes.as_deref().unwrap_or_default())
        .collect()
}

fn at(options: Lzma2Options, members: &[(&str, Option<Vec<u8>>)]) -> (Vec<u8>, StreamedBlock) {
    let mut packed = Vec::new();
    let block = stream_block_at(
        Arc::new(vec![options.into()]),
        entries(members),
        sources(members),
        &mut packed,
    )
    .unwrap();
    assert_eq!(block.record().packed_len(), packed.len() as u64);
    (packed, block)
}

fn streamed(
    options: Lzma2Options,
    members: &[(&str, Option<Vec<u8>>)],
) -> (Vec<u8>, StreamedBlock) {
    let mut packed = Vec::new();
    let block = stream_block(
        Arc::new(vec![options.into()]),
        entries(members),
        sources(members)
            .into_iter()
            .map(SourceReader::new)
            .collect(),
        BlockIv::Random,
        &mut packed,
    )
    .unwrap();
    (packed, block)
}

/// The archive of one block whose packed bytes are already in place.
fn archive(packed: &[u8], block: StreamedBlock) -> Vec<u8> {
    let mut bytes = vec![0; 32];
    bytes.extend_from_slice(packed);
    let mut writer = ArchiveWriter::new(Cursor::new(bytes)).unwrap();
    writer.push_streamed_block(block).unwrap();
    writer.finish().unwrap().into_inner()
}

/// Reads `bytes` back on one thread and on several, and with `7zz t` where
/// that is on `PATH`.
fn assert_reads(bytes: &[u8], members: &[(&str, Option<Vec<u8>>)], what: &str) {
    for threads in [1, 4] {
        let mut reader =
            ArchiveReader::new(Cursor::new(bytes.to_vec()), Password::empty()).unwrap();
        reader.set_positional_source(bytes.to_vec());
        reader.set_input_complete(true);
        reader.set_threads(threads);
        assert_eq!(reader.archive().files.len(), members.len(), "{what}");
        let mut seen = 0;
        reader
            .for_each_entries(|entry, read| {
                let (_, want) = members
                    .iter()
                    .find(|(name, _)| *name == entry.name())
                    .expect("a member of the block");
                let mut got = Vec::new();
                read.read_to_end(&mut got)?;
                assert!(
                    got == want.as_deref().unwrap_or_default(),
                    "{what}: {}",
                    entry.name()
                );
                seen += 1;
                Ok(true)
            })
            .unwrap();
        assert_eq!(seen, members.len(), "{what}");
    }

    let runs = std::process::Command::new("7zz").arg("i").output();
    if !runs.is_ok_and(|out| out.status.success()) {
        assert!(
            std::env::var_os("SEVENZ_TURBO_7ZZ_REQUIRED").is_none(),
            "SEVENZ_TURBO_7ZZ_REQUIRED is set but 7zz does not run"
        );
        eprintln!("skipping 7zz t for {what}: 7zz is not on PATH");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("block.7z");
    std::fs::write(&path, bytes).unwrap();
    let out = std::process::Command::new("7zz")
        .args(["t", "-p"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{what}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn solid() -> Vec<(&'static str, Option<Vec<u8>>)> {
    vec![
        ("dir", None),
        ("a.srt", Some(text_bytes(MIB + 300_000, 1))),
        ("empty", Some(Vec::new())),
        ("b.bin", Some(random_bytes(700_001, 2))),
        ("one", Some(vec![9])),
        ("dir/sub", None),
        ("c.srt", Some(text_bytes(2 * MIB + 5, 3))),
    ]
}

#[test]
fn a_block_read_by_position_is_the_block_streamed() {
    let members = solid();
    for level in [1, 5] {
        let (_, want) = streamed(lzma2(level, 1), &members);
        // One thread is one solid stream; more cut it into LZMA2 blocks.
        let (mut solid, mut cut) = (None, None);
        for threads in [1, 2, 4, 8] {
            let first = if threads == 1 { &mut solid } else { &mut cut };
            for limit in [u64::MAX, 48 << 20, 0] {
                let what = format!("level {level}, {threads} threads, limit {limit}");
                let mut options = lzma2(level, threads);
                options.set_memory_limit(limit);
                let (packed, block) = at(options, &members);
                let (got, want) = (block.record(), want.record());
                assert_eq!(got.unpack_sizes(), want.unpack_sizes(), "{what}");
                assert_eq!(got.crc(), want.crc(), "{what}");
                assert_eq!(got.sub_stream_sizes(), want.sub_stream_sizes(), "{what}");
                assert_eq!(got.sub_stream_crcs(), want.sub_stream_crcs(), "{what}");
                if first.is_none() {
                    assert_reads(&archive(&packed, block), &members, &what);
                }
                assert!(
                    *first.get_or_insert_with(|| packed.clone()) == packed,
                    "{what}"
                );
            }
        }
    }
}

/// Blocks smaller than the dictionary are coded from the sources read in
/// order, and are the bytes `stream_block` writes.
#[cfg(not(any(sevenz_turbo_unthreaded, target_family = "wasm")))]
#[test]
fn a_block_smaller_than_the_dictionary_is_the_bytes_streamed() {
    let members = solid();
    for threads in [2, 4] {
        let (got, block) = at(lzma2(5, threads), &members);
        let (want, _) = streamed(lzma2(5, threads), &members);
        assert!(got == want, "{threads} threads");
        assert_reads(&archive(&got, block), &members, "level 5");
    }
}

/// One LZMA2 block of its own, and one block for all of the input.
#[test]
fn inputs_within_one_lzma2_block_read_back() {
    for len in [1, 65_537, MIB, MIB + 1] {
        let members = [("one.srt", Some(text_bytes(len, 7)))];
        for options in [lzma2(1, 4), Lzma2Options::from_level(1)] {
            let (packed, block) = at(options, &members);
            assert_reads(&archive(&packed, block), &members, &format!("{len} bytes"));
        }
    }
}

/// A file with no bytes is coded as `stream_block` codes it.
#[test]
fn a_block_of_an_empty_file_is_the_one_streamed() {
    let members = [("empty", Some(Vec::new()))];
    let (packed, block) = at(lzma2(1, 4), &members);
    let (want, record) = streamed(lzma2(1, 4), &members);
    assert_eq!(packed, want);
    assert!(archive(&packed, block) == archive(&want, record));
}

#[test]
fn what_looks_incompressible_is_stored_as_when_streamed() {
    let dense = [("dir", None), ("a.bin", Some(random_bytes(2 * MIB + 3, 4)))];
    let text = [("a.srt", Some(text_bytes(2 * MIB + 3, 5)))];
    for threads in [1, 4] {
        let options = || {
            let mut options = lzma2(1, threads);
            options.set_store_incompressible(true);
            options
        };
        let (packed, block) = at(options(), &dense);
        assert!(packed == *dense[1].1.as_ref().unwrap(), "stored whole");
        let (want, record) = streamed(options(), &dense);
        assert!(packed == want);
        let bytes = archive(&packed, block);
        assert!(bytes == archive(&want, record));
        assert_reads(&bytes, &dense, "stored");

        // The sample is read again, and counted once.
        let (packed, block) = at(options(), &text);
        assert!(packed == at(lzma2(1, threads), &text).0);
        assert_reads(&archive(&packed, block), &text, "sampled and coded");
    }
}

/// A source that says it has `size` bytes, has `bytes`, gives at most 1,000
/// at a time and fails from `fails_at` on.
struct Odd {
    bytes: Vec<u8>,
    size: u64,
    fails_at: u64,
}

impl ReadAt for Odd {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        if offset >= self.fails_at {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the source",
            ));
        }
        let most = buf.len().min(1000);
        self.bytes.as_slice().read_at(&mut buf[..most], offset)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.size)
    }
}

fn kind(error: &Error) -> io::ErrorKind {
    match error {
        Error::Io(error, _) => error.kind(),
        other => panic!("not an I/O error: {other:?}"),
    }
}

fn odd(
    options: Lzma2Options,
    source: Odd,
    out: &mut (dyn Write + Send),
) -> Result<StreamedBlock, Error> {
    stream_block_at(
        Arc::new(vec![options.into()]),
        vec![ArchiveEntry::new_file("odd")],
        vec![source],
        out,
    )
}

#[test]
fn a_source_that_grew_is_coded_to_the_length_it_had() {
    let bytes = text_bytes(3 * MIB, 8);
    let len = 2 * MIB + 77;
    for threads in [1, 4] {
        let source = Odd {
            bytes: bytes.clone(),
            size: len as u64,
            fails_at: u64::MAX,
        };
        let mut packed = Vec::new();
        let block = odd(lzma2(1, threads), source, &mut packed).unwrap();
        assert_eq!(block.entries()[0].size, len as u64);
        let members = [("odd", Some(bytes[..len].to_vec()))];
        assert!(packed == at(lzma2(1, threads), &members).0);
        assert_reads(&archive(&packed, block), &members, "a grown source");
    }
}

/// Refuses everything.
struct Full;

impl Write for Full {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::StorageFull, "the output"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_failed_source_or_output_is_reported_as_what_it_was() {
    let bytes = text_bytes(3 * MIB, 9);
    for threads in [1, 4] {
        for store in [false, true] {
            let options = || {
                let mut options = lzma2(1, threads);
                options.set_store_incompressible(store);
                options
            };
            // In the first LZMA2 block and the sample, and after both.
            for end in [0, 5000, 2 * MIB as u64 + 9] {
                let what = format!("{threads} threads, store {store}, at {end}");
                let short = Odd {
                    bytes: bytes[..end as usize].to_vec(),
                    size: bytes.len() as u64,
                    fails_at: u64::MAX,
                };
                let error = odd(options(), short, &mut io::sink()).unwrap_err();
                assert_eq!(kind(&error), io::ErrorKind::UnexpectedEof, "{what}");
                let failing = Odd {
                    bytes: bytes.clone(),
                    size: bytes.len() as u64,
                    fails_at: end,
                };
                let error = odd(options(), failing, &mut io::sink()).unwrap_err();
                assert_eq!(kind(&error), io::ErrorKind::PermissionDenied, "{what}");
            }
            let whole = Odd {
                bytes: bytes.clone(),
                size: bytes.len() as u64,
                fails_at: u64::MAX,
            };
            let error = odd(options(), whole, &mut Full).unwrap_err();
            assert_eq!(kind(&error), io::ErrorKind::StorageFull);
        }
    }
}

/// Nothing is written for a call that is refused.
#[test]
fn what_cannot_be_coded_by_position_is_refused() {
    let refused =
        |methods: Vec<EncoderConfiguration>, entries: Vec<ArchiveEntry>, sources: Vec<&[u8]>| {
            let mut out = Vec::new();
            let error = stream_block_at(Arc::new(methods), entries, sources, &mut out).unwrap_err();
            assert!(out.is_empty());
            error
        };
    let file = || vec![ArchiveEntry::new_file("a")];
    let coder = || EncoderConfiguration::from(lzma2(1, 4));
    let chains: Vec<Vec<EncoderConfiguration>> = vec![
        vec![EncoderMethod::COPY.into()],
        vec![EncoderMethod::LZMA.into()],
        vec![coder(), EncoderMethod::BCJ_X86_FILTER.into()],
        vec![coder(), DeltaOptions::from_distance(4).into()],
        #[cfg(feature = "aes256")]
        vec![
            sevenz_turbo::encoder_options::AesEncoderOptions::new(Password::new("p")).into(),
            coder(),
        ],
    ];
    for methods in chains {
        let error = refused(methods, file(), vec![b"abc"]);
        assert!(matches!(error, Error::Unsupported(_)), "{error:?}");
    }
    for (methods, entries, sources) in [
        (vec![], file(), vec![&b"abc"[..]]),
        (vec![coder()], file(), vec![]),
        (vec![coder()], vec![], vec![]),
        (
            vec![coder()],
            vec![ArchiveEntry::new_directory("d")],
            vec![&b""[..]],
        ),
        (
            vec![coder()],
            vec![
                ArchiveEntry::new_file("a"),
                ArchiveEntry::new_directory("d"),
            ],
            vec![&b"abc"[..], &b"abc"[..]],
        ),
    ] {
        let error = refused(methods, entries, sources);
        assert!(matches!(error, Error::InvalidArgument(_)), "{error:?}");
    }
}
