//! Archives written in posting order: stored folders first in the file, coded
//! folders after them but coded first in time with `stream_block`, the
//! archive's length predicted before any stored byte is written, and a
//! stored entry stopped part way and resumed from a checkpoint.
#![cfg(feature = "compress")]

use std::{
    cell::{Cell, RefCell},
    io::{Cursor, Read, Seek, SeekFrom, Write},
    rc::Rc,
    sync::Arc,
};

use sevenz_turbo::{encoder_options::Lzma2Options, *};

const SEED: [u8; 32] = [42; 32];
#[cfg(feature = "aes256")]
const PASSWORD: &str = "posting-layout";

// ---------------------------------------------------------------- content

fn random_bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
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

/// Subtitle-like text: compresses well, as the coded folders' members do.
fn text_bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 64);
    let mut i = seed;
    while out.len() < n {
        out.extend_from_slice(
            format!(
                "{i}\n00:{:02}:{:02},000 --> 00:{:02}:{:02},500\nLine {} of the dialogue.\n\n",
                i / 60 % 60,
                i % 60,
                i / 60 % 60,
                i % 60,
                i * 7 % 1000
            )
            .as_bytes(),
        );
        i += 1;
    }
    out.truncate(n);
    out
}

#[derive(Clone, Copy)]
enum Content {
    Random(usize, u64),
    Text(usize, u64),
}

impl Content {
    fn bytes(self) -> Vec<u8> {
        match self {
            Content::Random(n, seed) => random_bytes(n, seed),
            Content::Text(n, seed) => text_bytes(n, seed),
        }
    }
}

#[derive(Clone, Copy)]
enum Comp {
    Lzma2(u32),
    #[cfg(any(feature = "zstd", feature = "mzstd"))]
    Zstd(u32),
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

// ---------------------------------------------------------------- methods

#[cfg(feature = "aes256")]
fn aes() -> EncoderConfiguration {
    let mut options =
        encoder_options::AesEncoderOptions::new(Password::new(PASSWORD)).with_num_cycles_power(4);
    options.salt = [7; 16];
    EncoderConfiguration::from(options)
}

fn password(aes: bool) -> Password {
    #[cfg(feature = "aes256")]
    if aes {
        return Password::new(PASSWORD);
    }
    assert!(!aes, "AES cases need the aes256 feature");
    Password::empty()
}

fn methods(comp: Option<Comp>, aes: bool) -> Vec<EncoderConfiguration> {
    let mut methods = Vec::new();
    if aes {
        #[cfg(feature = "aes256")]
        methods.push(self::aes());
        #[cfg(not(feature = "aes256"))]
        unreachable!("AES cases need the aes256 feature");
    }
    methods.push(match comp {
        None => EncoderConfiguration::new(EncoderMethod::COPY),
        Some(Comp::Lzma2(level)) => Lzma2Options::from_level(level).into(),
        #[cfg(any(feature = "zstd", feature = "mzstd"))]
        Some(Comp::Zstd(level)) => encoder_options::ZstandardOptions::from_level(level).into(),
    });
    methods
}

fn entry_for(name: &str, size: u64, times: bool, index: u64) -> ArchiveEntry {
    let mut entry = ArchiveEntry::new_file(name);
    entry.size = size;
    if times {
        entry.has_last_modified_date = true;
        entry.last_modified_date = NtTime::new(133_000_000_000_000_000 + index * 10_000_000);
        entry.has_windows_attributes = true;
        entry.windows_attributes = 0x20;
    }
    entry
}

// ---------------------------------------------------------------- output

/// An output the test can reach while a writer owns it, as a file is: the
/// coded folders go in at their offset before the stored ones are written,
/// and a crash leaves the bytes written so far.
#[derive(Clone, Default)]
struct Shared(Rc<RefCell<Cursor<Vec<u8>>>>);

impl Shared {
    fn with(bytes: Vec<u8>) -> Self {
        Self(Rc::new(RefCell::new(Cursor::new(bytes))))
    }

    fn put(&self, at: u64, bytes: &[u8]) {
        let mut cursor = self.0.borrow_mut();
        let back = cursor.position();
        cursor.set_position(at);
        cursor.write_all(bytes).unwrap();
        cursor.set_position(back);
    }

    fn bytes(&self) -> Vec<u8> {
        self.0.borrow().get_ref().clone()
    }
}

impl Write for Shared {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Seek for Shared {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        self.0.borrow_mut().seek(to)
    }
}

// ---------------------------------------------------------------- shapes

struct Case {
    name: &'static str,
    stored: Vec<(String, Content)>,
    /// Each group is one coded folder, solid when it has several members.
    compressed: Vec<(Comp, Vec<(String, Content)>)>,
    empty_files: Vec<String>,
    dirs: Vec<String>,
    aes: bool,
    encrypt_header: bool,
    times: bool,
}

fn cases() -> Vec<Case> {
    let s = |n: &str| n.to_string();
    #[cfg(any(feature = "zstd", feature = "mzstd"))]
    let zstd = Comp::Zstd(3);
    #[cfg(not(any(feature = "zstd", feature = "mzstd")))]
    let zstd = Comp::Lzma2(1);
    vec![
        Case {
            name: "1-mkv-srt",
            stored: vec![(s("Movie.2024.1080p.mkv"), Content::Random(4_000_000, 1))],
            compressed: vec![(
                Comp::Lzma2(5),
                vec![(s("Movie.2024.1080p.en.srt"), Content::Text(80_000, 2))],
            )],
            empty_files: vec![],
            dirs: vec![],
            aes: false,
            encrypt_header: false,
            times: false,
        },
        Case {
            name: "2-mkv-srt-aes",
            stored: vec![(s("Movie.2024.1080p.mkv"), Content::Random(4_000_001, 3))],
            compressed: vec![(
                Comp::Lzma2(5),
                vec![(s("Movie.2024.1080p.en.srt"), Content::Text(80_003, 4))],
            )],
            empty_files: vec![],
            dirs: vec![],
            aes: true,
            encrypt_header: false,
            times: false,
        },
        Case {
            name: "3-aes-encrypted-header",
            stored: vec![
                (s("Show.S01E01.mkv"), Content::Random(1_340_037, 5)),
                (s("Show.S01E02.mkv"), Content::Random(16_383, 6)),
            ],
            compressed: vec![
                (
                    Comp::Lzma2(9),
                    vec![(s("Show.S01E01.srt"), Content::Text(50_000, 7))],
                ),
                (
                    Comp::Lzma2(1),
                    vec![(s("Show.nfo"), Content::Text(9_999, 8))],
                ),
            ],
            empty_files: vec![s("empty.txt")],
            dirs: vec![s("Extras")],
            aes: true,
            encrypt_header: true,
            times: false,
        },
        Case {
            name: "4-many-unicode",
            stored: (0..3)
                .map(|i| {
                    (
                        format!("Disc {i}/Fiłm — 日本語 {i}.mkv"),
                        Content::Random(100_000 + i * 4099, 10 + i as u64),
                    )
                })
                .collect(),
            compressed: (0..300)
                .map(|i| {
                    (
                        Comp::Lzma2(5),
                        vec![(
                            format!("Subs/语言 {i:03}/track.{i}.srt"),
                            Content::Text(2_000 + i * 37, 100 + i as u64),
                        )],
                    )
                })
                .collect(),
            empty_files: vec![],
            dirs: vec![s("Subs")],
            aes: false,
            encrypt_header: false,
            times: false,
        },
        Case {
            name: "5-empties-and-dirs",
            stored: vec![(s("a/b/c/video.mkv"), Content::Random(127, 20))],
            compressed: vec![(
                Comp::Lzma2(9),
                vec![(s("a/readme.txt"), Content::Text(4_000, 21))],
            )],
            empty_files: (0..17).map(|i| format!("a/empty{i}.dat")).collect(),
            dirs: (0..9)
                .map(|i| format!("d{i}/sub"))
                .chain([s("a"), s("a/b"), s("a/b/c")])
                .collect(),
            aes: false,
            encrypt_header: false,
            times: false,
        },
        Case {
            name: "6-store-only-varint-edges",
            stored: [127usize, 128, 16_383, 16_384, 2_097_151, 2_097_152]
                .iter()
                .enumerate()
                .map(|(i, &n)| (format!("part{i}.bin"), Content::Random(n, 30 + i as u64)))
                .collect(),
            compressed: vec![],
            empty_files: vec![],
            dirs: vec![],
            aes: false,
            encrypt_header: false,
            times: false,
        },
        Case {
            name: "7-times-attrs-solid",
            stored: vec![(s("Movie.mkv"), Content::Random(1_000_000, 40))],
            compressed: vec![(
                Comp::Lzma2(5),
                (0..12)
                    .map(|i| {
                        (
                            format!("Subs/{i}.srt"),
                            Content::Text(30_000 + i * 11, 50 + i as u64),
                        )
                    })
                    .collect(),
            )],
            empty_files: vec![s("blank.txt")],
            dirs: vec![s("Subs")],
            aes: false,
            encrypt_header: false,
            times: true,
        },
        Case {
            name: "8-aes-encheader-varint-edges",
            stored: [16_367usize, 16_368, 16_369, 2_097_136, 2_097_137]
                .iter()
                .enumerate()
                .map(|(i, &n)| (format!("p{i}.bin"), Content::Random(n, 60 + i as u64)))
                .collect(),
            compressed: vec![(zstd, vec![(s("x.srt"), Content::Text(16_000, 70))])],
            empty_files: vec![s("z.txt")],
            dirs: vec![],
            aes: true,
            encrypt_header: true,
            times: true,
        },
        Case {
            name: "9-aes-encheader-varint-edges-lzma2",
            stored: [16_367usize, 16_368, 16_369, 2_097_136, 2_097_137]
                .iter()
                .enumerate()
                .map(|(i, &n)| (format!("p{i}.bin"), Content::Random(n, 60 + i as u64)))
                .collect(),
            compressed: vec![(
                Comp::Lzma2(5),
                vec![(s("x.srt"), Content::Text(16_000, 70))],
            )],
            empty_files: vec![s("z.txt")],
            dirs: vec![s("d")],
            aes: true,
            encrypt_header: true,
            times: true,
        },
        Case {
            name: "10-aes-plainheader-empties",
            stored: vec![(s("v.mkv"), Content::Random(1_000_000, 80))],
            compressed: vec![(
                Comp::Lzma2(3),
                vec![(s("v.srt"), Content::Text(120_000, 81))],
            )],
            empty_files: (0..5).map(|i| format!("e{i}")).collect(),
            dirs: (0..4).map(|i| format!("dir{i}")).collect(),
            aes: true,
            encrypt_header: false,
            times: false,
        },
    ]
}

fn writer_for<W: Write + Seek>(output: W, case: &Case) -> ArchiveWriter<W> {
    let mut writer = ArchiveWriter::new(output).unwrap();
    configure(&mut writer, case.aes, case.encrypt_header);
    writer
}

fn configure<W: Write + Seek>(writer: &mut ArchiveWriter<W>, aes: bool, encrypt_header: bool) {
    writer.set_content_methods(methods(None, aes));
    writer.set_store_header(true);
    writer.set_encrypt_header(encrypt_header);
    writer.set_aes_iv_seed(Some(SEED));
}

fn empty_entry(name: &str, times: bool) -> ArchiveEntry {
    let mut entry = ArchiveEntry::new_file(name);
    if times {
        entry.has_last_modified_date = true;
        entry.last_modified_date = NtTime::new(133_000_000_000_000_000);
        entry.has_windows_attributes = true;
        entry.windows_attributes = 0x20;
    }
    entry
}

/// A coded folder's entries, and a reader for each.
type BlockInput = (Vec<ArchiveEntry>, Vec<SourceReader<Cursor<Vec<u8>>>>);

/// One coded folder's entries and readers, its first entry at `index`.
fn block_input(members: &[(String, Content)], times: bool, index: u64) -> BlockInput {
    members
        .iter()
        .enumerate()
        .map(|(i, (name, content))| {
            let bytes = content.bytes();
            (
                entry_for(name, bytes.len() as u64, times, index + i as u64),
                SourceReader::new(Cursor::new(bytes)),
            )
        })
        .unzip()
}

struct Posted {
    bytes: Vec<u8>,
    predicted: PredictedSize,
    /// Where the coded folders start: after the stored ones.
    coded_at: u64,
    /// Their length.
    coded_len: u64,
    expected: Vec<(String, Vec<u8>)>,
}

/// Writes `case` in posting order: the coded folders are coded first, into a
/// staging buffer, and placed at their offset; the length is predicted; the
/// stored entries are written from the start a piece at a time; then the
/// coded folders are recorded where they already are.
fn post(case: &Case) -> Posted {
    let mut expected = Vec::new();
    let stored: Vec<(String, Vec<u8>)> = case
        .stored
        .iter()
        .map(|(name, content)| (name.clone(), content.bytes()))
        .collect();
    expected.extend(stored.iter().cloned());

    let mut staged = Vec::new();
    let mut blocks = Vec::new();
    let mut index = stored.len() as u64;
    for (comp, members) in &case.compressed {
        let (entries, readers) = block_input(members, case.times, index);
        for (name, content) in members {
            expected.push((name.clone(), content.bytes()));
        }
        let before = staged.len() as u64;
        let block = stream_block(
            Arc::new(methods(Some(*comp), case.aes)),
            entries,
            readers,
            BlockIv::Seeded { seed: SEED, index },
            &mut staged,
        )
        .unwrap();
        assert_eq!(block.record().packed_len(), staged.len() as u64 - before);
        index += members.len() as u64;
        blocks.push(block);
    }

    let stored_entries: Vec<ArchiveEntry> = stored
        .iter()
        .enumerate()
        .map(|(i, (name, bytes))| entry_for(name, bytes.len() as u64, case.times, i as u64))
        .collect();
    let empties: Vec<ArchiveEntry> = case
        .empty_files
        .iter()
        .map(|name| empty_entry(name, case.times))
        .collect();
    let dirs: Vec<ArchiveEntry> = case
        .dirs
        .iter()
        .map(|name| ArchiveEntry::new_directory(name))
        .collect();
    for name in &case.empty_files {
        expected.push((name.clone(), Vec::new()));
    }

    let output = Shared::default();
    let mut writer = writer_for(output.clone(), case);
    let planned: Vec<PlannedEntry<'_>> = stored_entries
        .iter()
        .map(PlannedEntry::Stored)
        .chain(blocks.iter().map(PlannedEntry::Block))
        .chain(empties.iter().chain(&dirs).map(PlannedEntry::Unstreamed))
        .collect();
    let predicted = writer.predict_size(&planned).unwrap();
    let coded_at = 32
        + stored_entries
            .iter()
            .map(|entry| writer.stored_packed_len(entry.size).unwrap())
            .sum::<u64>();
    output.put(coded_at, &staged);

    for (entry, (_, bytes)) in stored_entries.iter().zip(&stored) {
        writer.start_stored_entry(entry.clone()).unwrap();
        for piece in bytes.chunks(100_003) {
            writer.write_stored(piece).unwrap();
        }
        writer.finish_stored_entry().unwrap();
    }
    for block in blocks {
        writer.push_streamed_block(block).unwrap();
    }
    for entry in empties.into_iter().chain(dirs) {
        writer.push_archive_entry::<&[u8]>(entry, None).unwrap();
    }
    writer.finish().unwrap();
    Posted {
        bytes: output.bytes(),
        predicted,
        coded_at,
        coded_len: staged.len() as u64,
        expected,
    }
}

/// `case` written in order with the existing calls: `push_archive_entry`
/// for the stored entries and `prepare_block_with_iv` for the coded ones.
fn sequential(case: &Case) -> Vec<u8> {
    let mut writer = writer_for(Cursor::new(Vec::new()), case);
    for (i, (name, content)) in case.stored.iter().enumerate() {
        let bytes = content.bytes();
        let entry = entry_for(name, bytes.len() as u64, case.times, i as u64);
        writer
            .push_archive_entry(entry, Some(Cursor::new(bytes)))
            .unwrap();
    }
    let mut index = case.stored.len() as u64;
    for (comp, members) in &case.compressed {
        let (entries, readers) = block_input(members, case.times, index);
        let block = prepare_block_with_iv(
            Arc::new(methods(Some(*comp), case.aes)),
            entries,
            readers,
            BlockIv::Seeded { seed: SEED, index },
        )
        .unwrap();
        index += members.len() as u64;
        writer.push_prepared_block(block).unwrap();
    }
    for name in &case.empty_files {
        writer
            .push_archive_entry::<&[u8]>(empty_entry(name, case.times), None)
            .unwrap();
    }
    for name in &case.dirs {
        writer
            .push_archive_entry::<&[u8]>(ArchiveEntry::new_directory(name), None)
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn assert_reads(bytes: &[u8], expected: &[(String, Vec<u8>)], aes: bool, label: &str) {
    let mut reader = ArchiveReader::new(Cursor::new(bytes.to_vec()), password(aes)).unwrap();
    for (name, data) in expected {
        let got = reader.read_file(name).unwrap();
        assert!(&got == data, "{label}: {name} reads back different bytes");
    }
}

/// Is the `7zz` oracle available? With `SEVENZ_TURBO_7ZZ_REQUIRED` set, a
/// missing one fails the test rather than skipping it.
fn have_7zz() -> bool {
    let found = std::process::Command::new("7zz")
        .arg("i")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(
        found || std::env::var_os("SEVENZ_TURBO_7ZZ_REQUIRED").is_none(),
        "SEVENZ_TURBO_7ZZ_REQUIRED is set but 7zz does not run"
    );
    found
}

/// `7zz t` on the archive, when the oracle is on `PATH`. Never fetched.
fn seven_zz_tests(bytes: &[u8], aes: bool, label: &str) {
    if !have_7zz() {
        eprintln!("skipping 7zz t for {label}: 7zz is not on PATH");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("{label}.7z"));
    std::fs::write(&path, bytes).unwrap();
    let mut command = std::process::Command::new("7zz");
    command.arg("t");
    #[cfg(feature = "aes256")]
    command.arg(if aes {
        format!("-p{PASSWORD}")
    } else {
        "-p".into()
    });
    #[cfg(not(feature = "aes256"))]
    command.arg(if aes { unreachable!() } else { "-p" });
    let out = command.arg(&path).output().unwrap();
    assert!(
        out.status.success(),
        "{label}: 7zz t failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn check_case(case: &Case) {
    let posted = post(case);
    let len = posted.bytes.len() as u64;
    assert_eq!(
        posted.predicted.total_len(),
        len,
        "{}: total length",
        case.name
    );
    let end_at = 32 + u64::from_le_bytes(posted.bytes[12..20].try_into().unwrap());
    assert!(
        posted.coded_at <= end_at,
        "{}: coded folders after stored",
        case.name
    );
    assert_eq!(
        len - posted.predicted.end_header_len(),
        posted.coded_at + posted.coded_len,
        "{}: the end header follows the coded folders",
        case.name
    );
    let header_len = u64::from_le_bytes(posted.bytes[20..28].try_into().unwrap());
    assert_eq!(
        end_at + header_len,
        len,
        "{}: end header ends the file",
        case.name
    );
    if !case.encrypt_header || !case.aes {
        assert_eq!(
            posted.predicted.end_header_len(),
            header_len,
            "{}: end header length",
            case.name
        );
    } else {
        // The encrypted header's pack stream comes before its record.
        assert!(
            posted.predicted.end_header_len() > header_len,
            "{}",
            case.name
        );
    }
    let reference = sequential(case);
    assert!(
        posted.bytes == reference,
        "{}: posting order wrote other bytes than push_archive_entry and push_prepared_block",
        case.name
    );
    assert_reads(&posted.bytes, &posted.expected, case.aes, case.name);
    #[cfg(any(feature = "zstd", feature = "mzstd"))]
    if case
        .compressed
        .iter()
        .any(|(comp, _)| matches!(comp, Comp::Zstd(_)))
    {
        eprintln!(
            "skipping 7zz t for {}: 7-Zip has no Zstandard coder",
            case.name
        );
        return;
    }
    seven_zz_tests(&posted.bytes, case.aes, case.name);
}

#[test]
fn every_shape_is_predicted_exactly_and_reads_back() {
    for case in cases() {
        if case.aes && cfg!(not(feature = "aes256")) {
            eprintln!("skipping {}: needs the aes256 feature", case.name);
            continue;
        }
        check_case(&case);
    }
}

#[test]
fn a_prediction_does_not_depend_on_what_the_files_hold() {
    let shape = |seed: u64| Case {
        name: "content",
        stored: vec![(String::from("a.bin"), Content::Random(70_001, seed))],
        compressed: vec![],
        empty_files: vec![],
        dirs: vec![],
        aes: cfg!(feature = "aes256"),
        encrypt_header: true,
        times: false,
    };
    let one = post(&shape(1));
    let two = post(&shape(2));
    assert_ne!(one.bytes, two.bytes);
    assert_eq!(one.predicted, two.predicted);
    assert_eq!(one.bytes.len(), two.bytes.len());
}

#[test]
fn a_prediction_needs_the_stored_header() {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_content_methods(methods(None, false));
    assert!(writer.predict_size(&[]).is_err());
}

#[test]
fn a_stored_entry_needs_stored_methods() {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_content_methods(methods(Some(Comp::Lzma2(1)), false));
    assert!(
        writer
            .start_stored_entry(ArchiveEntry::new_file("a"))
            .is_err()
    );
    assert!(writer.stored_packed_len(1).is_err());
}

#[test]
fn nothing_else_is_pushed_while_a_stored_entry_is_open() {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_content_methods(methods(None, false));
    writer
        .start_stored_entry(ArchiveEntry::new_file("a"))
        .unwrap();
    writer.write_stored(b"abc").unwrap();
    assert!(
        writer
            .push_archive_entry::<&[u8]>(ArchiveEntry::new_file("b"), None)
            .is_err()
    );
    assert!(writer.predict_size(&[]).is_err());
    let entry = writer.finish_stored_entry().unwrap();
    assert_eq!((entry.size, entry.crc), (3, u64::from(crc32(b"abc"))));
    assert!(writer.finish_stored_entry().is_err());
    writer.finish().unwrap();
}

// ---------------------------------------------------------------- streaming

#[test]
fn stream_block_writes_what_prepare_block_writes() {
    for aes in [false, cfg!(feature = "aes256")] {
        for comp in [Comp::Lzma2(1), Comp::Lzma2(6)] {
            let members = [
                (String::from("a.srt"), Content::Text(300_000, 1)),
                (String::from("b.bin"), Content::Random(70_000, 2)),
                (String::from("c.srt"), Content::Text(5, 3)),
            ];
            let iv = BlockIv::Seeded {
                seed: SEED,
                index: 7,
            };
            let (entries, readers) = block_input(&members, true, 7);
            let mut streamed = Vec::new();
            let block = stream_block(
                Arc::new(methods(Some(comp), aes)),
                entries,
                readers,
                iv,
                &mut streamed,
            )
            .unwrap();
            let (entries, readers) = block_input(&members, true, 7);
            let prepared =
                prepare_block_with_iv(Arc::new(methods(Some(comp), aes)), entries, readers, iv)
                    .unwrap();
            assert_eq!(prepared.compressed_len(), streamed.len());

            // The same block pushed either way gives the same archive.
            let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
            configure(&mut writer, aes, true);
            writer.push_prepared_block(prepared).unwrap();
            let one = writer.finish().unwrap().into_inner();

            // The coded bytes are in place before the record is pushed.
            let output = Shared::default();
            output.put(32, &streamed);
            let mut writer = ArchiveWriter::new(output.clone()).unwrap();
            configure(&mut writer, aes, true);
            writer.push_streamed_block(block).unwrap();
            writer.finish().unwrap();
            let two = output.bytes();
            assert!(one == two, "aes {aes}: archives differ");
            let expected: Vec<(String, Vec<u8>)> = members
                .iter()
                .map(|(name, content)| (name.clone(), content.bytes()))
                .collect();
            assert_reads(&two, &expected, aes, "stream_block");
        }
    }
}

/// An output that refuses any write larger than `limit`, and notes how far
/// the input had been read when it first got bytes.
struct Bounded {
    limit: usize,
    len: u64,
    read: Rc<Cell<u64>>,
    read_at_first_write: Option<u64>,
}

impl Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() > self.limit {
            return Err(std::io::Error::other(format!(
                "a write of {} bytes: the folder was buffered",
                buf.len()
            )));
        }
        self.read_at_first_write.get_or_insert(self.read.get());
        self.len += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Counted {
    inner: Cursor<Vec<u8>>,
    read: Rc<Cell<u64>>,
}

impl Read for Counted {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read.set(self.read.get() + n as u64);
        Ok(n)
    }
}

#[test]
fn stream_block_never_holds_the_whole_folder() {
    const LEN: usize = 24 << 20;
    // One write never passes a few LZMA2 chunks, whatever the folder's size.
    const LIMIT: usize = 4 << 20;
    for aes in [false, cfg!(feature = "aes256")] {
        let read = Rc::new(Cell::new(0));
        let mut entry = ArchiveEntry::new_file("big.bin");
        entry.size = LEN as u64;
        let reader = SourceReader::new(Counted {
            inner: Cursor::new(random_bytes(LEN, 9)),
            read: Rc::clone(&read),
        });
        let mut out = Bounded {
            limit: LIMIT,
            len: 0,
            read: Rc::clone(&read),
            read_at_first_write: None,
        };
        let block = stream_block(
            Arc::new(methods(Some(Comp::Lzma2(1)), aes)),
            vec![entry],
            vec![reader],
            BlockIv::Seeded {
                seed: SEED,
                index: 0,
            },
            &mut out,
        )
        .unwrap();
        assert_eq!(block.record().packed_len(), out.len);
        assert_eq!(block.record().unpack_size(), LEN as u64);
        assert!(out.len > LIMIT as u64 * 4, "random input stays large");
        let first = out.read_at_first_write.unwrap();
        assert!(
            first < LEN as u64 / 2,
            "aes {aes}: the output got its first bytes only after {first} of {LEN} input bytes"
        );
    }
}

// ---------------------------------------------------------------- seeded IVs

#[cfg(feature = "aes256")]
#[test]
fn seeded_block_ivs_repeat_and_differ_by_index() {
    let code = |index: u64| {
        let members = [(String::from("a.srt"), Content::Text(40_000, 1))];
        let (entries, readers) = block_input(&members, false, index);
        let mut out = Vec::new();
        let block = stream_block(
            Arc::new(methods(Some(Comp::Lzma2(5)), true)),
            entries,
            readers,
            BlockIv::Seeded { seed: SEED, index },
            &mut out,
        )
        .unwrap();
        (out, block.record().coders().to_vec())
    };
    let (one, coders_one) = code(3);
    let (two, coders_two) = code(3);
    assert_eq!(one, two);
    assert_eq!(coders_one, coders_two);
    let (three, coders_three) = code(4);
    assert_ne!(one, three);
    assert_ne!(
        coders_one, coders_three,
        "the IV is in the coder properties"
    );
    // Only the IV differs between the two folders' coders.
    let differing = coders_one
        .iter()
        .zip(&coders_three)
        .filter(|(a, b)| a != b)
        .count();
    assert!((1..=16).contains(&differing), "{differing} bytes differ");
}

// ---------------------------------------------------------------- resume

const RESUME_LEN: usize = 200_005;

fn resume_parts() -> (Vec<u8>, Vec<u8>, Vec<(String, Content)>) {
    let first = random_bytes(33_333, 11);
    let second = random_bytes(RESUME_LEN, 12);
    let coded = vec![(String::from("tail.srt"), Content::Text(20_000, 13))];
    (first, second, coded)
}

/// Writes the resume fixture; when `stop` is given, stops in the second
/// stored entry after that many bytes, takes a checkpoint, drops the writer
/// as a crash would, and carries on with a new writer from the checkpoint.
/// Returns the archive and the second entry's CRC.
fn resume_fixture(aes: bool, stop: Option<usize>) -> (Vec<u8>, u64) {
    let (first, second, coded) = resume_parts();
    let mut staged = Vec::new();
    let block = stream_block(
        Arc::new(methods(Some(Comp::Lzma2(5)), aes)),
        block_input(&coded, false, 2).0,
        block_input(&coded, false, 2).1,
        BlockIv::Seeded {
            seed: SEED,
            index: 2,
        },
        &mut staged,
    )
    .unwrap();

    let output = Shared::default();
    let mut writer = ArchiveWriter::new(output.clone()).unwrap();
    configure(&mut writer, aes, true);
    let coded_at = 32
        + writer.stored_packed_len(first.len() as u64).unwrap()
        + writer.stored_packed_len(second.len() as u64).unwrap();
    output.put(coded_at, &staged);
    writer
        .start_stored_entry(ArchiveEntry::new_file("first.bin"))
        .unwrap();
    writer.write_stored(&first).unwrap();
    writer.finish_stored_entry().unwrap();
    writer
        .start_stored_entry(ArchiveEntry::new_file("second.bin"))
        .unwrap();

    if let Some(stop) = stop {
        // Odd-sized pieces up to the stop point.
        let mut done = 0;
        while done < stop {
            let n = (stop - done).min(7_777);
            writer.write_stored(&second[done..done + n]).unwrap();
            done += n;
        }
        let progress = writer.stored_progress().unwrap();
        assert_eq!(progress.plaintext_len(), stop as u64);
        assert_eq!(progress.crc(), crc32(&second[..stop]), "CRC at {stop}");
        let checkpoint = writer.checkpoint().unwrap();
        drop(writer);

        // The output after a crash: what the checkpoint counts, then junk
        // that the resumed writer writes over.
        let end = 32 + writer_packed(aes, first.len()) + stop as u64;
        let mut crashed = output.bytes();
        crashed.truncate(end as usize);
        crashed.extend_from_slice(&[0xA5; 100]);
        let output = Shared::with(crashed);
        output.put(coded_at, &staged);

        // Through plain parts, as a caller would save and load them.
        let (entries, blocks, seed, open) = checkpoint.into_parts();
        let (open_entry, progress) = open.unwrap();
        let progress = StoredProgress::new(
            progress.plaintext_len(),
            progress.crc(),
            progress.packed_crc(),
            progress.last_block(),
        );
        let blocks: Vec<BlockRecord> = blocks
            .iter()
            .map(|b| {
                BlockRecord::new(
                    b.coders().to_vec(),
                    b.unpack_sizes().to_vec(),
                    b.crc(),
                    b.packed_len(),
                    b.packed_crc(),
                    b.sub_stream_sizes().to_vec(),
                    b.sub_stream_crcs().to_vec(),
                )
                .unwrap()
            })
            .collect();
        let checkpoint = WriterCheckpoint::new(entries, blocks, seed, Some((open_entry, progress)));
        let mut writer =
            ArchiveWriter::resume(output.clone(), methods(None, aes), checkpoint).unwrap();
        configure(&mut writer, aes, true);
        assert_eq!(
            writer.stored_progress().unwrap().plaintext_len(),
            stop as u64
        );
        return finish_fixture(writer, output, &second[stop..], block);
    }
    finish_fixture(writer, output, &second, block)
}

fn writer_packed(aes: bool, len: usize) -> u64 {
    if aes {
        (len as u64).next_multiple_of(16)
    } else {
        len as u64
    }
}

fn finish_fixture(
    mut writer: ArchiveWriter<Shared>,
    output: Shared,
    rest: &[u8],
    block: StreamedBlock,
) -> (Vec<u8>, u64) {
    for piece in rest.chunks(10_001) {
        writer.write_stored(piece).unwrap();
    }
    let crc = writer.finish_stored_entry().unwrap().crc;
    writer.push_streamed_block(block).unwrap();
    writer
        .push_archive_entry::<&[u8]>(ArchiveEntry::new_file("empty"), None)
        .unwrap();
    writer.finish().unwrap();
    (output.bytes(), crc)
}

fn check_resume(aes: bool) {
    let (whole, crc) = resume_fixture(aes, None);
    let (first, second, coded) = resume_parts();
    assert_eq!(crc, u64::from(crc32(&second)));
    let mut expected = vec![
        (String::from("first.bin"), first),
        (String::from("second.bin"), second),
    ];
    expected.extend(coded.iter().map(|(n, c)| (n.clone(), c.bytes())));
    expected.push((String::from("empty"), Vec::new()));
    assert_reads(&whole, &expected, aes, "unbroken");
    seven_zz_tests(&whole, aes, if aes { "resume-aes" } else { "resume" });

    let last_block = RESUME_LEN / 16 * 16;
    for stop in [0, 16, 4096, 7_777 * 3 + 1, RESUME_LEN / 32 * 16, last_block] {
        let stop = if aes { stop / 16 * 16 } else { stop };
        let (resumed, resumed_crc) = resume_fixture(aes, Some(stop));
        assert_eq!(
            resumed_crc, crc,
            "aes {aes}: member CRC after a stop at {stop}"
        );
        assert!(
            resumed == whole,
            "aes {aes}: the archive resumed at {stop} differs from the unbroken one"
        );
    }
}

#[test]
fn a_stored_entry_resumes_to_the_same_bytes() {
    check_resume(false);
}

#[cfg(feature = "aes256")]
#[test]
fn an_encrypted_stored_entry_resumes_to_the_same_bytes() {
    check_resume(true);
}

#[cfg(feature = "aes256")]
#[test]
fn an_encrypted_stored_entry_holds_back_only_a_partial_block() {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    configure(&mut writer, true, true);
    writer
        .start_stored_entry(ArchiveEntry::new_file("a"))
        .unwrap();
    let data = random_bytes(100, 1);
    writer.write_stored(&data[..20]).unwrap();
    let progress = writer.stored_progress().unwrap();
    assert_eq!(progress.plaintext_len(), 16);
    assert_eq!(progress.crc(), crc32(&data[..16]));
    assert!(progress.last_block().is_some());
    writer.write_stored(&data[20..]).unwrap();
    assert_eq!(writer.stored_progress().unwrap().plaintext_len(), 96);
    let entry = writer.finish_stored_entry().unwrap();
    assert_eq!(entry.size, 100);
    assert_eq!(entry.compressed_size, 112);
}

#[test]
fn a_checkpoint_after_a_block_resumes() {
    for aes in [false, cfg!(feature = "aes256")] {
        let coded = vec![(String::from("x.srt"), Content::Text(30_000, 5))];
        let run = |crash: bool| {
            let mut staged = Vec::new();
            let block = stream_block(
                Arc::new(methods(Some(Comp::Lzma2(5)), aes)),
                block_input(&coded, false, 1).0,
                block_input(&coded, false, 1).1,
                BlockIv::Seeded {
                    seed: SEED,
                    index: 1,
                },
                &mut staged,
            )
            .unwrap();
            let output = Shared::default();
            let mut writer = ArchiveWriter::new(output.clone()).unwrap();
            configure(&mut writer, aes, true);
            let data = random_bytes(5_000, 2);
            let coded_at = 32 + writer.stored_packed_len(data.len() as u64).unwrap();
            output.put(coded_at, &staged);
            writer
                .start_stored_entry(ArchiveEntry::new_file("a.bin"))
                .unwrap();
            writer.write_stored(&data).unwrap();
            writer.finish_stored_entry().unwrap();
            writer.push_streamed_block(block).unwrap();
            let mut writer = if crash {
                let checkpoint = writer.checkpoint().unwrap();
                assert!(checkpoint.open_entry().is_none());
                assert_eq!(checkpoint.blocks().len(), 2);
                assert_eq!(checkpoint.entries().len(), 2);
                drop(writer);
                let mut w =
                    ArchiveWriter::resume(output.clone(), methods(None, aes), checkpoint).unwrap();
                configure(&mut w, aes, true);
                w
            } else {
                writer
            };
            writer
                .push_archive_entry::<&[u8]>(ArchiveEntry::new_directory("d"), None)
                .unwrap();
            writer.finish().unwrap();
            output.bytes()
        };
        assert!(run(false) == run(true), "aes {aes}");
    }
}

#[test]
fn a_checkpoint_after_entries_without_data_resumes() {
    let run = |crash: bool| {
        let output = Shared::default();
        let mut writer = ArchiveWriter::new(output.clone()).unwrap();
        configure(&mut writer, false, true);
        writer
            .push_archive_entries::<&[u8]>(
                vec![
                    ArchiveEntry::new_directory("a"),
                    ArchiveEntry::new_directory("b"),
                ],
                vec![SourceReader::new(&[][..]), SourceReader::new(&[][..])],
            )
            .unwrap();
        let mut writer = if crash {
            let checkpoint = writer.checkpoint().unwrap();
            drop(writer);
            let mut w =
                ArchiveWriter::resume(output.clone(), methods(None, false), checkpoint).unwrap();
            configure(&mut w, false, true);
            w
        } else {
            writer
        };
        writer
            .start_stored_entry(ArchiveEntry::new_file("a.bin"))
            .unwrap();
        writer.write_stored(b"payload").unwrap();
        writer.finish_stored_entry().unwrap();
        writer.finish().unwrap();
        output.bytes()
    };
    let plain = run(false);
    assert!(plain == run(true));
    let archive = Archive::read(&mut Cursor::new(&plain), &Password::empty()).unwrap();
    assert_eq!(archive.files.len(), 3);
}

/// An output that only keeps its position, so an archive may end anywhere.
#[derive(Default)]
struct PositionOnly(u64);

impl std::io::Write for PositionOnly {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl std::io::Seek for PositionOnly {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        self.0 = match to {
            std::io::SeekFrom::Start(at) => at,
            std::io::SeekFrom::Current(by) => self.0.saturating_add_signed(by),
            std::io::SeekFrom::End(by) => 0u64.saturating_add_signed(by),
        };
        Ok(self.0)
    }
}

#[test]
fn a_predicted_length_past_any_file_is_refused() {
    // One stored block that ends 32 bytes short of the largest offset: the
    // packed data fits a u64, the end header after it does not.
    let len = u64::MAX - 64;
    let mut entry = ArchiveEntry::new_file("huge");
    entry.size = len;
    entry.has_stream = true;
    let record = BlockRecord::new(vec![1, 1, 0], vec![len], 0, len, 0, vec![len], vec![0]).unwrap();
    let checkpoint = WriterCheckpoint::new(vec![entry], vec![record], None, None);
    let mut writer = ArchiveWriter::resume(
        PositionOnly::default(),
        vec![EncoderMethod::COPY.into()],
        checkpoint,
    )
    .unwrap();
    writer.set_store_header(true);
    let error = writer.predict_size(&[]).unwrap_err();
    assert!(
        format!("{error:?}").contains("the archive ends past any file"),
        "expected a refusal, got {error:?}"
    );
}

/// Blocks coded with `set_store_incompressible`: the file that does not
/// compress is stored, the others are coded, and the archive reads back here
/// and passes `7zz t`, plain and encrypted.
#[test]
fn a_mixed_archive_that_stores_what_does_not_compress_reads_back() {
    // A later stretch that would compress is stored with the start.
    let mut turns = random_bytes(1_100_000, 93);
    turns.extend(text_bytes(300_000, 94));
    let members = [
        ("Movie.mkv", random_bytes(3_000_001, 90), true),
        ("Movie.srt", text_bytes(400_000, 91), false),
        // Whole AES blocks, so that the chunk headers show in the packed size.
        ("tiny.bin", random_bytes(512, 92), false),
        ("turns.bin", turns, true),
    ];
    let expected: Vec<(String, Vec<u8>)> = members
        .iter()
        .map(|(name, bytes, _)| (name.to_string(), bytes.clone()))
        .collect();
    for aes in [false, cfg!(feature = "aes256")] {
        for threads in [1, 3] {
            let mut options = Lzma2Options::from_level_mt(1, threads, 1 << 20);
            options.set_store_incompressible(true);
            let mut methods = methods(None, aes);
            *methods.last_mut().unwrap() = options.into();
            let methods = Arc::new(methods);

            let output = Shared::default();
            let mut writer = ArchiveWriter::new(output.clone()).unwrap();
            configure(&mut writer, aes, false);
            let mut at = 32;
            for (index, (name, bytes, stored)) in members.iter().enumerate() {
                let mut packed = Vec::new();
                let block = stream_block(
                    Arc::clone(&methods),
                    vec![entry_for(name, bytes.len() as u64, false, 0)],
                    vec![SourceReader::new(bytes.as_slice())],
                    BlockIv::Seeded {
                        seed: SEED,
                        index: index as u64,
                    },
                    &mut packed,
                )
                .unwrap();
                let whole = if aes {
                    bytes.len().next_multiple_of(16)
                } else {
                    bytes.len()
                };
                // LZMA2 adds its chunk headers to what it stores itself.
                assert_eq!(packed.len() == whole, *stored, "{name}, aes {aes}");
                output.put(at, &packed);
                at += packed.len() as u64;
                writer.push_streamed_block(block).unwrap();
            }
            writer.finish().unwrap();
            let label = format!("store-incompressible-{aes}-{threads}");
            assert_reads(&output.bytes(), &expected, aes, &label);
            seven_zz_tests(&output.bytes(), aes, &label);
        }
    }
}

/// A block coded under `set_memory_limit` passes `7zz t` and reads back to the
/// same bytes, whether it is streamed or pushed: one thread's worth or less
/// codes on one thread, and a limit with room for every thread changes nothing.
#[test]
fn a_block_coded_under_a_memory_limit_reads_back() {
    let bytes = text_bytes(3_000_001, 96);
    let expected = [("Movie.srt".to_string(), bytes.clone())];
    let options = |limit: Option<u64>| {
        let mut options = Lzma2Options::from_level_mt(1, 3, 1 << 20);
        if let Some(limit) = limit {
            options.set_memory_limit(limit);
        }
        options
    };
    let entry = || entry_for("Movie.srt", bytes.len() as u64, false, 0);
    let write = |streamed: bool, limit: Option<u64>| {
        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        if streamed {
            let block = prepare_block_with_iv(
                Arc::new(vec![options(limit).into()]),
                vec![entry()],
                vec![SourceReader::new(bytes.as_slice())],
                BlockIv::Random,
            )
            .unwrap();
            writer.push_prepared_block(block).unwrap();
        } else {
            writer.set_content_methods(vec![options(limit).into()]);
            writer
                .push_archive_entry(entry(), Some(bytes.as_slice()))
                .unwrap();
        }
        writer.finish().unwrap().into_inner()
    };
    for streamed in [false, true] {
        let unlimited = write(streamed, None);
        for limit in [0, 1, 1 << 40, u64::MAX] {
            let archive = write(streamed, Some(limit));
            let label = format!("memory-limit-{streamed}-{limit}");
            assert_reads(&archive, &expected, false, &label);
            seven_zz_tests(&archive, false, &label);
            if limit >= 1 << 40 {
                assert!(archive == unlimited, "{label}");
            }
        }
    }
}

/// A file stored by `set_store_incompressible` makes the archive that
/// `write_stored` makes of it, byte for byte.
#[test]
fn a_file_stored_for_its_sample_is_a_stored_entry() {
    let bytes = random_bytes(1_234_567, 95);
    for aes in [false, cfg!(feature = "aes256")] {
        let entry = || entry_for("Movie.mkv", bytes.len() as u64, true, 0);
        let mut stored = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        configure(&mut stored, aes, false);
        stored.start_stored_entry(entry()).unwrap();
        stored.write_stored(&bytes).unwrap();
        stored.finish_stored_entry().unwrap();

        let mut options = Lzma2Options::from_level(3);
        options.set_store_incompressible(true);
        let mut methods = methods(None, aes);
        *methods.last_mut().unwrap() = options.into();
        let block = prepare_block_with_iv(
            Arc::new(methods),
            vec![entry()],
            vec![SourceReader::new(bytes.as_slice())],
            BlockIv::Seeded {
                seed: SEED,
                index: 0,
            },
        )
        .unwrap();
        let mut sampled = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        configure(&mut sampled, aes, false);
        sampled.push_prepared_block(block).unwrap();
        assert!(
            sampled.finish().unwrap().into_inner() == stored.finish().unwrap().into_inner(),
            "aes {aes}"
        );
    }
}

/// Reads at most `most` bytes a call, and fails with `fails` at its end.
struct Pieces<'a> {
    bytes: &'a [u8],
    most: usize,
    fails: Option<std::io::ErrorKind>,
}

impl Read for Pieces<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let len = buf.len().min(self.most);
        match (self.bytes.read(&mut buf[..len])?, self.fails) {
            (0, Some(kind)) => Err(kind.into()),
            (n, _) => Ok(n),
        }
    }
}

/// How [`push_members`] pushes, each member a folder of its own.
#[derive(Clone, Copy, Debug)]
enum Push {
    Local,
    Send,
    /// `push_archive_entries_non_solid` on this many threads.
    NonSolid(u32),
}

/// Pushes `members` in reads of at most `most` bytes, each declaring the size
/// `declared` gives for its length.
fn push_members<W: Write + Seek>(
    writer: &mut ArchiveWriter<W>,
    push: Push,
    members: &[(String, Vec<u8>)],
    declared: fn(usize) -> u64,
    most: usize,
) -> Result<(), Error> {
    let entry =
        |(name, bytes): &(String, Vec<u8>)| entry_for(name, declared(bytes.len()), false, 0);
    let source = |bytes| Pieces {
        bytes,
        most,
        fails: None,
    };
    if let Push::NonSolid(threads) = push {
        let entries = members.iter().map(entry).collect();
        let open = |at: usize, _: &ArchiveEntry| Ok(Some(source(&members[at].1)));
        writer.push_archive_entries_non_solid(entries, open, threads)?;
        return Ok(());
    }
    for member in members {
        let source = Some(source(&member.1));
        match push {
            Push::Send => writer.push_archive_entry_send(entry(member), source)?,
            _ => writer.push_archive_entry(entry(member), source)?,
        };
    }
    Ok(())
}

/// `options`, asked to store what looks incompressible.
fn storing(options: &Lzma2Options) -> Lzma2Options {
    let mut options = options.clone();
    options.set_store_incompressible(true);
    options
}

/// `coder` alone, or with AES after it.
fn chain(coder: EncoderConfiguration, aes: bool) -> Vec<EncoderConfiguration> {
    let mut methods = methods(None, aes);
    *methods.last_mut().unwrap() = coder;
    methods
}

/// On every non-solid route, `set_store_incompressible` makes the folder that
/// COPY makes of a file that looks incompressible, and the folder coded
/// without the option of any other: whatever the threads, whatever size is
/// declared, and from short reads and full ones.
#[test]
fn a_non_solid_push_stores_what_does_not_compress() {
    // Stored with its start, though the rest would compress.
    let mut turns = random_bytes(1_100_000, 101);
    turns.extend(text_bytes(300_000, 102));
    let mut late = text_bytes(300_000, 103);
    late.extend(random_bytes(1_100_000, 104));
    let (members, stored): (Vec<(String, Vec<u8>)>, Vec<bool>) = [
        ("Movie.mkv", random_bytes(2_500_001, 100), true),
        ("Movie.srt", text_bytes(1_300_000, 105), false),
        ("turns.bin", turns, true),
        ("late.bin", late, false),
        // On either side of what is read ahead, and of one chunk.
        ("sample.bin", random_bytes(1 << 20, 106), true),
        ("longer.bin", random_bytes((1 << 20) + 1, 107), true),
        ("chunk.bin", random_bytes(1 << 16, 108), true),
        ("short.bin", random_bytes((1 << 16) - 1, 109), false),
        ("empty.bin", Vec::new(), false),
    ]
    .into_iter()
    .map(|(name, bytes, stored)| ((name.to_string(), bytes), stored))
    .unzip();
    type Sized = (&'static str, fn(usize) -> u64, usize);
    let sizes: [Sized; 5] = [
        ("declared", |len| len as u64, usize::MAX),
        ("declared, short reads", |len| len as u64, 70_001),
        ("undeclared", |_| 0, usize::MAX),
        ("declared one byte", |_| 1, usize::MAX),
        ("declared longer", |len| len as u64 + (9 << 20), usize::MAX),
    ];
    let routes = [
        Push::Local,
        Push::Send,
        Push::NonSolid(1),
        Push::NonSolid(4),
    ];
    for aes in [false, cfg!(feature = "aes256")] {
        for options in [
            Lzma2Options::from_level(1),
            Lzma2Options::from_level_mt(1, 3, 1 << 20),
        ] {
            for (size, declared, most) in sizes {
                let mut options = options.clone();
                // That skip passes over a chunk only once all of it is read,
                // and a sample reads further ahead than short reads do.
                options.set_skip_incompressible(most == usize::MAX);
                for push in routes {
                    let label = format!("{push:?}, {size}, aes {aes}");
                    // The same folders, each with its coder picked by hand.
                    let mut expected = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
                    configure(&mut expected, aes, false);
                    let by_hand = match push {
                        Push::NonSolid(_) => Push::Local,
                        other => other,
                    };
                    for (member, &stored) in members.iter().zip(&stored) {
                        let coder = if stored {
                            EncoderMethod::COPY.into()
                        } else {
                            options.clone().into()
                        };
                        expected.set_content_methods(chain(coder, aes));
                        let member = std::slice::from_ref(member);
                        push_members(&mut expected, by_hand, member, declared, most).unwrap();
                    }

                    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
                    configure(&mut writer, aes, false);
                    writer.set_content_methods(chain(storing(&options).into(), aes));
                    push_members(&mut writer, push, &members, declared, most).unwrap();
                    let archive = writer.finish().unwrap().into_inner();
                    // A worker takes a file for one block by the size declared,
                    // and then codes it as one, where a push by itself cuts it.
                    let one_block =
                        size == "declared one byte" && matches!(push, Push::NonSolid(4));
                    if one_block {
                        assert_reads(&archive, &members, aes, &label);
                    } else {
                        assert!(
                            archive == expected.finish().unwrap().into_inner(),
                            "{label}"
                        );
                    }
                    if size == "declared" {
                        assert_reads(&archive, &members, aes, &label);
                        let file = format!("store-incompressible-push-{push:?}-{aes}");
                        seven_zz_tests(&archive, aes, &file);
                    }
                }
            }
        }
    }
}

/// `set_store_incompressible` changes nothing in a solid push, nor where a
/// filter comes before LZMA2.
#[test]
fn a_solid_push_and_a_filtered_one_store_nothing_whole() {
    let bytes = random_bytes(1_200_000, 110);
    let write = |options: Lzma2Options, solid: bool| {
        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        let entry = entry_for("Movie.mkv", bytes.len() as u64, false, 0);
        if solid {
            writer.set_content_methods(vec![options.into()]);
            let source = SourceReader::new(bytes.as_slice());
            writer
                .push_archive_entries(vec![entry], vec![source])
                .unwrap();
        } else {
            let delta = encoder_options::DeltaOptions::from_distance(4);
            writer.set_content_methods(vec![options.into(), delta.into()]);
            writer
                .push_archive_entry(entry, Some(bytes.as_slice()))
                .unwrap();
        }
        writer.finish().unwrap().into_inner()
    };
    let options = Lzma2Options::from_level(1);
    for solid in [false, true] {
        assert!(
            write(storing(&options), solid) == write(options.clone(), solid),
            "solid {solid}"
        );
    }
}

/// One filter before LZMA or LZMA2 writes the same folders on every route and
/// at every thread count, which read back here and pass `7zz t`.
#[test]
fn a_filtered_folder_is_the_same_on_every_route() {
    // Calls among text and noise, so that each filter changes something.
    let mut code = text_bytes(1_900_001, 120);
    for (i, at) in (0..code.len() - 4).step_by(32).enumerate() {
        let call = if i % 2 == 0 { 0xE8 } else { 0x94 };
        code[at..at + 4].copy_from_slice(&[call, i as u8, 0, 0x94]);
    }
    let members: Vec<(String, Vec<u8>)> = [
        ("code.bin", code),
        ("noise.bin", random_bytes(1_200_003, 121)),
        // Shorter than any converter looks ahead, and than a read in place.
        ("three.bin", vec![0xE8, 1, 2]),
        ("short.bin", random_bytes(61, 122)),
        ("empty.bin", Vec::new()),
    ]
    .into_iter()
    .map(|(name, bytes)| (name.to_string(), bytes))
    .collect();
    let filters: [EncoderConfiguration; 3] = [
        EncoderMethod::BCJ_X86_FILTER.into(),
        EncoderMethod::BCJ_ARM64_FILTER.into(),
        encoder_options::DeltaOptions::from_distance(4).into(),
    ];
    let coders: [EncoderConfiguration; 3] = [
        Lzma2Options::from_level(5).into(),
        Lzma2Options::from_level_mt(1, 3, 1 << 20).into(),
        encoder_options::LzmaOptions::from_level(1).into(),
    ];
    for aes in [false, cfg!(feature = "aes256")] {
        for (at, coder) in coders.iter().enumerate() {
            for filter in &filters {
                let label = format!("coder {at}, {}, aes {aes}", filter.method.name());
                let write = |push: Push| {
                    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
                    configure(&mut writer, aes, false);
                    let mut methods = chain(coder.clone(), aes);
                    methods.push(filter.clone());
                    writer.set_content_methods(methods);
                    push_members(&mut writer, push, &members, |len| len as u64, usize::MAX)
                        .unwrap();
                    writer.finish().unwrap().into_inner()
                };
                let archive = write(Push::Local);
                for push in [Push::Send, Push::NonSolid(1), Push::NonSolid(4)] {
                    // A worker codes a folder on one thread, which cuts LZMA2
                    // into no blocks.
                    let same = at != 1 || !matches!(push, Push::NonSolid(4));
                    let other = write(push);
                    assert!(!same || other == archive, "{label}: {push:?}");
                    assert_reads(&other, &members, aes, &label);
                }
                assert_reads(&archive, &members, aes, &label);
                seven_zz_tests(&archive, aes, "filtered");
            }
        }
    }
}

/// A source that fails while its start is looked at leaves nothing in the
/// output, so the writer goes on; one that fails later poisons it.
#[test]
fn a_source_that_fails_in_its_sample_leaves_the_writer_usable() {
    let bytes = random_bytes(3_000_000, 111);
    let methods = || chain(storing(&Lzma2Options::from_level(1)).into(), false);
    for (len, usable) in [(700_000, true), (bytes.len(), false)] {
        let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        writer.set_content_methods(methods());
        let source = Pieces {
            bytes: &bytes[..len],
            most: usize::MAX,
            fails: Some(std::io::ErrorKind::PermissionDenied),
        };
        let entry = entry_for("fails.bin", 4 << 20, false, 0);
        let error = writer.push_archive_entry(entry, Some(source)).unwrap_err();
        let Error::Io(source, message) = error else {
            panic!("not an I/O error: {error}");
        };
        assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(message, "Encode entry:fails.bin");

        let next = [("next.bin".to_string(), bytes.clone())];
        let pushed = push_members(&mut writer, Push::Local, &next, |n| n as u64, usize::MAX);
        assert_eq!(pushed.is_ok(), usable, "{len}");
        if usable {
            let archive = writer.finish().unwrap().into_inner();
            assert_reads(&archive, &next, false, "after a failed sample");
        }
    }
}
