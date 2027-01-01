//! Shared scaffolding for the fuzz targets: a container the fuzzer's bytes can
//! be a header inside, and an allocator that says how much a single run asked
//! for.
//!
//! Each target uses only part of this, so what one leaves unused is not dead.
#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Live bytes and the high-water mark since [`reset_peak`].
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

pub struct CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(live, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size >= layout.size() {
            let grew = new_size - layout.size();
            let live = LIVE.fetch_add(grew, Ordering::Relaxed) + grew;
            PEAK.fetch_max(live, Ordering::Relaxed);
        } else {
            LIVE.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

pub fn reset_peak() {
    PEAK.store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
}

pub fn peak() -> usize {
    PEAK.load(Ordering::Relaxed)
}

const SIGNATURE: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Wraps `next_header` in a container whose signature header describes it
/// truthfully, so the fuzzer spends its time on header structure rather than on
/// guessing a CRC.
pub fn wrap(next_header: &[u8]) -> Vec<u8> {
    wrap_behind(&[], next_header)
}

/// [`wrap`] with `packed` between the signature header and `next_header`.
fn wrap_behind(packed: &[u8], next_header: &[u8]) -> Vec<u8> {
    let mut start = [0u8; 20];
    start[0..8].copy_from_slice(&(packed.len() as u64).to_le_bytes());
    start[8..16].copy_from_slice(&(next_header.len() as u64).to_le_bytes());
    start[16..20].copy_from_slice(&crc32(next_header).to_le_bytes());

    let mut out = Vec::with_capacity(32 + packed.len() + next_header.len());
    out.extend_from_slice(&SIGNATURE);
    out.extend_from_slice(&[0x00, 0x04]);
    out.extend_from_slice(&crc32(&start).to_le_bytes());
    out.extend_from_slice(&start);
    out.extend_from_slice(packed);
    out.extend_from_slice(next_header);
    out
}

/// What a consumer of untrusted archives sets: the structural defaults, plus a
/// budget, because a dictionary is sized by the header too and the default
/// budget is "whatever the caller can afford".
pub fn limits() -> sevenz_turbo::ArchiveLimits {
    sevenz_turbo::ArchiveLimits::memory(64 << 20)
}

/// The ceiling a single run has to stay under. Well above what the limits allow
/// the archive itself (64 MiB of decoder, a header no larger than the input),
/// low enough that a count believed without a bound trips it long before the
/// machine notices.
pub const MAX_RUN_BYTES: usize = 256 << 20;

/// Opens the archive the bytes describe and reads whatever it offers, then says
/// what that cost.
pub fn exercise(bytes: Vec<u8>) {
    use std::io::Read;

    use sevenz_turbo::{ArchiveEntry, ArchiveReader, Password};

    reset_peak();
    if let Ok(mut reader) =
        ArchiveReader::with_limits(std::io::Cursor::new(bytes), Password::empty(), limits())
    {
        let _ = reader.for_each_entries(&mut |_: &ArchiveEntry, rd: &mut dyn std::io::Read| {
            // Bounded: a run that decodes forever is a hang, and the point of
            // the limits is that it cannot.
            let mut sink = std::io::sink();
            let _ = std::io::copy(&mut rd.take(1 << 24), &mut sink);
            Ok(true)
        });
    }
    let peak = peak();
    assert!(
        peak <= MAX_RUN_BYTES,
        "one archive allocated {peak} bytes, above the {MAX_RUN_BYTES}-byte ceiling"
    );
}

/// [`exercise`] through [`sevenz_turbo::ArchiveReader::for_each_entries_unordered`]
/// over a positional source with several threads, so folders the header
/// describes as independent are decoded side by side, then through
/// [`sevenz_turbo::ArchiveReader::for_each_entries_unordered_in`] over every
/// second folder.
pub fn exercise_unordered(bytes: Vec<u8>) {
    use sevenz_turbo::{ArchiveReader, Password, UnorderedEntry};

    reset_peak();
    if let Ok(reader) = ArchiveReader::from_read_at(bytes, Password::empty(), limits()) {
        let mut reader = reader.with_threads(4);
        let _ = reader.entry_order();
        // Bounded as `exercise` bounds each entry: a run that hands over bytes
        // forever is a hang, and the point of the limits is that it cannot.
        let mut handed = 0u64;
        let _ = reader.for_each_entries_unordered(|event| {
            if let UnorderedEntry::Data { bytes, .. } = event {
                handed += bytes.len() as u64;
            }
            Ok(handed <= 1 << 24)
        });

        let blocks = reader.archive().blocks.len();
        let past = reader.for_each_entries_unordered_in(&[blocks], |_| Ok(true));
        assert!(past.is_err(), "a folder past the last one was accepted");
        // Backwards and with the first named twice: neither may matter.
        let chosen: Vec<usize> = (0..blocks)
            .step_by(2)
            .rev()
            .chain((blocks > 0).then_some(0))
            .collect();
        let owner = reader.archive().stream_map.file_block_index.clone();
        let mut handed = 0u64;
        let _ = reader.for_each_entries_unordered_in(&chosen, |event| {
            match event {
                UnorderedEntry::Begin { file_index, .. } => assert!(
                    owner[file_index].is_some_and(|block| block % 2 == 0),
                    "an entry of a folder that was not asked for"
                ),
                UnorderedEntry::Data { bytes, .. } => handed += bytes.len() as u64,
                _ => {}
            }
            Ok(handed <= 1 << 24)
        });
    }
    let peak = peak();
    assert!(
        peak <= MAX_RUN_BYTES,
        "one archive allocated {peak} bytes, above the {MAX_RUN_BYTES}-byte ceiling"
    );
}

/// [`exercise_unordered`] through
/// [`sevenz_turbo::ArchiveReader::for_each_entries_by_offset`] and its `_in`,
/// with the input said to be complete, so an LZMA2 folder's framing is read
/// ahead and its runs decoded side by side. Holds the walk to what it
/// promises: an entry begins once, before its bytes; its pieces lie inside it
/// and are no more than it holds; and nothing of it comes after its end.
pub fn exercise_by_offset(bytes: Vec<u8>, password: sevenz_turbo::Password) {
    use sevenz_turbo::{ArchiveReader, UnorderedEntry};
    use std::collections::HashMap;

    reset_peak();
    if let Ok(reader) = ArchiveReader::from_read_at(bytes, password, limits()) {
        let mut reader = reader.with_threads(4);
        reader.set_input_complete(true);
        let chosen: Vec<usize> = (0..reader.archive().blocks.len()).step_by(2).collect();
        for folders in [None, Some(chosen)] {
            // The size of each entry begun and not ended, and what came of it.
            let mut open: HashMap<usize, (u64, u64)> = HashMap::new();
            let mut begun = vec![false; reader.archive().files.len()];
            let mut handed = 0u64;
            let each = |event: UnorderedEntry<'_>| {
                match event {
                    UnorderedEntry::Begin { file_index, entry } => {
                        assert!(!std::mem::replace(&mut begun[file_index], true));
                        let size = if entry.has_stream { entry.size } else { 0 };
                        open.insert(file_index, (size, 0));
                    }
                    UnorderedEntry::Data {
                        file_index,
                        offset,
                        bytes,
                    } => {
                        let (size, got) = open.get_mut(&file_index).expect("an open entry");
                        let len = bytes.len() as u64;
                        assert!(offset.checked_add(len).is_some_and(|end| end <= *size));
                        *got += len;
                        assert!(*got <= *size, "a piece came twice");
                        handed += len;
                    }
                    UnorderedEntry::End { file_index } => {
                        open.remove(&file_index).expect("an open entry");
                    }
                    _ => {}
                }
                Ok(handed <= 1 << 24)
            };
            let _ = match &folders {
                None => reader.for_each_entries_by_offset(each),
                Some(folders) => reader.for_each_entries_by_offset_in(folders, each),
            };
        }
    }
    let peak = peak();
    assert!(
        peak <= MAX_RUN_BYTES,
        "one archive allocated {peak} bytes, above the {MAX_RUN_BYTES}-byte ceiling"
    );
}

/// Extracts the archive into a directory of its own, which is then removed,
/// with the settings [`exercise_by_offset`] reads it with.
pub fn exercise_extract(bytes: Vec<u8>, password: sevenz_turbo::Password) {
    use sevenz_turbo::ArchiveReader;

    let dest = std::env::temp_dir().join(format!("sevenz-turbo-fuzz-{}", std::process::id()));
    reset_peak();
    // Bounded, because what is decoded is written.
    let limits = limits().with_max_unpack_bytes(1 << 24);
    if let Ok(reader) = ArchiveReader::from_read_at(bytes, password, limits) {
        let mut reader = reader.with_threads(4);
        reader.set_input_complete(true);
        let _ = reader.extract_to(&dest);
    }
    let peak = peak();
    let _ = std::fs::remove_dir_all(&dest);
    assert!(
        peak <= MAX_RUN_BYTES,
        "one extraction allocated {peak} bytes, above the {MAX_RUN_BYTES}-byte ceiling"
    );
}

/// The bytes the chunks of the LZMA2 stream `stream` say they decode to, up to
/// its end or the first chunk that is none.
fn lzma2_output_len(stream: &[u8]) -> u64 {
    let mut output = 0;
    let mut at = 0;
    while let Some(&[control, high, low]) = stream.get(at..at + 3) {
        let low = usize::from(u16::from_be_bytes([high, low]));
        let (unpacked, chunk) = match control {
            1 | 2 => (low + 1, 3 + low + 1),
            0x80.. => {
                let Some(&[high, packed]) = stream.get(at + 3..at + 5) else {
                    break;
                };
                let packed = usize::from(u16::from_be_bytes([high, packed])) + 1;
                let properties = usize::from(control >= 0xC0);
                let unpacked = (usize::from(control & 0x1F) << 16) + low + 1;
                (unpacked, 5 + properties + packed)
            }
            _ => break,
        };
        output += unpacked as u64;
        at += chunk;
    }
    output
}

/// [`exercise_by_offset`] over one file in a folder of LZMA2 above AES-256.
/// The first byte of `data` picks the dictionary and what is wrong with the
/// folder, if anything; the rest is the LZMA2 stream, encrypted here because
/// no fuzzer finds ciphertext that decrypts to framing.
pub fn exercise_by_offset_encrypted(data: &[u8]) {
    use sevenz_turbo::encoder_options::AesEncoderOptions;
    use sevenz_turbo::{ArchiveEntry, ArchiveReader, ArchiveWriter, Password};
    use std::io::Cursor;

    let Some((&how, stream)) = data.split_first() else {
        return;
    };
    if stream.is_empty() {
        return;
    }
    let password = Password::from("fuzz");
    let mut aes = AesEncoderOptions::new(password.clone()).with_num_cycles_power(0);
    // The same input is the same archive every time.
    aes.salt = [1; 16];
    aes.iv = [2; 16];
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_encrypt_header(false);
    writer.set_content_methods(vec![aes.into()]);
    writer
        .push_archive_entry(ArchiveEntry::new_file("f"), Some(stream))
        .unwrap();
    let sealed = writer.finish().unwrap().into_inner();
    let reader = ArchiveReader::from_read_at(sealed.clone(), password.clone(), limits()).unwrap();
    let pack = reader.archive().block_pack_streams(0)[0];
    let packed = &sealed[pack.offset as usize..pack.end() as usize];
    let properties = reader.archive().blocks[0].coders[0].properties();

    let flaw = |bit: u8| u64::from(how >> bit & 1);
    let output = lzma2_output_len(stream).max(1) + flaw(0);
    let decrypted = stream.len() as u64 + 16 * flaw(1);
    let pack_size = packed.len() as u64 - flaw(2);
    let password = if flaw(3) == 1 {
        "other".into()
    } else {
        password
    };

    fn number(header: &mut Vec<u8>, value: u64) {
        header.push(0xFF);
        header.extend_from_slice(&value.to_le_bytes());
    }
    // Header, MainStreamsInfo, PackInfo: one stream at 0, and its size.
    let mut header = vec![0x01, 0x04, 0x06, 0, 1, 0x09];
    number(&mut header, pack_size);
    // End; UnpackInfo, Folder: one, here, of two coders.
    header.extend_from_slice(&[0x00, 0x07, 0x0B, 1, 0, 2]);
    // LZMA2 and its dictionary, then AES and its properties.
    header.extend_from_slice(&[0x21, 0x21, 1, how >> 4]);
    header.extend_from_slice(&[0x24, 0x06, 0xF1, 0x07, 0x01, properties.len() as u8]);
    header.extend_from_slice(properties);
    // The first coder reads the second. What each makes follows.
    header.extend_from_slice(&[0, 1, 0x0C]);
    number(&mut header, output);
    number(&mut header, decrypted);
    // End, End; FilesInfo: one, its name "f"; End, End.
    header.extend_from_slice(&[0, 0, 0x05, 1, 0x11, 5, 0, b'f', 0, 0, 0, 0, 0]);
    let bytes = wrap_behind(packed, &header);
    exercise_by_offset(bytes.clone(), password.clone());
    exercise_extract(bytes, password);
}
