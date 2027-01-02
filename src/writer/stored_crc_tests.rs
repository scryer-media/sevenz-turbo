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
