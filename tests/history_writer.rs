#![cfg(feature = "compress")]
use sevenz_turbo::{ArchiveEntry, ArchiveReader, ArchiveWriter, EncoderMethod};
use std::{io::Cursor, process::Command};

const BLOCK: usize = 1 << 22;

#[test]
fn shared_history_and_conventional_folders_interoperate() {
    let mut data = vec![0u8; 3 * BLOCK + 137];
    let mut x = 0x852fd2adu32;
    for c in &mut data[..65536] {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *c = x as u8;
    }
    for i in 1..12 {
        let p = i * (1 << 20);
        data.copy_within(..65536, p);
        data[p..p + 8].copy_from_slice(&(p as u64).to_le_bytes());
    }
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    let entry = writer
        .push_lzma2_with_history(
            ArchiveEntry::new_file("repeat.bin"),
            data.as_slice(),
            2,
            BLOCK,
        )
        .unwrap();
    assert_eq!(entry.size, data.len() as u64);
    assert!(entry.compressed_size < 80000);
    writer
        .push_archive_entry(ArchiveEntry::new_file("ordinary.txt"), Some(&b"tail"[..]))
        .unwrap();
    let archive = writer.finish().unwrap().into_inner();
    let mut reader = ArchiveReader::new(Cursor::new(&archive), "".into()).unwrap();
    let mut names = Vec::new();
    reader
        .for_each_entries(|entry, input| {
            names.push(entry.name().to_owned());
            let mut decoded = Vec::new();
            input.read_to_end(&mut decoded)?;
            if entry.name() == "repeat.bin" {
                assert!(decoded == data)
            } else {
                assert_eq!(decoded, b"tail")
            }
            Ok(true)
        })
        .unwrap();
    assert_eq!(names, ["repeat.bin", "ordinary.txt"]);
    if Command::new("7zz").arg("i").output().is_err()
        && std::env::var_os("SEVENZ_TURBO_7ZZ_REQUIRED").is_none()
    {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.7z");
    std::fs::write(&path, archive).unwrap();
    let test = Command::new("7zz").arg("t").arg(&path).output().unwrap();
    assert!(test.status.success(), "{test:?}");
    let extracted = Command::new("7zz")
        .args(["x", "-so"])
        .arg(path)
        .arg("repeat.bin")
        .output()
        .unwrap();
    assert!(extracted.status.success());
    assert!(extracted.stdout == data);
}

#[test]
fn rejects_custom_chains_without_changing_the_writer() {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_content_methods(vec![EncoderMethod::COPY.into()]);
    assert!(
        writer
            .push_lzma2_with_history(ArchiveEntry::new_file("reject"), &b"value"[..], 2, BLOCK)
            .is_err()
    );
    let entry = writer
        .push_archive_entry(ArchiveEntry::new_file("ordinary"), Some(&b"data"[..]))
        .unwrap();
    assert_eq!(entry.compressed_size, 4);
    writer.finish().unwrap();
}
