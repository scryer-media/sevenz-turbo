use super::*;
use crate::{ArchiveReader, Password, encoder_options::Lzma2Options};
use std::io::Cursor;

#[test]
fn folded_solid_crcs_preserve_pulled_pushed_and_prepared_archives() {
    let parts: Vec<Vec<u8>> = [17, 0, 65_553, 131_079]
        .into_iter()
        .map(|len| (0..len).map(|i| ((i * 29) ^ (i >> 7)) as u8).collect())
        .collect();
    let expected_crc = crc32_of(&parts.concat());
    let methods = [
        EncoderConfiguration::from(EncoderMethod::COPY),
        Lzma2Options::from_level(1).into(),
        Lzma2Options::from_level_mt(5, 4, 1 << 16).into(),
    ];
    for method in methods {
        for known in [false, true] {
            for prepared in [false, true] {
                let entries = parts
                    .iter()
                    .enumerate()
                    .map(|(i, bytes)| {
                        let mut entry = ArchiveEntry::new_file(&format!("member-{i}"));
                        if known {
                            entry.size = bytes.len() as u64;
                        }
                        entry
                    })
                    .collect();
                let readers = parts
                    .iter()
                    .map(|p| SourceReader::new(p.as_slice()))
                    .collect();
                let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
                writer.set_content_methods(vec![method.clone()]);
                if prepared {
                    let block =
                        prepare_block(Arc::new(vec![method.clone()]), entries, readers).unwrap();
                    assert_eq!(block.crc, expected_crc);
                    assert_eq!(block.compressed_crc, crc32_of(&block.compressed));
                    writer.push_prepared_block(block).unwrap();
                } else {
                    writer.push_archive_entries(entries, readers).unwrap();
                    assert_eq!(writer.unpack_info.blocks[0].crc, expected_crc);
                }
                let archive = writer.finish().unwrap().into_inner();
                let mut reader =
                    ArchiveReader::new(Cursor::new(archive), Password::empty()).unwrap();
                for (i, bytes) in parts.iter().enumerate() {
                    assert_eq!(reader.read_file(&format!("member-{i}")).unwrap(), *bytes);
                }
            }
        }
    }
}
