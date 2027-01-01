use super::*;
use std::io::Cursor;

#[test]
fn pulled_headers_match_the_writer_chain_bytes_and_sizes() {
    let chains = [
        vec![EncoderConfiguration::new(EncoderMethod::LZMA)],
        #[cfg(feature = "aes256")]
        vec![
            crate::encoder_options::AesEncoderOptions {
                password: "header-test".into(),
                iv: [0x31; 16],
                salt: [0x72; 16],
                num_cycles_power: 4,
            }
            .into(),
            EncoderConfiguration::new(EncoderMethod::LZMA),
        ],
    ];
    for chain in chains {
        for len in [0, 1, 17, 65_537, 524_289] {
            let raw: Vec<u8> = (0..len).map(|i| (i ^ (i >> 9)) as u8).collect();
            let methods = sized_methods(&Arc::new(chain.clone()), Some(len));
            let mut old = Vec::new();
            let mut old_sizes = Vec::new();
            {
                let mut writer = ArchiveWriter::<Cursor<Vec<u8>>>::create_writer(
                    &methods,
                    &mut old,
                    &mut old_sizes,
                    &mut None,
                    encoder::Bcj2Sides::Threads,
                )
                .unwrap();
                writer.write_all(&raw).unwrap();
                writer.flush().unwrap();
                let _ = writer.write(&[]).unwrap();
            }
            let pulled = encoder::FolderCoder::plan(methods.last().unwrap())
                .unwrap()
                .unwrap();
            let mut new = Vec::new();
            let mut new_sizes = Vec::new();
            let (crc, size) = encode_pulled::<true, _>(
                &methods,
                &pulled,
                &mut encoder::FolderCoder::default(),
                &mut FolderInput::Local(&mut raw.as_slice()),
                &[],
                &mut new,
                &mut new_sizes,
                &mut None,
                encoder::Bcj2Sides::Threads,
                Error::from,
            )
            .unwrap();
            assert_eq!(new, old, "length {len}, methods {}", methods.len());
            assert_eq!(size, len);
            assert_eq!(crc, crc32_of(&raw));
            assert_eq!(
                new_sizes.iter().map(|n| n.get()).collect::<Vec<_>>(),
                old_sizes.iter().map(|n| n.get()).collect::<Vec<_>>()
            );
        }
    }
}
