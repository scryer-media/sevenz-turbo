use super::*;
use crate::{
    ArchiveReader, Password, encoder_options::AesEncoderOptions, encryption::Aes256Sha256Encoder,
};

fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31) ^ (i >> 7)) as u8).collect()
}

/// However the data is cut into writes, the entry is the ciphertext the
/// gathering encoder makes of it, with the checksums of both sides, and
/// reads back.
#[test]
fn encrypting_in_place_writes_the_encoders_ciphertext() {
    for (len, pieces) in [
        (1, &[1][..]),
        (16, &[16]),
        (1000, &[1, 15, 17, 400]),
        (STORED_CHUNK, &[STORED_CHUNK]),
        (3 * STORED_CHUNK + 5, &[3 * STORED_CHUNK + 5]),
        (
            3 * STORED_CHUNK + 5,
            &[7, STORED_CHUNK, 0, 2 * STORED_CHUNK],
        ),
    ] {
        let plain = bytes(len);
        let mut writer = ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
        writer.set_content_methods(vec![
            AesEncoderOptions::new(Password::new("in place")).into(),
            EncoderMethod::COPY.into(),
        ]);
        writer
            .start_stored_entry(ArchiveEntry::new_file("member"))
            .unwrap();
        let methods = Arc::clone(&writer.stored.as_ref().unwrap().methods);
        let Some(EncoderOptions::Aes(options)) = &methods[0].options else {
            panic!("the first coder is AES");
        };
        let mut expected = Vec::new();
        let mut encoder = Aes256Sha256Encoder::new(&mut expected, options).unwrap();
        encoder.write_all(&plain).unwrap();
        let _ended: usize = encoder.write(&[]).unwrap();
        drop(encoder);

        let mut rest = plain.as_slice();
        for &piece in pieces.iter().cycle() {
            if rest.is_empty() {
                break;
            }
            let (now, later) = rest.split_at(piece.min(rest.len()));
            writer.write_stored(now).unwrap();
            rest = later;
            let progress = writer.stored_progress().unwrap();
            let done = len - rest.len();
            let sealed = done - done % AES_BLOCK as usize;
            assert_eq!(progress.plaintext_len, sealed as u64);
            assert_eq!(progress.crc, crc32_of(&plain[..sealed]));
            assert_eq!(progress.packed_crc, crc32_of(&expected[..sealed]));
        }
        writer.finish_stored_entry().unwrap();
        let archive = writer.finish().unwrap().into_inner();
        let start = SIGNATURE_HEADER_SIZE as usize;
        assert!(
            archive[start..start + expected.len()] == expected,
            "{len} bytes in {pieces:?}"
        );
        let mut reader =
            ArchiveReader::new(std::io::Cursor::new(archive), Password::new("in place")).unwrap();
        assert!(reader.read_file("member").unwrap() == plain);
    }
}

/// The one buffer is sized by the writes, and never past a chunk.
#[test]
fn the_buffer_is_no_larger_than_the_writes_need() {
    let mut pending = Zeroizing::new(Vec::new());
    reserve_pending(&mut pending, 0);
    assert_eq!(pending.capacity(), 0);
    reserve_pending(&mut pending, 1);
    assert!((AES_BLOCK as usize..4096).contains(&pending.capacity()));
    pending.extend_from_slice(b"held");
    reserve_pending(&mut pending, 4000);
    assert!((4004..STORED_CHUNK).contains(&pending.capacity()));
    assert_eq!(pending.as_slice(), b"held");
    reserve_pending(&mut pending, usize::MAX);
    let full = pending.capacity();
    assert!((STORED_CHUNK..2 * STORED_CHUNK).contains(&full));
    reserve_pending(&mut pending, usize::MAX);
    assert_eq!(pending.capacity(), full);
    assert_eq!(pending.as_slice(), b"held");
}
