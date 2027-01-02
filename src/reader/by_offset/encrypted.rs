use crate::encoder_options::{AesEncoderOptions, Lzma2Options};
use crate::{ArchiveEntry, ArchiveWriter, EncoderConfiguration, SourceReader};
use std::io::Cursor;

/// The work factor of these archives' keys, which tests derive often.
pub(crate) const POWER: u8 = 6;

/// Bytes that compress by about a quarter, different for every seed.
pub(crate) fn sample(len: usize, seed: u32) -> Vec<u8> {
    let mut state = 0x9E37_79B9 ^ seed;
    std::iter::repeat_with(|| {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        (state >> 26) as u8
    })
    .take(len)
    .collect()
}

/// AES under the password `pass`, its key the one `salt` makes. Nothing is
/// left to chance, so that the wrong password's garbage is the same one
/// every time.
pub(crate) fn aes(salt: u8) -> EncoderConfiguration {
    let mut options = AesEncoderOptions::new("pass".into()).with_num_cycles_power(POWER);
    options.salt = [salt; 16];
    options.iv = [!salt; 16];
    options.into()
}

/// LZMA2 in runs of 1 MiB behind a dictionary of 64 KiB.
pub(crate) fn runs() -> EncoderConfiguration {
    let mut lzma2 = Lzma2Options::from_level_mt(1, 2, 1 << 20);
    lzma2.set_dictionary_size(1 << 16);
    lzma2.into()
}

/// A folder's files, and the coders they go through.
pub(crate) type Folder<'a> = (&'a [(&'a str, &'a [u8])], Vec<EncoderConfiguration>);

/// An archive with a plain header and these folders.
pub(crate) fn write(folders: &[Folder<'_>]) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_encrypt_header(false);
    for (files, methods) in folders {
        writer.set_content_methods(methods.clone());
        writer
            .push_archive_entries(
                files
                    .iter()
                    .map(|(name, _)| ArchiveEntry::new_file(name))
                    .collect(),
                files
                    .iter()
                    .map(|(_, bytes)| SourceReader::new(Cursor::new(bytes.to_vec())))
                    .collect(),
            )
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}
