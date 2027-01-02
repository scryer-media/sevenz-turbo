use super::{READ_AHEAD, declared_size, exact_folder_size};
use crate::ArchiveEntry;

fn file(size: u64) -> ArchiveEntry {
    let mut entry = ArchiveEntry::new_file("f");
    entry.size = size;
    entry
}

#[test]
fn a_folder_is_sized_only_when_every_file_declares_its_size() {
    assert_eq!(declared_size(&[file(10), file(20)]), Some(30));
    assert_eq!(
        declared_size(&[file(10), ArchiveEntry::new_directory("d"), file(5)]),
        Some(15)
    );
    // `new_file`'s zero is "unknown": the folder may hold far more than 10 bytes.
    assert_eq!(declared_size(&[file(10), file(0)]), None);
    assert_eq!(declared_size(&[file(0)]), None);
    assert_eq!(declared_size(&[ArchiveEntry::new_directory("d")]), None);
}

/// Only a folder read to its end is given an exact size: a declaration
/// that disagrees with the bytes is overruled by them, and one too large
/// to read ahead stays a hint.
#[test]
fn a_folder_size_is_exact_only_when_read_to_the_end() {
    let big = READ_AHEAD as usize;
    let exact = |entries: &[ArchiveEntry], len: usize| {
        let data = vec![7u8; len];
        let (head, size, exact) = exact_folder_size(entries, &mut data.as_slice()).unwrap();
        (head.len(), size, exact)
    };
    assert_eq!(exact(&[file(2048)], 2048), (2048, Some(2048), true));
    // Declared 10, holds 100: the 100 read is the size.
    assert_eq!(exact(&[file(10)], 100), (100, Some(100), true));
    assert_eq!(exact(&[file(0)], 100), (100, Some(100), true));
    // Exactly the read-ahead's length is told apart from a longer folder.
    assert_eq!(exact(&[file(0)], big), (big, Some(READ_AHEAD), true));
    assert_eq!(
        exact(&[file(READ_AHEAD)], big),
        (big, Some(READ_AHEAD), true)
    );
    assert_eq!(exact(&[file(0)], big + 1), (big + 1, None, false));
    // Declared under the read-ahead but holding more: the declaration, as a hint.
    assert_eq!(exact(&[file(10)], big + 1), (big + 1, Some(10), false));
    // Declared past the read-ahead: nothing is read and nothing promised.
    assert_eq!(
        exact(&[file(READ_AHEAD + 1)], big + 1),
        (0, Some(READ_AHEAD + 1), false)
    );
}

/// A folder reads ahead only when its LZMA2 coder pulls the input and so
/// can take the length as its limit. A threaded LZMA2 coder pulls a `Send`
/// input but is pushed a local one, which it would never be told the
/// length of, so a local input streams instead.
#[cfg(all(
    feature = "compress",
    not(target_family = "wasm"),
    not(sevenz_turbo_unthreaded)
))]
#[test]
fn only_a_pulled_lzma2_folder_reads_ahead() {
    use std::sync::Arc;

    use super::{FolderInput, sizes_exactly};
    use crate::{
        EncoderConfiguration, EncoderMethod,
        encoder_options::{Lzma2Options, LzmaOptions},
    };

    let filtered = |coder: EncoderConfiguration| {
        let filter = EncoderMethod::BCJ_X86_FILTER.into();
        let input = &FolderInput::Local(&mut std::io::empty());
        sizes_exactly(&Arc::new(vec![coder, filter]), input).unwrap()
    };
    let methods = |mc: EncoderConfiguration| Arc::new(vec![mc]);
    let local = |mc: EncoderConfiguration| {
        sizes_exactly(&methods(mc), &FolderInput::Local(&mut std::io::empty())).unwrap()
    };
    let send = |mc: EncoderConfiguration| {
        sizes_exactly(&methods(mc), &FolderInput::Send(&mut std::io::empty())).unwrap()
    };
    let one_thread = || Lzma2Options::from_level(5).into();
    let threaded = || Lzma2Options::from_level_mt(5, 4, 4 << 20).into();
    assert!(local(one_thread()));
    assert!(send(one_thread()));
    assert!(!local(threaded()));
    assert!(send(threaded()));
    assert!(filtered(one_thread()));
    assert!(!filtered(threaded()));
    for mc in [
        EncoderConfiguration::new(EncoderMethod::COPY),
        LzmaOptions::from_level(5).into(),
    ] {
        assert!(!local(mc.clone()));
        assert!(!send(mc));
    }
}
