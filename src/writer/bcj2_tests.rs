use std::io::Cursor;

use crate::{
    ArchiveEntry, ArchiveReader, ArchiveWriter, EncoderConfiguration, EncoderMethod, Password,
    block::BindPair, encoder_options::DeltaOptions,
};

fn pseudo_x86(len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut out: Vec<u8> = (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect();
    let mut i = 0;
    while i + 5 <= out.len() {
        out[i] = if i % 3 == 0 { 0xE9 } else { 0xE8 };
        out[i + 1..i + 5].copy_from_slice(&((i as u32 * 5) % 0x8000).to_le_bytes());
        i += 11;
    }
    out
}

fn archive(methods: Vec<EncoderConfiguration>, data: &[u8]) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    writer.set_content_methods(methods);
    writer
        .push_archive_entry(ArchiveEntry::new_file("amber_quarry/tool.exe"), Some(data))
        .unwrap();
    writer.finish().unwrap().into_inner()
}

fn bp(in_index: u64, out_index: u64) -> BindPair {
    BindPair {
        in_index,
        out_index,
    }
}

/// The folder is the one 7-Zip writes for `-mf=BCJ2`: two LZMA coders
/// with `lc0 lp2` and a 1 MiB dictionary for jump and call, the main
/// coder, then BCJ2 with four inputs; BCJ2's inputs bound to coders 2, 1
/// and 0; pack streams main, rc, call, jump.
#[test]
fn the_folder_is_seven_zips_four_stream_layout() {
    let data = pseudo_x86(200 * 1024);
    let bytes = archive(
        vec![
            EncoderMethod::LZMA2.into(),
            EncoderMethod::BCJ2_FILTER.into(),
        ],
        &data,
    );
    let reader = ArchiveReader::new(Cursor::new(bytes.as_slice()), Password::empty()).unwrap();
    let block = &reader.archive().blocks[0];

    let ids: Vec<&[u8]> = block.coders.iter().map(|c| c.encoder_method_id()).collect();
    assert_eq!(
        ids,
        [
            EncoderMethod::ID_LZMA,
            EncoderMethod::ID_LZMA,
            EncoderMethod::ID_LZMA2,
            EncoderMethod::ID_BCJ2
        ]
    );
    for side in &block.coders[..2] {
        assert_eq!(side.properties(), [0x6C, 0x00, 0x00, 0x10, 0x00]);
        assert_eq!((side.num_in_streams(), side.num_out_streams()), (1, 1));
    }
    let bcj2 = &block.coders[3];
    assert_eq!((bcj2.num_in_streams(), bcj2.num_out_streams()), (4, 1));
    assert!(bcj2.properties().is_empty());
    assert_eq!(block.total_input_streams(), 7);
    assert_eq!(block.total_output_streams(), 4);
    assert_eq!(block.bind_pairs(), &[bp(5, 0), bp(4, 1), bp(3, 2)]);
    assert_eq!(block.packed_streams(), &[2, 6, 1, 0]);

    let [jump, call, main, total] = block.unpack_sizes()[..] else {
        panic!("four unpack sizes: {:?}", block.unpack_sizes());
    };
    assert_eq!(total, data.len() as u64);
    assert!(jump > 0 && call > 0, "jump {jump} call {call}");
    assert_eq!(jump % 4, 0);
    assert_eq!(call % 4, 0);
    // Every converted branch moves its four-byte target out of main.
    assert_eq!(main + call + jump, total);
    assert_eq!(reader.archive().block_pack_streams(0).len(), 4);
}

/// Two coders on the main stream chain to each other below BCJ2, and the
/// archive still decodes.
#[test]
fn a_main_chain_of_two_coders_is_bound_in_line() {
    let data = pseudo_x86(64 * 1024);
    let bytes = archive(
        vec![
            EncoderMethod::LZMA2.into(),
            DeltaOptions::from_distance(4).into(),
            EncoderMethod::BCJ2_FILTER.into(),
        ],
        &data,
    );
    let mut reader = ArchiveReader::new(Cursor::new(bytes.as_slice()), Password::empty()).unwrap();
    let block = &reader.archive().blocks[0];
    assert_eq!(block.coders.len(), 5);
    assert_eq!(block.coders[4].num_in_streams(), 4);
    assert_eq!(
        block.bind_pairs(),
        &[bp(6, 0), bp(5, 1), bp(4, 3), bp(3, 2)]
    );
    assert_eq!(block.packed_streams(), &[2, 7, 1, 0]);
    assert!(reader.read_file("amber_quarry/tool.exe").unwrap() == data);
}
