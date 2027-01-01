use std::{collections::HashMap, time::Instant};

use rand::prelude::*;
use sevenz_turbo::{
    encoder_options::{AesEncoderOptions, Lzma2Options},
    *,
};

fn main() {
    // A new directory of this run's own, removed when it is dropped. A fixed
    // name in the shared temporary directory could already be somebody else's,
    // or a link to somewhere else.
    let temp_dir = tempfile::tempdir().expect("create temporary directory ok");
    let src = temp_dir.path().join("advance");
    std::fs::create_dir(&src).expect("create source directory ok");
    let file_count = 100;
    let mut contents = HashMap::with_capacity(file_count);
    let mut unpack_size = 0;
    // generate random content files
    {
        for i in 0..file_count {
            let c = gen_random_contents(rand::rng().random_range(1024..10240));
            unpack_size += c.len();
            contents.insert(format!("file{i}.txt"), c);
        }
        for (filename, content) in contents.iter() {
            std::fs::write(src.join(filename), content).expect("write source file ok");
        }
    }
    let dest = temp_dir.path().join("compress.7z");

    let time = Instant::now();

    // start to compress
    let mut sz = ArchiveWriter::create(&dest).expect("create writer ok");
    sz.set_encrypt_header(true);

    #[cfg(feature = "aes256")]
    {
        sz.set_content_methods(vec![
            AesEncoderOptions::new(Password::new("sevenz-rust")).into(),
            // We configure LZMA2 to use multiple threads to encode the data.
            Lzma2Options::from_level_mt(9, 4, 1 << 18).into(),
        ]);
    }

    sz.push_source_path(&src, |_| true).expect("pack ok");
    println!("finish");
    sz.finish().expect("compress ok");
    println!("compress took {:?}/{:?}", time.elapsed(), dest);
    assert!(dest.exists());
    let dest_file = std::fs::File::open(&dest).unwrap();
    let m = dest_file.metadata().unwrap();
    println!("src  file len:{unpack_size:?}");
    println!("dest file len:{:?}", m.len());
    println!("ratio:{:?}", m.len() as f64 / unpack_size as f64);

    // start to decompress
    let mut sz = ArchiveReader::open(&dest, "sevenz-rust".into()).expect("create reader ok");
    assert_eq!(contents.len(), sz.archive().files.len());
    assert_eq!(1, sz.archive().blocks.len());
    sz.for_each_entries(|entry, reader| {
        let content = std::io::read_to_string(reader)?;
        assert_eq!(content, contents[entry.name()]);
        Ok(true)
    })
    .expect("decompress ok");
}

fn gen_random_contents(len: usize) -> String {
    let mut s = String::with_capacity(len);
    let mut rng = rand::rng();
    for _ in 0..len {
        let ch = rng.random_range('A'..='Z');
        s.push(ch);
    }
    s
}
