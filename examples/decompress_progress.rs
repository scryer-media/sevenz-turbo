use std::{fs::File, io::Read};

use sevenz_turbo::{
    Archive, Password, decompress_with_extract_fn_and_password, default_entry_extract_fn,
};

/// Reports progress as an entry's bytes are read through it.
struct Progress<'a> {
    inner: &'a mut dyn Read,
    done: &'a mut u64,
    total: u64,
}

impl Read for Progress<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf)?;
        if read > 0 {
            *self.done += read as u64;
            println!(
                "progress:{:.2}%",
                *self.done as f64 / self.total as f64 * 100.0
            );
        }
        Ok(read)
    }
}

fn main() {
    let src = "examples/data/sample.7z";
    let password = Password::from("pass");
    let archive = Archive::open_with_password(src, &password).unwrap();
    let total = archive
        .files
        .iter()
        .filter(|e| e.has_stream())
        .map(|e| e.size())
        .sum();

    let mut done = 0;
    decompress_with_extract_fn_and_password(
        File::open(src).unwrap(),
        "examples/data/sample",
        password,
        |entry, reader, dest| {
            let mut reader = Progress {
                inner: reader,
                done: &mut done,
                total,
            };
            // Only the reading is ours. The library creates the file: it keeps
            // entries inside the destination and refuses to write through a
            // link that is already there, which `File::create` would not.
            default_entry_extract_fn(entry, &mut reader, dest)
        },
    )
    .unwrap();
}
