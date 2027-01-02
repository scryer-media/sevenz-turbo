use sevenz_turbo::{ArchiveReader, Password};

/// Threads to decode on, whatever the archive holds.
const THREADS: u32 = 4;

// The simplest way to decompress on several threads is to let the ArchiveReader
// schedule them. It spreads them over the archive:
//
// 1. Small blocks (folders) of a non-solid archive are decoded several at a time,
//    because `ArchiveReader::open` can read the file from any thread.
// 2. A large block is decoded alone, on all of the threads when its coder can use
//    them. LZMA2 and BZip2 can; BZip2 uses at most two.
//
// The archive chooses how many blocks it has, so do not start a thread for each of
// them: a small file can declare hundreds of thousands. To run blocks on a pool of
// your own, give a fixed number of workers a queue of block indexes and decode each
// with `PositionalBlockDecoder`.
//
// See `ArchiveReader::set_threads()` for more information.
fn main() {
    let time = std::time::Instant::now();
    let mut reader = ArchiveReader::open("examples/data/sample.7z", Password::empty())
        .unwrap()
        .with_threads(THREADS);
    reader.extract_to("examples/data/sample_mt/").unwrap();

    println!(
        "multi-thread decompress took {:?} ms",
        time.elapsed().as_millis()
    );
}
