use super::*;
use crate::decoder::unsized_coders_memory_kb;

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + i / 300) as u8).collect()
}

/// Bytes through a stage that only copies come out as they went in.
#[test]
fn a_copying_stage_passes_its_input_through() {
    let input = data(10 << 20 | 12345);
    let mut pipeline = Pipeline::default();
    let leaf = Stage::Leaf(Box::new(io::Cursor::new(input.clone())), input.len() as u64);
    let stage_input = pipeline.there(leaf).unwrap();
    let stage = pipeline.spawn(stage_input).unwrap();
    let second = pipeline.there(stage).unwrap();
    let stage = pipeline.spawn(second).unwrap();
    let mut out = Vec::new();
    let mut reader = pipeline.here(stage);
    reader.read_to_end(&mut out).unwrap();
    assert_eq!(out.len(), input.len());
    assert!(out == input);
    // The end stays the end: the last piece is not read a second time.
    let mut more = [0u8; 64];
    assert_eq!(reader.read(&mut more).unwrap(), 0);
    assert_eq!(reader.read(&mut more).unwrap(), 0);
}

/// A reader that hands out `good` bytes and then fails.
struct FailsAfter {
    good: usize,
}

impl Read for FailsAfter {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.good == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "broken coder"));
        }
        let n = out.len().min(self.good).min(1000);
        out[..n].fill(7);
        self.good -= n;
        Ok(n)
    }
}

#[test]
fn recycled_storage_never_exposes_bytes_beyond_a_short_fill() {
    let mut state = PipeState {
        chunks: VecDeque::from([vec![1; PIPE_CHUNK]]),
        spare: Vec::new(),
        end: End::Open,
    };
    let mut consumed = vec![0xaa; PIPE_CHUNK];
    assert!(state.take(&mut consumed).unwrap().unwrap());
    let mut reused = state.spare();
    assert_eq!(reused.len(), PIPE_CHUNK);
    assert!(reused.iter().all(|&byte| byte == 0xaa));
    let error = fill(&mut FailsAfter { good: 17 }, &mut reused).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(reused, [7; 17]);
}

/// What a stage produced before it failed arrives first, and then its
/// error, unchanged, in the reader above it.
#[test]
fn a_failing_stage_delivers_what_it_made_and_then_its_error() {
    let good = 3 * PIPE_CHUNK + 777;
    let mut pipeline = Pipeline::default();
    let stage = pipeline.spawn(Box::new(FailsAfter { good })).unwrap();
    let second = pipeline.there(stage).unwrap();
    let stage = pipeline.spawn(second).unwrap();
    let mut reader = pipeline.here(stage);
    let mut out = Vec::new();
    let error = reader.read_to_end(&mut out).unwrap_err();
    assert_eq!(out.len(), good);
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "broken coder");
    // Reading on after the error is still an error, never a clean end.
    assert!(reader.read(&mut [0u8; 8]).is_err());
}

/// A reader dropped half way stops its stages, whatever they were doing.
#[test]
fn a_reader_dropped_half_way_stops_its_stages() {
    let input = data(8 << 20);
    let mut pipeline = Pipeline::default();
    let leaf = Stage::Leaf(Box::new(io::Cursor::new(input)), 8 << 20);
    let stage_input = pipeline.there(leaf).unwrap();
    let stage = pipeline.spawn(stage_input).unwrap();
    let mut reader = pipeline.here(stage);
    let mut some = vec![0u8; 1000];
    reader.read_exact(&mut some).unwrap();
    // Joins the stage, which is waiting for room in a full pipe.
    drop(reader);
    drop(pipeline);
}

fn coder(method: &[u8], inputs: u64) -> crate::block::Coder {
    let mut coder = crate::block::Coder::single_stream();
    coder.set_id_size(u8::try_from(method.len()).expect("test method ID fits a byte"));
    coder.set_stream_counts(inputs, 1);
    coder.decompression_method_id_mut().copy_from_slice(method);
    coder
}

fn bind(in_index: u64, out_index: u64) -> crate::block::BindPair {
    crate::block::BindPair {
        in_index,
        out_index,
    }
}

/// AES (coder 1) under LZMA2 (coder 0), as 7-Zip writes it, with the
/// LZMA2 coder of `lzma2` bytes over `aes` bytes of ciphertext.
fn aes_under(method: &[u8], unpacked: u64, packed: u64) -> Block {
    let mut block = Block::with_coders(vec![
        coder(method, 1),
        coder(EncoderMethod::ID_AES256_SHA256, 1),
    ]);
    block.set_streams(
        2,
        2,
        vec![bind(0, 1)].into(),
        vec![1].into(),
        vec![unpacked, packed].into(),
    );
    block
}

/// A BCJ2 graph as 7-Zip writes it: BCJ2 (coder 0) over a main-stream
/// coder (1) and two LZMA coders for the call and jump streams (2, 3),
/// with the range-coder stream straight off the pack streams.
fn bcj2(main: &[u8], main_len: u64, side_len: u64) -> Block {
    let mut block = Block::with_coders(vec![
        coder(EncoderMethod::ID_BCJ2, 4),
        coder(main, 1),
        coder(EncoderMethod::ID_LZMA, 1),
        coder(EncoderMethod::ID_LZMA, 1),
    ]);
    block.set_streams(
        7,
        4,
        vec![bind(0, 1), bind(1, 2), bind(2, 3)].into(),
        vec![4, 5, 6, 3].into(),
        vec![main_len + 2 * side_len, main_len, side_len, side_len].into(),
    );
    block
}

/// A chain of LZMA2 coders, the first on top and each reading the next,
/// over AES when `aes` gives its length.
fn lzma2_chain(sizes: &[u64], aes: Option<u64>) -> Block {
    let mut coders: Vec<_> = sizes
        .iter()
        .map(|_| coder(EncoderMethod::ID_LZMA2, 1))
        .collect();
    let mut unpack_sizes = sizes.to_vec();
    if let Some(len) = aes {
        coders.push(coder(EncoderMethod::ID_AES256_SHA256, 1));
        unpack_sizes.push(len);
    }
    let count = coders.len() as u64;
    let mut block = Block::with_coders(coders);
    block.set_streams(
        count as usize,
        count as usize,
        (1..count).map(|index| bind(index - 1, index)).collect(),
        vec![count - 1].into(),
        unpack_sizes.into(),
    );
    block
}

/// One LZMA2 coder of a chain decodes in parallel: the one with the most
/// to decode. Each used to be planned for by itself, and counted as
/// parallel here whether or not it was the one.
#[test]
fn a_chain_has_one_parallel_lzma2_coder() {
    const MIB: u64 = 1 << 20;
    let lzma = aes_under(EncoderMethod::ID_LZMA, 64 * MIB, 32 * MIB);
    assert_eq!(parallel_lzma2_coder(&lzma), None);
    let one = aes_under(EncoderMethod::ID_LZMA2, 64 * MIB, 32 * MIB);
    assert_eq!(parallel_lzma2_coder(&one), Some(0));
    let main = bcj2(EncoderMethod::ID_LZMA2, 64 * MIB, 2 * MIB);
    assert_eq!(parallel_lzma2_coder(&main), Some(1));

    // Of two, the larger, wherever it sits; of two the same, the first.
    let top = lzma2_chain(&[64 * MIB, 60 * MIB], None);
    assert_eq!(parallel_lzma2_coder(&top), Some(0));
    let under = lzma2_chain(&[60 * MIB, 64 * MIB], None);
    assert_eq!(parallel_lzma2_coder(&under), Some(1));
    let same = lzma2_chain(&[64 * MIB, 64 * MIB], None);
    assert_eq!(parallel_lzma2_coder(&same), Some(0));

    // The other one decodes on one thread, so it is a coder that costs
    // real CPU on whichever thread it is given: alone with the caller's
    // thread it stays there, and beside a cipher both get a thread.
    assert_eq!(offload_plan(&top, 8), 0);
    assert_eq!(offload_plan(&under, 8), 0);
    let over_aes = lzma2_chain(&[64 * MIB, 60 * MIB], Some(60 * MIB));
    assert_eq!(parallel_lzma2_coder(&over_aes), Some(0));
    assert_eq!(offload_plan(&over_aes, 8), 0b110);
}

/// A filter over one decompressor on the caller's thread: the
/// decompressor gets the thread. Over a parallel LZMA2 coder there is
/// nothing to move, unless that coder is proven to be one run.
#[test]
fn a_filter_overlaps_the_one_coder_below_it() {
    const MIB: u64 = 1 << 20;
    let under = |filter: &[u8], method: &[u8], size: u64| {
        let mut block = aes_under(filter, size, size);
        block.coders[1] = coder(method, 1);
        block
    };
    for filter in [
        EncoderMethod::ID_BCJ_X86,
        EncoderMethod::ID_BCJ_ARM64,
        EncoderMethod::ID_DELTA,
    ] {
        let lzma = under(filter, EncoderMethod::ID_LZMA, 64 * MIB);
        assert_eq!(offload_plan(&lzma, 1), 0);
        assert_eq!(offload_plan(&lzma, 2), 0b10);
        assert_eq!(offload_plan(&lzma, 8), 0b10);
        let small = under(filter, EncoderMethod::ID_LZMA, MIB - 1);
        assert_eq!(offload_plan(&small, 8), 0);
        let lzma2 = under(filter, EncoderMethod::ID_LZMA2, 64 * MIB);
        assert_eq!(offload_plan(&lzma2, 8), 0);
        assert_eq!(offload_plan_with(&lzma2, 1, Some(1), None), 0);
        assert_eq!(offload_plan_with(&lzma2, 2, Some(1), None), 0b10);
    }
    // Copy costs nothing to run, and no thread is worth it.
    let copy = under(EncoderMethod::ID_BCJ_X86, EncoderMethod::ID_COPY, 64 * MIB);
    assert_eq!(offload_plan(&copy, 8), 0);
}

#[test]
fn proven_single_run_coders_share_the_graph_thread_budget() {
    const MIB: u64 = 1 << 20;
    let main = bcj2(EncoderMethod::ID_LZMA2, 64 * MIB, 2 * MIB);
    assert_eq!(offload_plan_with(&main, 1, Some(1), None), 0);
    assert_eq!(offload_plan_with(&main, 2, Some(1), None), 0b0010);
    assert_eq!(offload_plan_with(&main, 8, Some(1), None), 0b1110);
    assert_eq!(offload_plan_with(&main, 8, None, None), 0b1100);
}

/// A BZip2 coder below filters alone has every thread as a worker, and no
/// stage; where the limit has no room for two workers it is a stage, and
/// where it has none for the pipes either, a coder on the caller's thread.
#[cfg(feature = "bzip2")]
#[test]
fn a_bzip2_coder_under_filters_decodes_on_workers() {
    const MIB: u64 = 1 << 20;
    let under = |over: &[u8], size: u64| {
        let mut block = aes_under(over, size, size);
        block.coders[1] = coder(EncoderMethod::ID_BZIP2, 1);
        block
    };
    let unsized_kb = usize::try_from(crate::container::BZIP2_BYTES / 1024).unwrap();
    let plan = |block: &Block, threads: u32, limit: u64| {
        let limits = crate::ArchiveLimits::memory(limit);
        let mut opts = DecodeOptions::header(&limits);
        opts.threads = threads;
        opts.unsized_kb = unsized_kb;
        let chain = Chain::new(block, &mut opts);
        (chain.offload, chain.parallel_bzip2, opts.reserved_kb)
    };
    for filter in [EncoderMethod::ID_BCJ_X86, EncoderMethod::ID_DELTA] {
        let block = under(filter, 64 * MIB);
        assert_eq!(plan(&block, 1, u64::MAX), (0, None, 0));
        for threads in [2, 3, 8] {
            assert_eq!(plan(&block, threads, u64::MAX), (0, Some((1, threads)), 0));
        }
        assert_eq!(plan(&under(filter, MIB - 1), 8, u64::MAX), (0, None, 0));

        let limit = |kb: usize| (unsized_kb + kb) as u64 * 1024;
        let two_kb =
            usize::try_from(crate::container::bzip2_worker_bytes(2).div_ceil(1024)).unwrap();
        let pipes_kb = plan_pipes(&block, 0b10) * PIPE_BYTES / 1024;
        assert!(pipes_kb < two_kb);
        assert_eq!(plan(&block, 8, limit(two_kb)), (0, Some((1, 2)), two_kb));
        assert_eq!(plan(&block, 8, limit(two_kb - 1)), (0b10, None, pipes_kb));
        assert_eq!(plan(&block, 8, limit(pipes_kb - 1)), (0, None, 0));
    }
    // Under a coder that is no filter, nothing changes.
    let lz4 = under(EncoderMethod::ID_LZ4, 64 * MIB);
    assert_eq!(parallel_bzip2_coder(&lz4), None);
    assert_eq!(plan(&lz4, 8, u64::MAX).1, None);
}

#[cfg(feature = "bzip2")]
#[test]
fn bzip2_reconstruction_workers_use_only_the_remaining_thread_budget() {
    let limits = crate::ArchiveLimits::default();
    let mut block = aes_under(EncoderMethod::ID_BZIP2, 64 << 20, 32 << 20);
    // A cipher keeps ahead from the caller's thread: every thread works.
    for threads in [1, 2, 3, 4, 8] {
        let mut opts = DecodeOptions::header(&limits);
        opts.threads = threads;
        let chain = Chain::new(&block, &mut opts);
        assert_eq!(chain.offload, 0);
        let workers = (threads > 1).then_some((0, threads));
        assert_eq!(chain.parallel_bzip2, workers);
    }
    // A decompressor below takes one of them.
    block.coders[1] = coder(EncoderMethod::ID_LZMA, 1);
    for threads in [1, 2, 3, 4, 8] {
        let mut opts = DecodeOptions::header(&limits);
        opts.threads = threads;
        let chain = Chain::new(&block, &mut opts);
        let stages = chain.offload.count_ones();
        match chain.parallel_bzip2 {
            // The coder's thread and every one left, and no more.
            Some((_, workers)) => assert_eq!(stages + workers, threads),
            None => assert!(threads < 3),
        }
        assert_eq!(chain.parallel_bzip2.is_some(), threads >= 3);
    }
    block.coders[1] = coder(EncoderMethod::ID_BZIP2, 1);
    let mut opts = DecodeOptions::header(&limits);
    opts.threads = 8;
    let chain = Chain::new(&block, &mut opts);
    assert_eq!(
        chain.parallel_bzip2,
        Some((0, 8 - chain.offload.count_ones()))
    );
    block.coders[1] = coder(EncoderMethod::ID_LZMA2, 1);
    let chain = Chain::new(&block, &mut opts);
    assert!(chain.parallel_bzip2.is_none());
}

/// A finite limit keeps as many workers as their memory allows: each
/// costs the chain its share of the decoder's bound beyond the
/// single-threaded figure the model already counts, a tighter limit takes
/// fewer, and only where two do not fit does the coder fall back to one
/// thread.
#[cfg(feature = "bzip2")]
#[test]
fn a_finite_limit_keeps_the_bzip2_worker_where_its_memory_fits() {
    let mut block = aes_under(EncoderMethod::ID_BZIP2, 64 << 20, 32 << 20);
    block.coders[1] = coder(EncoderMethod::ID_LZMA, 1);
    let unsized_kb = usize::try_from(crate::container::BZIP2_BYTES / 1024).unwrap();
    let extra_kb = |workers: u32| {
        usize::try_from(crate::container::bzip2_worker_bytes(workers).div_ceil(1024)).unwrap()
    };
    assert!(extra_kb(2) > 0);
    assert!(extra_kb(3) > extra_kb(2));
    let plan = |limit: u64| {
        let limits = crate::ArchiveLimits::memory(limit);
        let mut opts = DecodeOptions::header(&limits);
        opts.threads = 8;
        opts.unsized_kb = unsized_kb;
        let chain = Chain::new(&block, &mut opts);
        (chain.offload, chain.parallel_bzip2, opts.reserved_kb)
    };
    // The pipes alone, as an unlimited plan charges them.
    let (offload, worker, pipes_kb) = plan(u64::MAX);
    assert_ne!(offload, 0);
    let budget = 8 - offload.count_ones();
    assert_eq!(worker, Some((0, budget)));
    let need =
        |workers: u32| u64::try_from(pipes_kb + unsized_kb + extra_kb(workers)).unwrap() * 1024;
    for limit in [need(budget), 4 << 30] {
        let (o, worker, reserved_kb) = plan(limit);
        assert_eq!(o, offload, "limit {limit}");
        assert_eq!(worker, Some((0, budget)), "limit {limit}");
        assert_eq!(reserved_kb, pipes_kb + extra_kb(budget), "limit {limit}");
    }
    // One kilobyte short of every worker: one fewer.
    let (o, worker, reserved_kb) = plan(need(budget) - 1024);
    assert_eq!(o, offload);
    assert_eq!(worker, Some((0, budget - 1)));
    assert_eq!(reserved_kb, pipes_kb + extra_kb(budget - 1));
    let (o, worker, reserved_kb) = plan(need(2));
    assert_eq!(o, offload);
    assert_eq!(worker, Some((0, 2)));
    assert_eq!(reserved_kb, pipes_kb + extra_kb(2));
    let (o, worker, reserved_kb) = plan(need(2) - 1024);
    assert_eq!(o, offload);
    assert_eq!(worker, None);
    assert_eq!(reserved_kb, pipes_kb);
}

/// The decisions, for the chains 7-Zip writes.
#[test]
fn the_plan_gives_threads_only_to_coders_sharing_the_callers_thread() {
    const MIB: u64 = 1 << 20;
    // One thread: always the sequential chain.
    assert_eq!(
        offload_plan(&aes_under(EncoderMethod::ID_LZMA, 64 * MIB, 32 * MIB), 1),
        0
    );
    // AES under LZMA: the cipher gets a thread, LZMA stays on top.
    assert_eq!(
        offload_plan(&aes_under(EncoderMethod::ID_LZMA, 64 * MIB, 32 * MIB), 2),
        0b10
    );
    // AES under an LZMA2 coder that decodes in parallel: the cipher is
    // alone on the caller's thread, and stays there.
    assert_eq!(
        offload_plan(&aes_under(EncoderMethod::ID_LZMA2, 64 * MIB, 32 * MIB), 8),
        0
    );
    // An LZMA2 coder of one run decodes on the caller's thread, so the
    // cipher under it is worth a thread.
    assert_eq!(
        offload_plan(&aes_under(EncoderMethod::ID_LZMA2, MIB, MIB), 2),
        0b10
    );
    // Too little ciphertext to be worth a thread.
    assert_eq!(
        offload_plan(&aes_under(EncoderMethod::ID_LZMA, 64 * MIB, MIB / 2), 4),
        0
    );

    // BCJ2 over parallel LZMA2: the call and jump coders get threads,
    // the main stream's coder has its own workers already.
    assert_eq!(
        offload_plan(&bcj2(EncoderMethod::ID_LZMA2, 64 * MIB, 2 * MIB), 8),
        0b1100
    );
    // One of the two at two threads: the caller's is the other.
    let two = offload_plan(&bcj2(EncoderMethod::ID_LZMA2, 64 * MIB, 2 * MIB), 2);
    assert_eq!((two & 0b1100, two.count_ones()), (two, 1));
    // BCJ2 over an LZMA2 coder of one run, which decodes on the caller's
    // thread: all three coders, as over LZMA.
    assert_eq!(
        offload_plan(&bcj2(EncoderMethod::ID_LZMA2, MIB, 2 * MIB), 8),
        0b1110
    );
    // BCJ2 over LZMA: all three, as the threads allow, largest first.
    assert_eq!(
        offload_plan(&bcj2(EncoderMethod::ID_LZMA, 64 * MIB, 2 * MIB), 8),
        0b1110
    );
    assert_eq!(
        offload_plan(&bcj2(EncoderMethod::ID_LZMA, 64 * MIB, 2 * MIB), 2),
        0b0010
    );
    assert_eq!(
        offload_plan(&bcj2(EncoderMethod::ID_LZMA, 64 * MIB, 2 * MIB), 3).count_ones(),
        2
    );
    // Call and jump streams too small for a thread: only the main coder
    // is given one.
    assert_eq!(
        offload_plan(&bcj2(EncoderMethod::ID_LZMA, 64 * MIB, MIB / 4), 8),
        0b0010
    );
    // The same under parallel LZMA2 leaves the main coder alone on the
    // caller's thread with BCJ2, which is a filter: nothing to do.
    assert_eq!(
        offload_plan(&bcj2(EncoderMethod::ID_LZMA2, 64 * MIB, MIB / 4), 8),
        0
    );
}

/// A source that counts the bytes read from it and the reads made.
struct Counting<R> {
    inner: R,
    bytes: Arc<std::sync::atomic::AtomicUsize>,
    reads: Arc<std::sync::atomic::AtomicUsize>,
}

impl<R> Counting<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            bytes: Arc::default(),
            reads: Arc::default(),
        }
    }
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        use std::sync::atomic::Ordering;
        self.reads.fetch_add(1, Ordering::SeqCst);
        let n = self.inner.read(out)?;
        self.bytes.fetch_add(n, Ordering::SeqCst);
        Ok(n)
    }
}

/// Reads a two-coder chain over `packed`, the lower coder on a thread of
/// its own if `offload`.
fn read_chain(
    block: &Block,
    packed: Box<dyn Read>,
    offload: bool,
    limits: &crate::ArchiveLimits,
) -> (Vec<u8>, io::Result<()>) {
    let opts = DecodeOptions::header(limits);
    let mut chain = Chain {
        pipeline: Pipeline::default(),
        offload: if offload { 0b10 } else { 0 },
        parallel_lzma2: None,
        parallel_bzip2: None,
    };
    let password = Password::empty();
    let mut out = Vec::new();
    let build = || {
        let lower = chain.add(block, Stage::Leaf(packed, u64::MAX), 1, &password, &opts)?;
        let top = chain.add(block, lower, 0, &password, &opts)?;
        Ok::<_, Error>(chain.pipeline.top(top))
    };
    let read = match build() {
        Ok(mut top) => top.read_to_end(&mut out).map(|_| ()),
        Err(error) => Err(error.into_io()),
    };
    (out, read)
}

/// `data` as an LZMA2 stream of stored chunks.
fn stored_lzma2(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, chunk) in data.chunks(1 << 16).enumerate() {
        out.push(if i == 0 { 1 } else { 2 });
        out.extend_from_slice(&u16::try_from(chunk.len() - 1).unwrap().to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out.push(0);
    out
}

/// LZMA2 (coder 1) declaring `middle` bytes, under `top` (coder 0)
/// declaring `len`.
fn over_lzma2(top: &[u8], len: u64, middle: u64) -> Block {
    let mut block = aes_under(top, len, middle);
    let mut lzma2 = coder(EncoderMethod::ID_LZMA2, 1);
    lzma2.set_properties(vec![16].into());
    block.coders[1] = lzma2;
    block
}

/// An LZMA2 coder whose output runs past its declared size fails the
/// coder above it at once, instead of decoding on into a zstd frame that
/// is skipped and never seen.
#[cfg(any(feature = "zstd", feature = "mzstd"))]
#[test]
fn a_coder_may_not_make_more_than_it_declares_for_the_next() {
    use std::sync::atomic::Ordering;
    let skipped = 8usize << 20;
    let mut middle = 0x184D_2A50u32.to_le_bytes().to_vec();
    middle.extend_from_slice(&u32::try_from(skipped).unwrap().to_le_bytes());
    middle.resize(middle.len() + skipped, 0);
    // One raw block of two bytes.
    middle.extend_from_slice(&[
        0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x02, 0x11, 0x00, 0x00, 0x01, 0x00,
    ]);
    let packed = stored_lzma2(&middle);
    for limits in [
        crate::ArchiveLimits::default(),
        crate::ArchiveLimits::memory(1 << 30),
    ] {
        for offload in [false, true] {
            let honest = over_lzma2(EncoderMethod::ID_ZSTD, 2, middle.len() as u64);
            let source = Box::new(io::Cursor::new(packed.clone()));
            let (out, read) = read_chain(&honest, source, offload, &limits);
            read.unwrap();
            assert_eq!(out, [1, 0]);

            let hostile = over_lzma2(EncoderMethod::ID_ZSTD, 2, 1);
            let source = Counting::new(io::Cursor::new(packed.clone()));
            let taken = Arc::clone(&source.bytes);
            let (out, read) = read_chain(&hostile, Box::new(source), offload, &limits);
            let error = read.unwrap_err();
            assert!(out.is_empty());
            assert!(
                format!("{error:?}").contains("past its declared size"),
                "{error:?}"
            );
            // What the pipes and buffers read ahead, and no more.
            assert!(taken.load(Ordering::SeqCst) <= 2 * PIPE_BYTES);
        }
    }
}

/// The same under a COPY coder, which a finite limit passes its input
/// straight through.
#[test]
fn a_coder_under_copy_is_held_to_its_declared_size() {
    let plain = data(100_000);
    let packed = stored_lzma2(&plain);
    for limits in [
        crate::ArchiveLimits::default(),
        crate::ArchiveLimits::memory(1 << 30),
    ] {
        for offload in [false, true] {
            for (middle, whole) in [(plain.len(), true), (plain.len() - 1, false)] {
                let block = over_lzma2(EncoderMethod::ID_COPY, plain.len() as u64, middle as u64);
                let source = Box::new(io::Cursor::new(packed.clone()));
                let (out, read) = read_chain(&block, source, offload, &limits);
                assert!(out == plain[..middle]);
                assert_eq!(read.is_ok(), whole, "{read:?}");
            }
        }
    }
}

/// Building a coder reads none of its input, whatever the coder: the
/// thread that builds it may be the one that has to feed it.
#[test]
fn no_coder_reads_its_input_while_it_is_built() {
    use std::sync::atomic::Ordering;
    let limits = crate::ArchiveLimits::default();
    let coders: Vec<(&[u8], Vec<u8>)> = vec![
        (EncoderMethod::ID_COPY, vec![]),
        (EncoderMethod::ID_LZMA, vec![0x5d, 0, 0, 0x10, 0]),
        (EncoderMethod::ID_LZMA2, vec![16]),
        (EncoderMethod::ID_DELTA, vec![3]),
        (EncoderMethod::ID_BCJ_X86, vec![]),
        (EncoderMethod::ID_BCJ_ARM64, vec![]),
        #[cfg(feature = "ppmd")]
        (EncoderMethod::ID_PPMD, vec![6, 0, 0, 0x10, 0]),
        #[cfg(any(feature = "brotli", feature = "mbrotli"))]
        (EncoderMethod::ID_BROTLI, vec![]),
        #[cfg(any(feature = "bzip2", feature = "bzip2-permissive"))]
        (EncoderMethod::ID_BZIP2, vec![]),
        #[cfg(feature = "deflate")]
        (EncoderMethod::ID_DEFLATE, vec![]),
        #[cfg(feature = "lz4")]
        (EncoderMethod::ID_LZ4, vec![]),
        #[cfg(any(feature = "zstd", feature = "mzstd"))]
        (EncoderMethod::ID_ZSTD, vec![]),
        #[cfg(feature = "aes256")]
        (EncoderMethod::ID_AES256_SHA256, vec![0x41, 0x00, 0xaa]),
    ];
    for threads in [1, 2] {
        for (method, properties) in &coders {
            let mut opts = DecodeOptions::header(&limits);
            opts.threads = threads;
            let mut coder = coder(method, 1);
            coder.set_properties(properties.clone().into());
            let source = Counting::new(io::Cursor::new(data(1 << 16)));
            let reads = Arc::clone(&source.reads);
            let built = add_decoder(source, 1 << 20, &coder, &"pw".into(), &opts);
            assert!(built.is_ok(), "{method:02x?}: {:?}", built.err());
            assert_eq!(reads.load(Ordering::SeqCst), 0, "{method:02x?}");
        }
    }
}

/// A stage's input read on the thread that has to feed it fails; it does
/// not wait for a piece nobody can send.
#[test]
fn a_stage_read_while_it_is_built_fails_and_does_not_hang() {
    let mut pipeline = Pipeline::default();
    let leaf = Stage::Leaf(Box::new(io::Cursor::new(data(100))), 100);
    let mut input = pipeline.there(leaf).unwrap();
    let error = input.read(&mut [0u8; 8]).unwrap_err();
    assert!(format!("{error:?}").contains("Internal"), "{error:?}");
}

/// Brotli and LZ4, whose decoders open with a frame header, on a thread
/// of their own under a filter: they decode, and refuse what they refuse
/// on the caller's thread. A constructor reading its input would fail
/// here, by [`StageInput`]'s own check, and not hang.
#[cfg(feature = "compress")]
#[test]
fn coders_with_a_frame_header_decode_on_threads_of_their_own() {
    #[allow(unused_mut)]
    let mut streams: Vec<(&[u8], Vec<u8>)> = Vec::new();
    // A Delta filter's input whose every byte repeats the last decodes
    // to running sums; what matters is that both ways agree.
    let plain = data(700 << 10);
    #[cfg(feature = "lz4")]
    for frame_size in [0, 1 << 17] {
        use std::io::Write;
        let mut encoder = crate::codec::lz4::Lz4Encoder::new(Vec::new(), frame_size).unwrap();
        encoder.write_all(&plain).unwrap();
        streams.push((EncoderMethod::ID_LZ4, encoder.finish().unwrap()));
    }
    #[cfg(any(feature = "brotli", feature = "mbrotli"))]
    for frame_size in [0, 1 << 17] {
        use std::io::Write;
        let mut encoder =
            crate::codec::brotli::BrotliEncoder::new(Vec::new(), 1, 18, frame_size).unwrap();
        encoder.write_all(&plain).unwrap();
        streams.push((EncoderMethod::ID_BROTLI, encoder.finish().unwrap()));
    }
    let limits = crate::ArchiveLimits::default();
    for (method, stream) in &streams {
        let mut block = aes_under(
            EncoderMethod::ID_DELTA,
            plain.len() as u64,
            plain.len() as u64,
        );
        block.coders[1] = coder(method, 1);
        let read = |bytes: &[u8], offload: bool| {
            let source = Box::new(io::Cursor::new(bytes.to_vec()));
            let (out, read) = read_chain(&block, source, offload, &limits);
            (out, read.map_err(|error| format!("{error:?}")))
        };
        let (out, ok) = read(stream, false);
        ok.unwrap();
        assert_eq!(out.len(), plain.len());
        assert!(read(stream, true) == (out.clone(), Ok(())));
        // No thread to be had: built on the caller's.
        assert!(with_stage_threads(0, || read(stream, true)) == (out, Ok(())));

        // A skippable frame of a size neither codec writes, and a stream
        // that ends inside its first header.
        let mut wrong = 0x184D_2A50u32.to_le_bytes().to_vec();
        wrong.extend_from_slice(&9u32.to_le_bytes());
        wrong.extend_from_slice(&[0; 16]);
        for bad in [wrong.as_slice(), &stream[..2]] {
            let (_, refused) = read(bad, false);
            let error = refused.clone().unwrap_err();
            assert!(!error.contains("Internal"), "{error}");
            assert_eq!(read(bad, true).1, refused);
        }
        let (_, refused) = read(&wrong, true);
        assert!(refused.unwrap_err().contains("skippable frame size"));
    }
}

/// The pipes of a plan are charged to the memory limit with the coders,
/// every one of them, and a plan they do not fit beside is given up for
/// the caller's thread.
#[test]
fn a_plan_whose_pipes_do_not_fit_the_memory_limit_is_given_up() {
    const MIB: u64 = 1 << 20;
    let pipe_kb = PIPE_BYTES / 1024;
    // What the chain's sized coders were already granted.
    let coders_kb = 4096;
    // What the memory model holds for the cipher, and for BCJ2.
    let aes_kb = 1024;
    let bcj2_kb = 16 * 1024;
    let plan = |block: &Block, threads: u32, limit_kb: Option<usize>| {
        let limits = crate::ArchiveLimits {
            memory_limit_bytes: limit_kb.map_or(u64::MAX, |kb| kb as u64 * 1024),
            ..crate::ArchiveLimits::default()
        };
        let mut opts = DecodeOptions::header(&limits);
        opts.threads = threads;
        opts.reserved_kb = coders_kb;
        // As the reader sets it: the model's figures for the chain's
        // unsized coders.
        opts.unsized_kb = unsized_coders_memory_kb(
            block
                .coders
                .iter()
                .enumerate()
                .map(|(index, coder)| (coder, block.get_unpack_size_at_index(index))),
        );
        let chain = Chain::new(block, &mut opts);
        (chain.offload, opts.reserved_kb)
    };

    // AES under LZMA at two threads: the cipher's own pipe, and the pack
    // stream's that the caller's thread fills for it.
    let aes = aes_under(EncoderMethod::ID_LZMA, 64 * MIB, 32 * MIB);
    assert_eq!(plan_pipes(&aes, 0b10), 2);
    assert_eq!(
        plan(&aes, 2, Some(coders_kb + aes_kb + 2 * pipe_kb)),
        (0b10, coders_kb + 2 * pipe_kb)
    );
    assert_eq!(
        plan(&aes, 2, Some(coders_kb + aes_kb + 2 * pipe_kb - 1)),
        (0, coders_kb)
    );
    // Room for the sized coder and the pipes, and none for the cipher.
    assert_eq!(plan(&aes, 2, Some(coders_kb + 2 * pipe_kb)), (0, coders_kb));
    // Without a limit the plan stands, and what it holds is still said.
    assert_eq!(plan(&aes, 2, None), (0b10, coders_kb + 2 * pipe_kb));
    // One thread plans nothing and reserves nothing.
    assert_eq!(plan(&aes, 1, Some(coders_kb)), (0, coders_kb));

    // BCJ2 over LZMA at eight threads: three coders, each off a pack
    // stream of its own.
    let graph = bcj2(EncoderMethod::ID_LZMA, 64 * MIB, 2 * MIB);
    assert_eq!(plan_pipes(&graph, 0b1110), 6);
    assert_eq!(
        plan(&graph, 8, Some(coders_kb + bcj2_kb + 6 * pipe_kb)),
        (0b1110, coders_kb + 6 * pipe_kb)
    );
    assert_eq!(
        plan(&graph, 8, Some(coders_kb + bcj2_kb + 6 * pipe_kb - 1)),
        (0, coders_kb)
    );
    assert_eq!(
        plan(&graph, 8, Some(coders_kb + 6 * pipe_kb)),
        (0, coders_kb)
    );
}

/// What the plan counts beside the sized coders: the model's figure for
/// each coder the chain check leaves out, and nothing twice.
#[test]
fn every_coder_the_chain_check_leaves_out_is_counted_for_the_pipes() {
    const MIB: u64 = 1 << 20;
    let kb = |coders: &[crate::block::Coder]| {
        unsized_coders_memory_kb(coders.iter().map(|coder| (coder, 64 * MIB)))
    };
    let with_properties = |method: &[u8], properties: &[u8]| {
        let mut coder = coder(method, 1);
        coder.set_properties(properties.to_vec().into());
        coder
    };
    // Sized coders are the chain check's: an LZMA coder of a 1 MiB
    // dictionary, an LZMA2 coder of the same, a PPMd coder of 16 MiB.
    let lzma = with_properties(EncoderMethod::ID_LZMA, &[0x5D, 0, 0, 0x10, 0]);
    let lzma2 = with_properties(EncoderMethod::ID_LZMA2, &[16]);
    assert_eq!(kb(&[lzma.clone(), lzma2.clone()]), 0);
    #[cfg(feature = "ppmd")]
    assert_eq!(
        kb(&[with_properties(EncoderMethod::ID_PPMD, &[6, 0, 0, 0, 1])]),
        0
    );
    // The rest at the model's figures, which add up along the chain.
    let aes = coder(EncoderMethod::ID_AES256_SHA256, 1);
    let bcj = coder(EncoderMethod::ID_BCJ_X86, 1);
    let bcj2 = coder(EncoderMethod::ID_BCJ2, 4);
    assert_eq!(kb(std::slice::from_ref(&aes)), 1024);
    assert_eq!(kb(std::slice::from_ref(&bcj2)), 16 * 1024);
    assert_eq!(kb(&[lzma2, bcj, aes]), 2 * 1024);
    assert_eq!(kb(&[bcj2, lzma.clone(), lzma.clone(), lzma]), 16 * 1024);
    assert_eq!(kb(&[coder(EncoderMethod::ID_COPY, 1)]), 0);
    assert_eq!(kb(&[coder(EncoderMethod::ID_ZSTD, 1)]), 160 * 1024);
    // No model, no figure: building the coder is what refuses it.
    assert_eq!(kb(&[coder(&[0x7F, 0x7F], 1)]), 0);
}

/// Every entry of an archive, in order, read at `threads`.
fn decode_all(archive: &[u8], password: &str, threads: u32) -> Vec<(String, Vec<u8>)> {
    decode_all_with_source(archive, password, threads, false)
}

fn decode_all_with_source(
    archive: &[u8],
    password: &str,
    threads: u32,
    complete: bool,
) -> Vec<(String, Vec<u8>)> {
    let mut reader = crate::ArchiveReader::new(io::Cursor::new(archive), password.into()).unwrap();
    if complete {
        reader.set_positional_source(archive.to_vec());
        reader.set_input_complete(true);
    }
    reader.set_threads(threads);
    let mut out = Vec::new();
    reader
        .for_each_entries(|entry, data| {
            let mut bytes = Vec::new();
            data.read_to_end(&mut bytes)?;
            out.push((entry.name().to_string(), bytes));
            Ok(true)
        })
        .unwrap();
    out
}

/// Whether any block of the archive runs a coder on a thread of its own
/// at `threads`.
fn pipelined(archive: &[u8], password: &str, threads: u32) -> bool {
    let archive = crate::Archive::read(&mut io::Cursor::new(archive), &password.into()).unwrap();
    archive
        .blocks
        .iter()
        .any(|block| offload_plan(block, threads) != 0)
}

fn fixtures() -> Vec<(&'static str, &'static [u8], &'static str)> {
    // Only the codec features below add to the list, so with none of them
    // it is never changed.
    #[allow(unused_mut)]
    let mut fixtures: Vec<(&'static str, &'static [u8], &'static str)> = vec![
        (
            "lzma2_bcj2",
            include_bytes!("../../tests/resources/7za433_7zip_lzma2_bcj2.7z"),
            "",
        ),
        (
            "delta_bcj2",
            include_bytes!("../../tests/resources/delta_bcj2.7z"),
            "",
        ),
        (
            "lzma2_bcj_x86",
            include_bytes!("../../tests/resources/decompress_example_lzma2_bcj_x86.7z"),
            "",
        ),
        (
            "bcj_arm64",
            include_bytes!("../../tests/resources/decompress_example_bcj_arm64.7z"),
            "",
        ),
        (
            "delta",
            include_bytes!("../../tests/resources/delta.7z"),
            "",
        ),
        (
            "solid",
            include_bytes!("../../tests/resources/solid.7z"),
            "",
        ),
        (
            "non_solid",
            include_bytes!("../../tests/resources/non_solid.7z"),
            "",
        ),
    ];
    #[cfg(feature = "aes256")]
    fixtures.extend([
        (
            "aes",
            include_bytes!("../../tests/resources/encrypted.7z").as_slice(),
            "sevenz-rust",
        ),
        (
            "aes_small",
            include_bytes!("../../tests/resources/aes_small_test.7z").as_slice(),
            "iBlm8NTigvru0Jr0",
        ),
    ]);
    #[cfg(feature = "ppmd")]
    fixtures.push(("ppmd", include_bytes!("../../tests/resources/ppmd.7z"), ""));
    #[cfg(feature = "bzip2")]
    fixtures.push((
        "bzip2",
        include_bytes!("../../tests/resources/bzip2_file.7z"),
        "",
    ));
    #[cfg(all(
        any(feature = "zstd", feature = "mzstd"),
        any(feature = "brotli", feature = "mbrotli")
    ))]
    fixtures.push((
        "zstd_brotli",
        include_bytes!("../../tests/resources/zstdmt-brotli.7z"),
        "",
    ));
    #[cfg(all(any(feature = "zstd", feature = "mzstd"), feature = "lz4"))]
    fixtures.push((
        "zstd_lz4",
        include_bytes!("../../tests/resources/zstdmt-lz4.7z"),
        "",
    ));
    fixtures
}

/// Every chain the fixtures carry decodes to the same bytes with its
/// coders on threads of their own as on the caller's thread alone.
#[test]
fn every_fixture_chain_decodes_the_same_as_a_pipeline() {
    for (name, archive, password) in fixtures() {
        let alone = decode_all(archive, password, 1);
        for threads in [2, 3, 4, 8] {
            let piped = with_any_stage_size(|| decode_all(archive, password, threads));
            assert!(piped == alone, "{name} at {threads} threads");
        }
    }
}

#[test]
fn complete_positional_graphs_match_with_full_or_refused_workers() {
    for (name, archive, password) in fixtures() {
        let alone = decode_all(archive, password, 1);
        for threads in [2, 4, 8] {
            for allowed in [0, 1, 8] {
                let direct = with_stage_threads(allowed, || {
                    with_any_stage_size(|| decode_all_with_source(archive, password, threads, true))
                });
                assert!(
                    direct == alone,
                    "{name}, threads={threads}, allowed={allowed}"
                );
            }
        }
    }
}

#[test]
fn owned_pack_input_runs_on_the_worker_and_keeps_error_order() {
    struct WorkerSource(FailsAfter);
    impl Read for WorkerSource {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            assert_eq!(std::thread::current().name(), Some("sevenz-coder"));
            self.0.read(out)
        }
    }
    let good = 3 * PIPE_CHUNK + 777;
    let mut pipeline = Pipeline::default();
    let input = pipeline
        .there(Stage::OwnedLeaf(
            Box::new(WorkerSource(FailsAfter { good })),
            u64::MAX,
        ))
        .unwrap();
    assert!(
        pipeline.inner.is_none(),
        "direct input must not open a feed pipe"
    );
    let stage = pipeline.spawn(input).unwrap();
    let mut reader = pipeline.here(stage);
    let mut out = Vec::new();
    let error = reader.read_to_end(&mut out).unwrap_err();
    assert_eq!(out, vec![7; good]);
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "broken coder");
}

#[test]
fn positional_graph_input_requires_complete_nonadaptive_permission() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ShortSource {
        bytes: Vec<u8>,
        reads: AtomicUsize,
    }
    impl crate::ReadAt for ShortSource {
        fn read_at(&self, out: &mut [u8], offset: u64) -> io::Result<usize> {
            // Exercise Interrupted and short reads without changing
            // the packed cursor or consuming bytes on the error.
            if self.reads.fetch_add(1, Ordering::Relaxed) == 0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let want = out.len().min(31);
            crate::ReadAt::read_at(&self.bytes, &mut out[..want], offset)
        }
        fn size(&self) -> io::Result<u64> {
            Ok(self.bytes.len() as u64)
        }
    }
    let (_, archive, password) = fixtures()
        .into_iter()
        .find(|(name, _, _)| *name == "lzma2_bcj2")
        .unwrap();
    for (complete, adaptive) in [(false, false), (true, true), (true, false)] {
        let source = Arc::new(ShortSource {
            bytes: archive.to_vec(),
            reads: AtomicUsize::new(0),
        });
        let mut reader =
            crate::ArchiveReader::new(io::Cursor::new(archive), password.into()).unwrap();
        let block_index = reader
            .archive()
            .blocks
            .iter()
            .position(|block| {
                block
                    .coders
                    .iter()
                    .any(|coder| coder.encoder_method_id() == EncoderMethod::ID_BCJ2)
            })
            .unwrap();
        // The corpus archive has two folders. Exercise just the BCJ2
        // graph: folder parallelism legitimately uses ReadAt even when
        // this graph's complete-input permission is false.
        let mut expected = Vec::new();
        reader
            .block_decoder(block_index)
            .unwrap()
            .for_each_entries(&mut |entry, data| {
                let mut bytes = Vec::new();
                data.read_to_end(&mut bytes)?;
                expected.push((entry.name().to_string(), bytes));
                Ok(true)
            })
            .unwrap();
        reader.set_positional_source(Arc::clone(&source));
        reader.set_input_complete(complete);
        reader.set_adaptive_lzma2(adaptive);
        reader.set_threads(4);
        let mut actual = Vec::new();
        with_any_stage_size(|| {
            reader
                .block_decoder(block_index)
                .unwrap()
                .for_each_entries(&mut |entry, data| {
                    let mut bytes = Vec::new();
                    data.read_to_end(&mut bytes)?;
                    actual.push((entry.name().to_string(), bytes));
                    Ok(true)
                })
        })
        .unwrap();
        assert!(actual == expected);
        assert_eq!(
            source.reads.load(Ordering::Relaxed) > 0,
            complete && !adaptive
        );
    }
}

#[test]
fn dropping_an_owned_pack_pipeline_joins_its_worker() {
    let mut pipeline = Pipeline::default();
    let input = pipeline
        .there(Stage::OwnedLeaf(
            Box::new(io::Cursor::new(data(8 << 20))),
            8 << 20,
        ))
        .unwrap();
    let stage = pipeline.spawn(input).unwrap();
    let mut reader = pipeline.here(stage);
    reader.read_exact(&mut [0; 1000]).unwrap();
    drop(reader);
    drop(pipeline);
}

#[test]
fn chunk_delivery_transfers_allocation_and_preserves_mixed_read_cursor() {
    let first = data(PIPE_CHUNK);
    let first_ptr = first.as_ptr();
    let tail = data(37);
    let mut pipeline = Pipeline::default();
    let pipe = pipeline.new_pipe();
    {
        let mut state = pipeline.inner().shared.lock();
        state.pipes[pipe].send(first, Ok(true));
        state.pipes[pipe].send(tail.clone(), Ok(false));
    }
    let mut reader = pipeline.top(Stage::There(pipe));
    let mut spare = vec![0; PIPE_CHUNK];
    assert!(reader.take_chunk(PIPE_CHUNK - 1, &mut spare).is_none());
    assert_eq!(
        reader.take_chunk(PIPE_CHUNK, &mut spare).unwrap().unwrap(),
        PIPE_CHUNK
    );
    assert_eq!(spare.as_ptr(), first_ptr);
    assert_eq!(spare, data(PIPE_CHUNK));
    let mut prefix = [0; 13];
    reader.read_exact(&mut prefix).unwrap();
    assert_eq!(prefix, tail[..13]);
    assert!(reader.take_chunk(PIPE_CHUNK, &mut spare).is_none());
    assert_eq!(spare.as_ptr(), first_ptr);
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, tail[13..]);
    for _ in 0..2 {
        assert_eq!(
            reader.take_chunk(PIPE_CHUNK, &mut spare).unwrap().unwrap(),
            0
        );
        assert!(spare.is_empty());
    }
}

#[test]
fn chunk_delivery_preserves_a_workers_prefix_before_its_error() {
    let good = 3 * PIPE_CHUNK + 777;
    let mut pipeline = Pipeline::default();
    let stage = pipeline.spawn(Box::new(FailsAfter { good })).unwrap();
    let mut reader = pipeline.top(stage);
    let mut buffer = vec![0; PIPE_CHUNK];
    let mut output = Vec::new();
    let error = loop {
        match reader.take_chunk(PIPE_CHUNK, &mut buffer).unwrap() {
            Ok(n) => {
                assert!(n > 0 && n <= PIPE_CHUNK);
                assert_eq!(n, buffer.len());
                output.extend_from_slice(&buffer);
            }
            Err(error) => break error,
        }
    };
    assert_eq!(output, vec![7; good]);
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "broken coder");
}

/// A stage thread the system refuses is not an error. The coder it was
/// for and those after it are built on the caller's thread, beside the
/// stages that did start, and the bytes are the same however many
/// threads were to be had.
#[test]
fn a_chain_refused_its_threads_decodes_on_the_callers() {
    for (name, archive, password) in fixtures() {
        let alone = decode_all(archive, password, 1);
        for allowed in 0..3 {
            let short = with_stage_threads(allowed, || {
                with_any_stage_size(|| decode_all(archive, password, 8))
            });
            assert!(short == alone, "{name} with {allowed} stage threads");
        }
    }
}

/// The refusal is the system's own error, and it comes before the coder
/// is built: the pack stream is still the chain's to read.
#[test]
fn a_refused_stage_thread_is_reported_before_the_coder_is_built() {
    let mut pipeline = Pipeline::default();
    let refused = with_stage_threads(0, || pipeline.reserve());
    assert!(refused.is_err());
    // A thread reserved and never given a coder ends on its own, and the
    // pipeline it belonged to still joins it.
    let unused = pipeline.reserve().unwrap();
    drop(unused);
    drop(pipeline);
}

/// The chains with two coders that cost CPU are the ones that run as a
/// pipeline, so the test above covers the pipeline and not just the
/// sequential path.
#[test]
fn the_chains_with_two_heavy_coders_or_a_filter_over_one_are_pipelined() {
    for (name, archive, password) in fixtures() {
        let heavy_pair = matches!(name, "lzma2_bcj2" | "aes" | "aes_small");
        let filtered = matches!(name, "lzma2_bcj_x86" | "delta");
        assert_eq!(
            with_any_stage_size(|| pipelined(archive, password, 4)),
            heavy_pair || filtered,
            "{name}"
        );
        // One thread is always the sequential chain.
        assert!(
            !with_any_stage_size(|| pipelined(archive, password, 1)),
            "{name}"
        );
    }
}
/// A checksum mismatch in a block whose coders ran as a pipeline is the
/// same located error as without one, naming the block it was in.
#[cfg(all(feature = "compress", feature = "aes256"))]
#[test]
fn a_pipelined_block_reports_its_own_checksum_mismatch() {
    use crate::encoder_options::AesEncoderOptions;
    use crate::{ArchiveEntry, ArchiveWriter, BlockDecoder};

    let files: Vec<Vec<u8>> = (0..3).map(|i| data((300 << 10) + i * 4099)).collect();
    let mut writer = ArchiveWriter::new(io::Cursor::new(Vec::new())).unwrap();
    writer.set_content_methods(vec![
        AesEncoderOptions::new("pw".into()).into(),
        EncoderMethod::LZMA.into(),
    ]);
    for (i, file) in files.iter().enumerate() {
        writer
            .push_archive_entry(
                ArchiveEntry::new_file(&format!("f{i}")),
                Some(io::Cursor::new(file.as_slice())),
            )
            .unwrap();
    }
    let bytes = writer.finish().unwrap().into_inner();
    let password: Password = "pw".into();
    let mut source = io::Cursor::new(bytes);
    let mut archive = crate::Archive::read(&mut source, &password).unwrap();
    assert_eq!(archive.blocks.len(), 3);
    archive.files[1].crc ^= 1;

    let mut decode = |block_index: usize, threads: u32| {
        BlockDecoder::new(threads, block_index, &archive, &password, &mut source)
            .for_each_entries(&mut |_, reader| {
                let mut sink = Vec::new();
                reader.read_to_end(&mut sink)?;
                Ok(true)
            })
            .map(|_| ())
    };
    for block_index in 0..3 {
        assert_ne!(
            with_any_stage_size(|| offload_plan(&archive.blocks[block_index], 4)),
            0
        );
        let piped = with_any_stage_size(|| decode(block_index, 4));
        let alone = decode(block_index, 1);
        if block_index != 1 {
            piped.unwrap();
            alone.unwrap();
            continue;
        }
        // Under AES a mismatch may be the wrong password, and says so;
        // either way it is block 1's, and the same with or without the
        // pipeline.
        let piped = piped.unwrap_err();
        assert!(
            matches!(piped, Error::BlockDecode { block_index: 1, .. }),
            "{piped:?}"
        );
        assert!(format!("{piped:?}").contains("ChecksumVerificationFailed"));
        assert_eq!(format!("{piped:?}"), format!("{:?}", alone.unwrap_err()));
    }
}

/// An LZMA2 coder of one run under a filter gets a stage of its own, and
/// the block still ends in the same bytes, or the same error, as on one
/// thread: also where the limit cannot hold the pipes, and where there is
/// no thread to be had.
#[cfg(feature = "compress")]
#[test]
fn one_run_under_a_filter_reads_the_same_as_on_one_thread() {
    use crate::EncoderConfiguration;
    use crate::encoder_options::{DeltaOptions, Lzma2Options};
    use crate::{ArchiveEntry, ArchiveLimits, ArchiveReader, ArchiveWriter};

    let plain = data(3 << 20);
    let lzma2 = || Lzma2Options::from_level(1).into();
    for (packer, filter) in [
        (lzma2(), EncoderMethod::BCJ_ARM64_FILTER.into()),
        (lzma2(), DeltaOptions::from_distance(4).into()),
        #[cfg(feature = "bzip2")]
        (
            EncoderMethod::BZIP2.into(),
            EncoderMethod::BCJ_X86_FILTER.into(),
        ),
    ] {
        let packer: EncoderConfiguration = packer;
        let single_run = packer.method == EncoderMethod::LZMA2;
        let mut writer = ArchiveWriter::new(io::Cursor::new(Vec::new())).unwrap();
        writer.set_content_methods(vec![packer, filter]);
        writer
            .push_archive_entry(
                ArchiveEntry::new_file("one"),
                Some(io::Cursor::new(plain.as_slice())),
            )
            .unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        let archive =
            crate::Archive::read(&mut io::Cursor::new(&bytes), &Password::empty()).unwrap();
        assert!(
            !single_run
                || crate::codec::lzma_turbo::is_single_run(
                    &mut io::Cursor::new(&bytes),
                    32,
                    archive.pack_sizes[0],
                    plain.len() as u64,
                )
        );
        let mut damaged = bytes.clone();
        let middle = 32 + usize::try_from(archive.pack_sizes[0]).unwrap() / 2;
        damaged[middle] ^= 0x55;

        let read = |bytes: &[u8], threads: u32, positional: bool, limit: u64| {
            let mut reader = ArchiveReader::with_limits(
                io::Cursor::new(bytes.to_vec()),
                Password::empty(),
                ArchiveLimits::memory(limit),
            )
            .unwrap();
            reader.set_input_complete(true);
            if positional {
                reader.set_positional_source(bytes.to_vec());
            }
            reader.set_threads(threads);
            let mut out = Vec::new();
            let result = reader.for_each_entries_direct(|_, input| {
                input.write_rest(&mut out)?;
                Ok(true)
            });
            (result.map_err(|error| error.to_string()), out)
        };
        let roomy = u64::MAX;
        let tight =
            crate::container::block_coders_resident(&archive.blocks[0], &ArchiveLimits::default())
                .unwrap()
                + (PIPE_BYTES as u64) / 2;
        for input in [&bytes, &damaged] {
            let alone = read(input, 1, false, roomy);
            assert_eq!(alone.0.is_ok(), std::ptr::eq(input, &bytes));
            assert!(alone.0.is_err() || alone.1 == plain);
            for threads in [2, 8] {
                for positional in [false, true] {
                    for limit in [roomy, tight] {
                        for allowed in [0, 1] {
                            let piped = with_stage_threads(allowed, || {
                                read(input, threads, positional, limit)
                            });
                            assert_eq!(piped.0, alone.0);
                            // Up to the error, the same bytes; how many
                            // were delivered before it depends on the
                            // pieces they came in.
                            let common = piped.1.len().min(alone.1.len());
                            assert!(piped.1[..common] == alone.1[..common]);
                            assert!(alone.0.is_err() || piped.1.len() == alone.1.len());
                        }
                    }
                }
            }
        }
    }
}

/// A coder that hands out `good` bytes and then panics.
struct PanicsAfter {
    good: usize,
}

impl Read for PanicsAfter {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.good == 0 {
            panic!("coder stage test panic");
        }
        let n = out.len().min(self.good).min(4093);
        out[..n].fill(9);
        self.good -= n;
        Ok(n)
    }
}

/// A coder that never ends.
struct Endless(u8);

impl Read for Endless {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(5003);
        out[..n].fill(self.0);
        self.0 = self.0.wrapping_add(1);
        Ok(n)
    }
}

/// A stage whose coder panics hands on the pieces it sent and then an
/// error, and the stage above it hands that error on in turn: the panic
/// stays on its thread, and nobody is left waiting on its pipe.
#[test]
fn a_panicking_stage_delivers_what_it_made_and_then_an_error() {
    for good in [0, 1, PIPE_CHUNK - 1, 2 * PIPE_CHUNK + 333] {
        for depth in 1..=2 {
            let mut pipeline = Pipeline::default();
            let mut stage = pipeline.spawn(Box::new(PanicsAfter { good })).unwrap();
            for _ in 1..depth {
                let input = pipeline.there(stage).unwrap();
                stage = pipeline.spawn(input).unwrap();
            }
            let mut reader = pipeline.here(stage);
            let mut out = Vec::new();
            let error = reader.read_to_end(&mut out).unwrap_err();
            // The piece being filled when the coder panicked goes with
            // the unwind; every piece sent before it arrives.
            let sent = good / PIPE_CHUNK * PIPE_CHUNK;
            assert_eq!(out, vec![9; sent], "{good} bytes, {depth} stages");
            assert_eq!(error.to_string(), "internal error: a coder stage panicked");
            assert!(reader.read(&mut [0u8; 8]).is_err());
            drop(reader);
            drop(pipeline);
        }
    }
}

/// Dropping a chain whose stages are all still running joins every one
/// of them, wherever its reader stopped: before its first byte, inside a
/// piece, or at a piece's edge.
#[test]
fn dropping_a_chain_while_every_stage_runs_joins_them_all() {
    for read in [0, 1, PIPE_CHUNK, 3 * PIPE_CHUNK + 17] {
        for depth in 1..=3 {
            let mut pipeline = Pipeline::default();
            let mut stage = pipeline.spawn(Box::new(Endless(depth as u8))).unwrap();
            for _ in 1..depth {
                let input = pipeline.there(stage).unwrap();
                stage = pipeline.spawn(input).unwrap();
            }
            let mut reader = pipeline.here(stage);
            let mut some = vec![0u8; read];
            reader.read_exact(&mut some).unwrap();
            drop(reader);
            drop(pipeline);
        }
    }
}

/// A caller-fed pack stream under running stages, dropped part way: the
/// feed and the stages over it are let go together.
#[test]
fn dropping_a_fed_chain_part_way_joins_its_stages() {
    for read in [1, PIPE_CHUNK + 5] {
        let mut pipeline = Pipeline::default();
        let leaf = Stage::Leaf(Box::new(Endless(7)), u64::MAX);
        let input = pipeline.there(leaf).unwrap();
        let stage = pipeline.spawn(input).unwrap();
        let input = pipeline.there(stage).unwrap();
        let stage = pipeline.spawn(input).unwrap();
        let mut reader = pipeline.top(stage);
        let mut some = vec![0u8; read];
        reader.read_exact(&mut some).unwrap();
        drop(reader);
        drop(pipeline);
    }
}
