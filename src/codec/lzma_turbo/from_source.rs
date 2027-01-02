//! Parallel LZMA2 decode of a stream that can be read at an offset.
//!
//! Fed through a `Read`, a run is held packed until a worker has decoded it.
//! With a positional source the thread that decodes a run reads it too, a
//! piece at a time, so a thread holds its run's output and one piece. The
//! decoder finds the runs itself, and [`Lzma2MtReader`] only says how many
//! threads to use and hands the output on.

use std::{io::Read, sync::Arc};

use lzma_turbo::{DrainStatus, Lzma2RunScanner};

use super::{
    Lzma2MtReader, MT_IDLE_TURNS_BEFORE_STALLED, MT_INPUT_READ_BYTES, MT_SHAPE_RUNS, PackedInput,
    RunShape,
};
use crate::positional::ReadAt;

/// Bytes read at a chunk header: a header is at most six.
const HEADER_READ_BYTES: usize = 64;

/// This crate's positional source as `lzma-turbo`'s.
struct Source(Arc<dyn ReadAt>);

impl lzma_turbo::ReadAt for Source {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
        self.0.read_at(buf, offset)
    }
}

/// The first [`MT_SHAPE_RUNS`] runs of `packed`, found from its chunk headers
/// alone, or `None` for a stream without that many, for one whose run goes on
/// past `longest` decoded bytes, and for headers that do not read or scan.
fn first_runs(packed: &PackedInput, longest: u64) -> Option<Vec<RunShape>> {
    let mut scanner = Lzma2RunScanner::new();
    let mut runs = Vec::with_capacity(MT_SHAPE_RUNS as usize);
    let mut closed = 0;
    let mut header = [0u8; HEADER_READ_BYTES];
    loop {
        while let Some(run) = scanner.next_run() {
            if !run.has_dict_reset || run.unpacked_len > longest {
                return None;
            }
            closed = run.out_offset + run.unpacked_len;
            runs.push(RunShape::of(&run));
            if runs.len() == MT_SHAPE_RUNS as usize {
                return Some(runs);
            }
        }
        if scanner.finished() || scanner.out_position().saturating_sub(closed) > longest {
            return None;
        }
        scanner.skip_payload(packed.len.saturating_sub(scanner.in_position()));
        let left = packed.len.saturating_sub(scanner.in_position());
        let want = usize::try_from(left).map_or(header.len(), |left| left.min(header.len()));
        let at = packed.offset.checked_add(scanner.in_position())?;
        let read = match packed.source.read_at(&mut header[..want], at) {
            Ok(read) if read > 0 && read <= want => read,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(_) | Err(_) => return None,
        };
        scanner.feed(&header[..read]).ok()?;
    }
}

impl<R: Read> Lzma2MtReader<R> {
    /// Has the workers read their runs from `packed` themselves, and returns
    /// whether they will. `unlimited` is whether the caller set no memory
    /// limit.
    ///
    /// Only for a stream that opens with runs a worker can take, each within
    /// the limit beside the dictionary. Anything else is fed as it is from a
    /// `Read`: one long run gains nothing from being read where it is decoded,
    /// and a header that does not scan is reported the same way with a
    /// positional source and without. The bound on a run is the one past which
    /// a fed stream is given up as a single run, so what is read here is a
    /// header for each 64 KiB chunk of two such runs at most.
    ///
    /// A stream left to be fed because neither run fits is not read ahead for
    /// workers that cannot take one: see [`Self::must_decode_here`].
    pub(super) fn take_source(&mut self, packed: &PackedInput, unlimited: bool) -> bool {
        if cfg!(target_arch = "wasm32") {
            // No worker can be started there.
            return false;
        }
        let Some(runs) = first_runs(packed, self.run_cap.max(self.give_up_bytes)) else {
            return false;
        };
        let room = self.limit.saturating_sub(self.spare_dictionary);
        let fits = |run: &RunShape| {
            let cost = self.decoder.dispatch_cost(run.unpacked);
            cost.saturating_add(MT_INPUT_READ_BYTES as u64) <= room
        };
        if !runs.iter().all(fits) {
            let fed = |run: &RunShape| self.run_fits(run.packed, run.unpacked);
            self.opens_too_large = !runs.iter().any(fed);
            return false;
        }
        let source = Arc::new(Source(Arc::clone(&packed.source)));
        if self
            .decoder
            .set_source(source, packed.offset, packed.len, MT_INPUT_READ_BYTES)
            .is_err()
        {
            return false;
        }
        // The decoder sets the dictionary's share aside itself, before it
        // first decodes on this thread. Without a limit the budget is for the
        // runs alone.
        self.decoder.set_dictionary_charged(true);
        if unlimited && self.spare_dictionary == 0 {
            self.decoder
                .set_memory_limit(self.limit.saturating_add(self.dictionary));
        }
        self.spare_dictionary = 0;
        // Waited for here, where the wait is counted.
        self.decoder.set_hand_back_waits(true);
        self.from_source = true;
        for run in &runs {
            self.note_shape(run.is_stored());
            self.judged += run.packed;
        }
        true
    }

    /// Applies the thread ceiling. One thread is this one: nothing is read
    /// ahead here that a second would be needed for, and a wider ceiling
    /// applies from the run after the one being decoded.
    fn sync_source_threads(&mut self) {
        let want = self.control.threads().min(self.shape_threads());
        if want != self.applied_threads {
            self.decoder.set_threads(want.max(1) as usize);
            self.applied_threads = want;
        }
    }

    /// Takes note of the run the decoder is to claim next, and of how many it
    /// has found, claimed and handed over.
    fn note_source_runs(&mut self) {
        // The runs are seen as they pass the front, which at most leaves some
        // of a stream's runs without a say in its shape.
        let next = self.decoder.backlog().next().copied();
        if let Some(run) = next
            && run.in_offset >= self.judged
        {
            self.judged = run.in_offset + run.packed_len;
            self.note_shape(RunShape::of(&run).is_stored());
        }
        let ledger = self.decoder.ledger();
        let claimed = self.decoder.runs_claimed();
        self.runs_seen = claimed + self.decoder.pending_runs() as u64;
        self.runs_delivered = claimed - (ledger.runs_out + ledger.runs_waiting) as u64;
    }

    /// [`Self::deliver`], for a stream the workers read themselves.
    pub(super) fn deliver_from_source(
        &mut self,
        want: usize,
        to: &mut dyn FnMut(&[u8]),
    ) -> std::io::Result<usize> {
        let mut idle_turns = 0u32;
        loop {
            if self.finished || want == 0 {
                return Ok(0);
            }
            self.sync_source_threads();
            let mut direct = 0;
            let started = self.trace.is_some().then(std::time::Instant::now);
            let status = self.decoder.drain_upto(want, |_, bytes| {
                to(bytes);
                direct += bytes.len();
            });
            if let (Some(t), Some(started)) = (self.trace.as_mut(), started) {
                t.drain += started.elapsed();
                t.drains += 1;
                t.out_bytes += direct as u64;
            }
            let status = match status {
                Ok(status) => status,
                Err(err) => {
                    self.control.finish();
                    return Err(self.lzma_error(err));
                }
            };
            self.collect_checks();
            self.note_source_runs();
            self.publish();
            self.sample_ledger();
            self.ledger_look();
            if status == DrainStatus::Finished {
                self.finished = true;
                self.control.finish();
            }
            if direct > 0 {
                return Ok(direct);
            }
            if self.finished {
                return Ok(0);
            }
            self.note_wave();
            if self.timed_wait_for_worker() {
                idle_turns = 0;
                continue;
            }
            idle_turns += 1;
            if idle_turns >= MT_IDLE_TURNS_BEFORE_STALLED {
                self.control.finish();
                return Err(
                    crate::Error::corrupted("LZMA2 decode stopped making progress").into_io(),
                );
            }
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::io::{self, Cursor};

    use super::*;
    use crate::codec::lzma_turbo::Lzma2Control;

    const CHUNK: usize = 64 << 10;
    /// A dictionary of 2 MiB.
    const PROP: u8 = 18;
    const DICT: u64 = 2 << 20;
    const PIECE: u64 = MT_INPUT_READ_BYTES as u64;
    /// What is in the source before the stream.
    const LEAD: usize = 7;

    /// A stream with a run of stored chunks for each count in `runs`, and what
    /// it decodes to.
    fn stream(runs: &[usize]) -> (Vec<u8>, Vec<u8>) {
        let (mut packed, mut plain) = (Vec::new(), Vec::new());
        let mut state = 1u64;
        for &chunks in runs {
            for chunk in 0..chunks {
                packed.push(if chunk == 0 { 1 } else { 2 });
                packed.extend_from_slice(&((CHUNK - 1) as u16).to_be_bytes());
                let from = plain.len();
                plain.extend((0..CHUNK).map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    (state >> 24) as u8
                }));
                packed.extend_from_slice(&plain[from..]);
            }
        }
        packed.push(0);
        (packed, plain)
    }

    /// Bytes that cannot be read from `fails_at` on.
    struct Failing {
        bytes: Vec<u8>,
        fails_at: u64,
    }

    impl ReadAt for Failing {
        fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
            if offset >= self.fails_at {
                return Err(io::Error::other("the disk went away"));
            }
            let room = usize::try_from(self.fails_at - offset).unwrap_or(usize::MAX);
            let want = buf.len().min(room);
            self.bytes.as_slice().read_at(&mut buf[..want], offset)
        }

        fn size(&self) -> io::Result<u64> {
            Ok(self.bytes.len() as u64)
        }
    }

    fn input(packed: &[u8], fails_at: u64) -> PackedInput {
        let mut bytes = vec![0xA5; LEAD];
        bytes.extend_from_slice(packed);
        // Not part of the stream.
        bytes.extend_from_slice(&[0xA5; 99]);
        PackedInput {
            source: Arc::new(Failing { bytes, fails_at }),
            offset: LEAD as u64,
            len: packed.len() as u64,
        }
    }

    /// A reader with `room` bytes for its runs, and the dictionary's beside
    /// them when that is a limit.
    fn reader<R: Read>(input: R, threads: u32, room: u64) -> Lzma2MtReader<R> {
        let limited = room != u64::MAX;
        let mut rd = Lzma2MtReader::new(
            input,
            PROP,
            threads,
            if limited { room + DICT } else { room },
            Arc::new(Lzma2Control::new(threads)),
            &[],
            None,
        )
        .expect("build the reader");
        rd.spare_dictionary = if limited { DICT } else { 0 };
        // Every run here is stored, and narrows the decode of itself.
        rd.dense_threads = u32::MAX;
        rd
    }

    /// The same over a source, which has to be taken; its `Read` has nothing.
    fn from_source(packed: &PackedInput, threads: u32, room: u64) -> Lzma2MtReader<io::Empty> {
        let mut rd = reader(io::empty(), threads, room);
        assert!(rd.take_source(packed, room == u64::MAX));
        rd
    }

    fn drain<R: Read>(
        rd: &mut Lzma2MtReader<R>,
        step: usize,
        mut look: impl FnMut(&mut Lzma2MtReader<R>),
    ) -> (Vec<u8>, io::Result<()>) {
        let mut out = Vec::new();
        let mut buf = vec![0; step];
        loop {
            let read = rd.read(&mut buf);
            look(rd);
            match read {
                Ok(0) => return (out, Ok(())),
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(error) => return (out, Err(error)),
            }
        }
    }

    #[test]
    fn a_source_decodes_to_what_the_fed_stream_does() {
        for runs in [&[4; 9][..], &[1, 30, 2, 2, 17, 1, 1, 1], &[1, 1]] {
            let (packed, plain) = stream(runs);
            let input = input(&packed, u64::MAX);
            for threads in [2, 3, 8] {
                for room in [4 << 20, u64::MAX] {
                    for step in [1000, 4 << 20] {
                        let mut rd = from_source(&input, threads, room);
                        let (out, end) = drain(&mut rd, step, |_| {});
                        end.expect("decode");
                        assert!(out == plain, "{runs:?}, {threads} threads, {room}, {step}");
                        assert_eq!(rd.read(&mut [0; 9]).expect("the end again"), 0);
                    }
                }
            }
        }
    }

    /// Everything held is within the limit at every step, the dictionary
    /// counted from the first byte decoded in it, and a run costs its output
    /// and a piece.
    #[test]
    fn a_limit_covers_the_runs_the_pieces_and_the_dictionary() {
        const RUN: usize = 24;
        let room = (RUN * CHUNK) as u64 + 2 * PIECE;
        for (runs, chased) in [
            (&[RUN; 8][..], false),
            // Over the limit, with others before it and after.
            (&[RUN, RUN, 90, RUN, RUN, RUN], true),
            (&[4, 4, 4, 4, 90, 4, 90], true),
        ] {
            let (packed, plain) = stream(runs);
            let input = input(&packed, u64::MAX);
            for threads in [2, 4] {
                let mut rd = from_source(&input, threads, room);
                let mut most_out = 0;
                let (out, end) = drain(&mut rd, 16 << 10, |rd| {
                    most_out = most_out.max(rd.busy_workers());
                    let held = rd.decoder.held_bytes() + rd.decoder.parked_bytes();
                    let chased = rd.decoder.chase_decoded_bytes() > 0;
                    let dictionary = if chased { DICT } else { 0 };
                    assert!(
                        held + dictionary <= room + DICT,
                        "{runs:?}, {threads} threads: {held} and {dictionary}"
                    );
                });
                end.expect("decode");
                assert!(out == plain, "{runs:?}, {threads} threads");
                let peak = rd.decoder.ledger().peak_held_bytes;
                assert!(peak <= room + DICT, "{runs:?}, {threads} threads: {peak}");
                assert_eq!(rd.decoder.chase_decoded_bytes() > 0, chased);
                // Packed and unpacked, two of these runs are 6 MiB and the
                // limit is 4.
                assert!(most_out >= 2, "{runs:?}, {threads} threads: {most_out}");
            }
        }
    }

    #[test]
    fn a_stream_its_workers_cannot_start_on_is_fed() {
        let (good, _) = stream(&[4, 4, 4]);
        let run = 4 * (CHUNK + 3);
        let refused = |packed: &[u8], room: u64, fails_at: u64| {
            let mut rd = reader(io::empty(), 4, room);
            !rd.take_source(&input(packed, fails_at), room == u64::MAX) && !rd.from_source
        };
        assert!(!refused(&good, 1 << 20, u64::MAX));
        // One run, and a second the limit does not hold.
        assert!(refused(&stream(&[40]).0, u64::MAX, u64::MAX));
        assert!(refused(&stream(&[4, 40]).0, 1 << 20, u64::MAX));
        // Headers that end, do not scan, or do not read.
        assert!(refused(&[], u64::MAX, u64::MAX));
        assert!(refused(&good[..run + CHUNK], u64::MAX, u64::MAX));
        let mut broken = good.clone();
        broken[run + CHUNK + 3] = 0x7F;
        assert!(refused(&broken, u64::MAX, u64::MAX));
        assert!(refused(&good, u64::MAX, run as u64));
    }

    /// A stream refused because its first runs are all over the limit is not
    /// read ahead from its first byte on. One that opens with a run that fits
    /// is.
    #[test]
    fn a_stream_of_runs_over_the_limit_is_not_read_ahead() {
        let room = 7 << 20;
        let (packed, plain) = stream(&[128; 3]);
        for threads in [2, 8] {
            let mut rd = reader(Cursor::new(packed.clone()), threads, room);
            assert!(!rd.take_source(&input(&packed, u64::MAX), false));
            assert!(rd.opens_too_large);
            let (out, end) = drain(&mut rd, 16 << 10, |rd| {
                let most = 2 * super::super::MT_INPUT_CHUNK + MT_INPUT_READ_BYTES;
                assert!(rd.held <= most, "{threads} threads: {} queued", rd.held);
            });
            end.expect("decode");
            assert!(out == plain);
        }
        for (runs, room) in [(&[4, 40][..], 1 << 20), (&[40, 4], 1 << 20), (&[4, 4], 8)] {
            let mut rd = reader(io::empty(), 4, room);
            assert!(!rd.take_source(&input(&stream(runs).0, u64::MAX), false));
            assert_eq!(rd.opens_too_large, room == 8, "{runs:?}");
        }
    }

    #[test]
    fn a_damaged_source_fails_as_the_fed_stream_does() {
        let (whole, plain) = stream(&[4; 6]);
        let run = 4 * (CHUNK + 3);
        let mut broken = whole.clone();
        broken[4 * run + CHUNK + 3] = 0x7F;
        let mut ends = whole.clone();
        ends.truncate(whole.len() - 1);
        for (name, packed) in [
            ("cut in a chunk", &whole[..4 * run + 3 * CHUNK]),
            ("cut in a header", &whole[..4 * run + 2]),
            ("no end marker", &ends),
            ("a header that is none", &broken),
        ] {
            for threads in [2, 4] {
                let (_, fed) = drain(
                    &mut reader(Cursor::new(packed.to_vec()), threads, u64::MAX),
                    9999,
                    |_| {},
                );
                let fed = fed.expect_err(name);
                let mut rd = from_source(&input(packed, u64::MAX), threads, u64::MAX);
                let (out, error) = drain(&mut rd, 9999, |_| {});
                let error = error.expect_err(name);
                assert_eq!(error.kind(), fed.kind(), "{name}: {error} for {fed}");
                assert!(plain.starts_with(&out), "{name}");
                // All of the whole runs, but for what the read that failed had
                // copied out: an error is returned in place of it, as it is
                // for a fed stream.
                assert!(out.len() + 9999 > 16 * CHUNK, "{name}: {} bytes", out.len());
            }
        }
    }

    #[test]
    fn a_source_that_fails_gives_its_own_error() {
        let (packed, plain) = stream(&[4; 6]);
        for threads in [2, 4] {
            let fails_at = (LEAD + 9 * CHUNK) as u64;
            let mut rd = from_source(&input(&packed, fails_at), threads, u64::MAX);
            let (out, error) = drain(&mut rd, 9999, |_| {});
            let error = error.expect_err("the source fails");
            assert_eq!(error.to_string(), "the disk went away");
            assert!(plain.starts_with(&out) && out.len() >= 8 * CHUNK);
        }
    }

    /// The caller's ceiling is followed while the decode runs: one thread is
    /// the calling one, and a wider ceiling brings the workers back.
    #[test]
    fn a_ceiling_changed_part_way_through_is_followed() {
        let (packed, plain) = stream(&[4; 24]);
        let mut rd = from_source(&input(&packed, u64::MAX), 4, 8 << 20);
        let mut taken = 0;
        let mut claimed = 0;
        let (out, end) = drain(&mut rd, CHUNK, |rd| {
            taken += 1;
            match taken {
                2 => rd.control.set_threads(1),
                40 => {
                    assert_eq!(rd.applied_threads, 1);
                    assert!(rd.decoder.chase_decoded_bytes() > 0);
                    assert_eq!(rd.busy_workers(), 0);
                    rd.control.set_threads(3);
                }
                48 => claimed = rd.busy_workers(),
                _ => {}
            }
        });
        end.expect("decode");
        assert!(out == plain);
        assert_eq!(claimed, 3);
    }

    /// A stream of stored runs is decoded on as many threads as one that is
    /// fed, from the first run.
    #[test]
    fn stored_runs_keep_their_own_ceiling() {
        let (packed, plain) = stream(&[4; 12]);
        let mut rd = from_source(&input(&packed, u64::MAX), 8, u64::MAX);
        rd.dense_threads = super::super::MT_DENSE_THREADS;
        let (out, end) = drain(&mut rd, CHUNK, |_| {});
        end.expect("decode");
        assert!(out == plain);
        assert!(rd.dense);
        assert_eq!(rd.applied_threads, super::super::MT_DENSE_THREADS);
        assert!(rd.decoder.spawned_threads() <= 2);
    }
}
