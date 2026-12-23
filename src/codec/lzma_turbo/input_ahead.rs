//! Packed input for the parallel LZMA2 reader, read on threads of its own.
//!
//! The reader hands its decoder whole runs, so a worker cannot start until
//! its run has been read, and on one thread the last of eight 128 MiB runs
//! waits for the seven before it. With a positional source the pieces of the
//! stream are read by several threads at once and taken in stream order, so
//! the runs reach the workers sooner. The delivering thread still walks the
//! chunk headers and feeds the decoder; only the reads, the page faults of
//! the buffers they fill and, in an encrypted folder, the decryption that is
//! part of its source's read, are moved.
//!
//! Piece `n` always goes to thread `n % threads`, whose two channels are each
//! in stream order, so nothing is reordered here. At most
//! [`PIECES_PER_THREAD`] pieces a thread are asked for and not yet taken,
//! which is what [`InputAhead::held_bytes`] counts.
//!
//! A read's error is returned where its piece would have been, after every
//! piece before it. A thread that panics is resumed on the thread that takes
//! its piece. Dropping an [`InputAhead`] closes the channels and waits for the
//! reads in progress, so nothing reads on once the decode is over.

use std::{
    collections::VecDeque,
    io,
    sync::{
        Arc,
        mpsc::{Receiver, Sender, channel},
    },
    thread::JoinHandle,
};

use crate::positional::ReadAt;

/// Pieces asked of one thread and not yet taken: the one it is reading, and
/// the next, so that it never waits to be asked.
pub(super) const PIECES_PER_THREAD: usize = 2;

/// A stream that can be read at an offset: `len` bytes of `source` from
/// `offset`.
#[derive(Clone)]
pub(crate) struct PackedInput {
    pub(crate) source: Arc<dyn ReadAt>,
    pub(crate) offset: u64,
    pub(crate) len: u64,
}

/// A piece to read: a buffer to reuse, and the bytes to fill it with.
struct Ask {
    piece: Vec<u8>,
    offset: u64,
    len: usize,
}

struct Reader {
    /// `None` once the thread is to stop.
    asks: Option<Sender<Ask>>,
    pieces: Receiver<io::Result<Vec<u8>>>,
    thread: Option<JoinHandle<()>>,
}

impl Reader {
    fn spawn(source: Arc<dyn ReadAt>) -> io::Result<Self> {
        let (asks, asked) = channel::<Ask>();
        let (give, pieces) = channel();
        let thread = std::thread::Builder::new()
            .name("sevenz-input".into())
            .spawn(move || {
                for ask in asked {
                    if give.send(read_piece(&*source, ask)).is_err() {
                        return;
                    }
                }
            })?;
        Ok(Self {
            asks: Some(asks),
            pieces,
            thread: Some(thread),
        })
    }

    /// The thread is gone with a piece owed, which only a panic in the source
    /// does: it goes on here.
    fn gone(&mut self) -> io::Error {
        self.asks = None;
        if let Some(thread) = self.thread.take()
            && let Err(payload) = thread.join()
        {
            std::panic::resume_unwind(payload);
        }
        io::Error::other("the archive's input thread stopped")
    }
}

/// One pack stream, read in order by several threads. See the module.
pub(crate) struct InputAhead {
    readers: Vec<Reader>,
    /// Length of each piece asked for and not yet taken, in stream order.
    owed: VecDeque<usize>,
    /// Pieces taken so far, which says whose the next one is.
    taken: usize,
    /// The next byte to ask for, and the end of the stream.
    offset: u64,
    end: u64,
    /// The kind of the error that ended the reading, returned again by every
    /// later take: the pieces after it are not the next bytes of the stream.
    failed: Option<io::ErrorKind>,
}

impl InputAhead {
    /// Reads `len` bytes of `source` from `offset` on up to `threads` threads,
    /// or `None` when the system gives none.
    pub(crate) fn new(
        source: &Arc<dyn ReadAt>,
        offset: u64,
        len: u64,
        threads: usize,
    ) -> Option<Self> {
        let end = offset.checked_add(len)?;
        let readers: Vec<Reader> = (0..threads)
            .map_while(|_| Reader::spawn(Arc::clone(source)).ok())
            .collect();
        (!readers.is_empty()).then_some(Self {
            readers,
            owed: VecDeque::new(),
            taken: 0,
            offset,
            end,
            failed: None,
        })
    }

    /// The next piece of the stream, in order and at most `unit` bytes; empty
    /// at its end. Asks for the pieces after it, the first of them into
    /// `spare`.
    pub(crate) fn next(&mut self, spare: Option<Vec<u8>>, unit: usize) -> io::Result<Vec<u8>> {
        if let Some(kind) = self.failed {
            return Err(kind.into());
        }
        let piece = self.take(spare, unit);
        if let Err(error) = &piece {
            self.failed = Some(error.kind());
        }
        piece
    }

    fn take(&mut self, mut spare: Option<Vec<u8>>, unit: usize) -> io::Result<Vec<u8>> {
        while self.owed.len() < self.readers.len() * PIECES_PER_THREAD && self.offset < self.end {
            let len = usize::try_from(self.end - self.offset).map_or(unit, |left| left.min(unit));
            let at = (self.taken + self.owed.len()) % self.readers.len();
            let ask = Ask {
                piece: spare.take().unwrap_or_default(),
                offset: self.offset,
                len,
            };
            let reader = &mut self.readers[at];
            if reader
                .asks
                .as_ref()
                .is_none_or(|asks| asks.send(ask).is_err())
            {
                // A thread that is gone still owes what it was asked before
                // it went, and says so when that piece is taken.
                if self.owed.is_empty() {
                    return Err(reader.gone());
                }
                break;
            }
            self.owed.push_back(len);
            self.offset += len as u64;
        }
        let Some(len) = self.owed.pop_front() else {
            return Ok(Vec::new());
        };
        let at = self.taken % self.readers.len();
        self.taken += 1;
        let piece = match self.readers[at].pieces.recv() {
            Ok(piece) => piece?,
            Err(_) => return Err(self.readers[at].gone()),
        };
        if piece.len() < len {
            // The source ends inside this piece, so the stream does too.
            self.owed.clear();
            self.offset = self.end;
        }
        Ok(piece)
    }

    /// Bytes asked for and not yet taken: the buffers held here.
    pub(crate) fn held_bytes(&self) -> u64 {
        self.owed.iter().map(|&len| len as u64).sum()
    }
}

impl Drop for InputAhead {
    fn drop(&mut self) {
        // Every channel is closed before any thread is waited for, so that
        // they all stop at once.
        for reader in &mut self.readers {
            reader.asks = None;
        }
        for reader in &mut self.readers {
            if let Some(thread) = reader.thread.take() {
                // A panic in a read nobody took is no part of the decode.
                let _ = thread.join();
            }
        }
    }
}

fn read_piece(source: &dyn ReadAt, ask: Ask) -> io::Result<Vec<u8>> {
    let Ask {
        mut piece,
        offset,
        len,
    } = ask;
    // A `ReadAt` may look at the buffer it is handed, so it is handed zeros. A
    // new buffer is asked for zeroed, which fresh memory from the system
    // already is, rather than written over to make it so.
    piece.clear();
    if piece.capacity() < len {
        piece = vec![0; len];
    } else {
        piece.resize(len, 0);
    }
    let mut filled = 0;
    while filled < len {
        match source.read_at(&mut piece[filled..], offset + filled as u64) {
            Ok(0) => break,
            Ok(n) if n > len - filled => {
                return Err(io::Error::other("the archive source read past its buffer"));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    piece.truncate(filled);
    Ok(piece)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i / 251 + i) as u8).collect()
    }

    fn drain(ahead: &mut InputAhead, unit: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut spare = None;
        loop {
            let piece = ahead.next(spare.take(), unit)?;
            if piece.is_empty() {
                return Ok(out);
            }
            assert!(piece.len() <= unit);
            out.extend_from_slice(&piece);
            assert!(ahead.held_bytes() <= (3 * PIECES_PER_THREAD * unit) as u64);
            spare = Some(piece);
        }
    }

    #[test]
    fn pieces_come_in_stream_order_at_every_width() {
        let data = bytes(10_007);
        let source: Arc<dyn ReadAt> = Arc::new(data.clone());
        for threads in 1..=3 {
            for unit in [1, 64, 1000, 20_000] {
                let mut ahead = InputAhead::new(&source, 5, 9_000, threads).unwrap();
                assert!(drain(&mut ahead, unit).unwrap() == data[5..9_005]);
                assert_eq!(ahead.held_bytes(), 0);
                assert!(ahead.next(None, unit).unwrap().is_empty());
            }
        }
    }

    #[test]
    fn a_source_that_ends_early_ends_the_stream() {
        let data = bytes(1_000);
        let source: Arc<dyn ReadAt> = Arc::new(data.clone());
        let mut ahead = InputAhead::new(&source, 100, 5_000, 3).unwrap();
        assert!(drain(&mut ahead, 128).unwrap() == data[100..]);
        assert!(ahead.next(None, 128).unwrap().is_empty());
    }

    /// Gives a byte at a time, interrupted before each, and fails or panics
    /// at an offset.
    struct Awkward {
        data: Vec<u8>,
        fails_at: u64,
        panics: bool,
        interrupted: Mutex<std::collections::HashSet<u64>>,
    }

    impl ReadAt for Awkward {
        fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
            if offset >= self.fails_at {
                assert!(!self.panics, "the source gave way");
                return Err(io::Error::other("bad sector"));
            }
            if self.interrupted.lock().unwrap().insert(offset) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let want = buf.len().min(1);
            self.data.as_slice().read_at(&mut buf[..want], offset)
        }

        fn size(&self) -> io::Result<u64> {
            Ok(self.data.len() as u64)
        }
    }

    fn awkward(fails_at: u64, panics: bool) -> Arc<dyn ReadAt> {
        Arc::new(Awkward {
            data: bytes(600),
            fails_at,
            panics,
            interrupted: Mutex::default(),
        })
    }

    #[test]
    fn short_and_interrupted_reads_fill_whole_pieces() {
        let source = awkward(u64::MAX, false);
        let mut ahead = InputAhead::new(&source, 0, 600, 3).unwrap();
        assert_eq!(ahead.next(None, 100).unwrap().len(), 100);
        assert!(drain(&mut ahead, 100).unwrap() == bytes(600)[100..]);
    }

    #[test]
    fn an_error_comes_after_every_piece_before_it() {
        let source = awkward(350, false);
        let mut ahead = InputAhead::new(&source, 0, 600, 3).unwrap();
        for at in 0..3 {
            let piece = ahead.next(None, 100).unwrap();
            assert!(piece == bytes(600)[at * 100..][..100]);
        }
        let error = ahead.next(None, 100).unwrap_err();
        assert_eq!(error.to_string(), "bad sector");
        // Not the piece after the one that failed.
        assert!(ahead.next(None, 100).is_err());
    }

    #[test]
    fn a_panicking_source_is_resumed_on_the_taker() {
        let source = awkward(250, true);
        let mut ahead = InputAhead::new(&source, 0, 600, 2).unwrap();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            while !ahead.next(None, 100).unwrap().is_empty() {}
        }))
        .unwrap_err();
        assert_eq!(
            panicked.downcast_ref::<&str>(),
            Some(&"the source gave way")
        );
    }

    #[test]
    fn dropping_it_stops_its_threads() {
        let source: Arc<dyn ReadAt> = Arc::new(bytes(100_000));
        let mut ahead = InputAhead::new(&source, 0, 100_000, 3).unwrap();
        ahead.next(None, 100).unwrap();
        assert_eq!(Arc::strong_count(&source), 4);
        drop(ahead);
        assert_eq!(Arc::strong_count(&source), 1);
    }
}
