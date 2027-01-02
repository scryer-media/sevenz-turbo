//! Carrying a finished decoder's buffers to the next one.
//!
//! An LZMA or single-threaded LZMA2 decoder allocates a dictionary, a
//! probability table and an input buffer. An archive of many small folders
//! builds one for each folder, so the thread walking them keeps the last
//! decoder's buffers in a [`ReaderSlot`] and hands them to the next.

use std::io::Read;
use std::sync::{Arc, Mutex, PoisonError};

use lzma_turbo::{Lzma2Reader, LzmaReader, ReaderMemory};

/// What a decoder may always take over beyond what it needs itself.
const EXCESS_BYTES: u64 = 16 << 20;

/// The buffers of the last LZMA or LZMA2 decoder one walk of folders
/// finished with: one decoder's, at most.
pub(crate) struct ReaderSlot {
    memory: Mutex<Option<ReaderMemory>>,
    /// The share of the memory limit the decodes using this slot were planned
    /// with, where that is less than the limit they are given.
    share: u64,
}

impl ReaderSlot {
    pub(crate) fn new(share: u64) -> Arc<Self> {
        Arc::new(Self {
            memory: Mutex::new(None),
            share,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<ReaderMemory>> {
        // Nothing runs under the lock that leaves the slot half-changed.
        self.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn share(&self) -> u64 {
        self.share
    }

    /// Frees what is parked.
    pub(crate) fn clear(&self) {
        let memory = self.lock().take();
        drop(memory);
    }

    /// What is parked, or nothing: a decoder given none allocates its own.
    fn take(&self) -> ReaderMemory {
        self.lock().take().unwrap_or_default()
    }

    /// Parks `memory`, keeping the larger where a chain has several decoders.
    fn put(&self, memory: ReaderMemory) {
        let mut parked = self.lock();
        let keep = parked
            .as_ref()
            .is_none_or(|parked| parked.capacity_bytes() < memory.capacity_bytes());
        let freed = if keep {
            parked.replace(memory)
        } else {
            Some(memory)
        };
        drop(parked);
        drop(freed);
    }

    #[cfg(test)]
    pub(crate) fn parked_bytes(&self) -> u64 {
        self.lock().as_ref().map_or(0, ReaderMemory::capacity_bytes)
    }
}

/// A slot, and the most one decoder may hold in what it takes from it.
pub(crate) struct Reuse<'a> {
    slot: &'a Arc<ReaderSlot>,
    limit: u64,
}

impl<'a> Reuse<'a> {
    /// For a decoder charged `own` bytes, in a chain that leaves it `room`.
    ///
    /// The decoder may hold larger buffers than it needs, up to twice its own
    /// charge or [`EXCESS_BYTES`] over it, and never past `room`. Anything
    /// larger is freed: one large folder does not leave its dictionary behind
    /// with the small ones after it.
    pub(crate) fn new(slot: &'a Arc<ReaderSlot>, own: u64, room: u64) -> Self {
        let most = own.saturating_add(own.max(EXCESS_BYTES));
        Self {
            slot,
            limit: most.min(room).max(own),
        }
    }
}

/// A decoder whose buffers can be taken back from it.
pub(crate) trait IntoMemory {
    fn into_memory(self) -> ReaderMemory;
}

impl<R: Read> IntoMemory for LzmaReader<R> {
    fn into_memory(self) -> ReaderMemory {
        LzmaReader::into_memory(self)
    }
}

impl<R: Read> IntoMemory for Lzma2Reader<R> {
    fn into_memory(self) -> ReaderMemory {
        Lzma2Reader::into_memory(self)
    }
}

/// A decoder that parks its buffers in a slot when it is dropped, however its
/// decode ended.
pub(crate) struct Reused<D: IntoMemory> {
    /// Taken by the drop, and there until then.
    reader: Option<D>,
    slot: Option<Arc<ReaderSlot>>,
}

impl<D: IntoMemory> Reused<D> {
    /// A decoder that frees its buffers itself.
    pub(super) fn owned(reader: D) -> Self {
        Self {
            reader: Some(reader),
            slot: None,
        }
    }

    /// The decoder `build` makes of a memory limit and what `reuse` has
    /// parked.
    pub(super) fn build<E>(
        reuse: &Reuse<'_>,
        build: impl FnOnce(u64, ReaderMemory) -> Result<D, E>,
    ) -> Result<Self, E> {
        Ok(Self {
            reader: Some(build(reuse.limit, reuse.slot.take())?),
            slot: Some(Arc::clone(reuse.slot)),
        })
    }

    pub(super) fn get(&mut self) -> &mut D {
        self.reader.as_mut().expect("there until the drop")
    }
}

impl<D: IntoMemory + Read> Read for Reused<D> {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.get().read(buf)
    }
}

impl<D: IntoMemory> Drop for Reused<D> {
    fn drop(&mut self) {
        if let (Some(slot), Some(reader)) = (self.slot.take(), self.reader.take()) {
            slot.put(reader.into_memory());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One stored chunk of `text`, as an LZMA2 stream.
    fn stream(text: &[u8]) -> Vec<u8> {
        let mut packed = vec![1];
        packed.extend_from_slice(&((text.len() - 1) as u16).to_be_bytes());
        packed.extend_from_slice(text);
        packed.push(0);
        packed
    }

    fn decode(slot: &Arc<ReaderSlot>, prop: u8, own: u64, room: u64) {
        let packed = stream(b"reused");
        let mut reader = Reused::build(&Reuse::new(slot, own, room), |limit, memory| {
            Lzma2Reader::with_memory(packed.as_slice(), prop, limit, memory)
        })
        .unwrap();
        // What the slot had is the decoder's while it is there.
        assert_eq!(slot.parked_bytes(), 0);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"reused");
    }

    fn needs(prop: u8) -> u64 {
        Lzma2Reader::<std::io::Empty>::memory_required(prop).unwrap()
    }

    #[test]
    fn a_finished_decoder_parks_its_buffers_for_the_next() {
        let slot = ReaderSlot::new(u64::MAX);
        // 1 MiB, 2 MiB, 1 MiB again: the larger buffers serve the smaller.
        for (prop, parked) in [(16, 16), (18, 18), (16, 18)] {
            decode(&slot, prop, needs(prop), u64::MAX);
            assert_eq!(slot.parked_bytes(), needs(parked), "{prop}");
        }
        slot.clear();
        assert_eq!(slot.parked_bytes(), 0);
    }

    /// Buffers over the room a chain leaves are freed, not held beside it.
    #[test]
    fn parked_buffers_never_pass_the_room_left() {
        let slot = ReaderSlot::new(u64::MAX);
        decode(&slot, 18, needs(18), u64::MAX);
        assert_eq!(slot.parked_bytes(), needs(18));
        decode(&slot, 16, needs(16), needs(18) - 1);
        assert_eq!(slot.parked_bytes(), needs(16));
    }

    /// A large dictionary does not stay behind for small streams.
    #[test]
    fn a_much_larger_dictionary_is_freed() {
        let slot = ReaderSlot::new(u64::MAX);
        // 32 MiB.
        decode(&slot, 26, needs(26), u64::MAX);
        assert_eq!(slot.parked_bytes(), needs(26));
        decode(&slot, 16, needs(16), u64::MAX);
        assert_eq!(slot.parked_bytes(), needs(16));
    }

    #[test]
    fn the_larger_of_two_decoders_is_kept() {
        let slot = ReaderSlot::new(u64::MAX);
        let (small, large) = (stream(b"small"), stream(b"large"));
        let build = |packed, prop| {
            Reused::build(
                &Reuse::new(&slot, needs(prop), u64::MAX),
                |limit, memory| Lzma2Reader::with_memory(packed, prop, limit, memory),
            )
            .unwrap()
        };
        let first = build(small.as_slice(), 16);
        let second = build(large.as_slice(), 18);
        drop(second);
        drop(first);
        assert_eq!(slot.parked_bytes(), needs(18));
    }
}
