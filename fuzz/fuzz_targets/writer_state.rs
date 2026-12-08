//! A writer's saved state, from arbitrary parts.
//!
//! The fuzzer's bytes become a `BlockRecord` (its coder bytes parsed by
//! `BlockRecord::new`), the entries, IV seed and open stored entry of a
//! `WriterCheckpoint`, and the content methods `ArchiveWriter::resume` is
//! given. A writer that resumes is driven to the end: more stored bytes, the
//! entry finished, a prediction, a checkpoint and the header. Every step may
//! refuse; none may panic. The output is a sink that keeps only its position,
//! so a state that places the archive's end far out costs no memory.
#![no_main]

mod common;

use std::io::{Seek, SeekFrom, Write};

use libfuzzer_sys::fuzz_target;
use sevenz_turbo::{
    ArchiveEntry, ArchiveWriter, BlockRecord, EncoderConfiguration, EncoderMethod, PlannedEntry,
    StoredProgress, WriterCheckpoint,
};

#[global_allocator]
static ALLOC: common::CountingAllocator = common::CountingAllocator;

/// Takes the fuzzer's bytes a field at a time; past the end every field is
/// zero.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn u8(&mut self) -> u8 {
        let (&first, rest) = self.0.split_first().unwrap_or((&0, &[]));
        self.0 = rest;
        first
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes([self.u8(), self.u8(), self.u8(), self.u8()])
    }

    fn u64(&mut self) -> u64 {
        u64::from(self.u32()) | u64::from(self.u32()) << 32
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let len = len.min(self.0.len());
        let (taken, rest) = self.0.split_at(len);
        self.0 = rest;
        taken.to_vec()
    }

    fn entry(&mut self) -> ArchiveEntry {
        let flags = self.u8();
        let name = String::from_utf8_lossy(&self.bytes(usize::from(flags >> 4))).into_owned();
        let mut entry = if flags & 1 == 1 {
            ArchiveEntry::new_directory(&name)
        } else {
            ArchiveEntry::new_file(&name)
        };
        entry.has_stream = flags & 2 == 2;
        entry.size = self.u64();
        entry
    }

    fn record(&mut self) -> Option<BlockRecord> {
        let coders_len = usize::from(self.u8() % 64);
        let coders = self.bytes(coders_len);
        let sizes = (0..self.u8() % 5).map(|_| self.u64()).collect();
        let crc = self.u32();
        let packed_len = self.u64();
        let packed_crc = self.u32();
        let subs = self.u8() % 5;
        let sub_sizes = (0..subs).map(|_| self.u64()).collect();
        let sub_crcs = (0..subs).map(|_| self.u32()).collect();
        BlockRecord::new(
            coders, sizes, crc, packed_len, packed_crc, sub_sizes, sub_crcs,
        )
        .ok()
    }

    fn progress(&mut self) -> StoredProgress {
        let len = self.u64();
        let crc = self.u32();
        let packed_crc = self.u32();
        let last = (self.u8() & 1 == 1).then(|| {
            let mut block = [0u8; 16];
            let taken = self.bytes(16);
            block[..taken.len()].copy_from_slice(&taken);
            block
        });
        StoredProgress::new(len, crc, packed_crc, last)
    }
}

/// An output that keeps nothing but where it is.
#[derive(Default)]
struct Sink(u64);

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Seek for Sink {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        self.0 = match to {
            SeekFrom::Start(at) => at,
            SeekFrom::Current(by) => self.0.saturating_add_signed(by),
            SeekFrom::End(by) => self.0.saturating_add_signed(by),
        };
        Ok(self.0)
    }
}

fn methods(choice: u8) -> Vec<EncoderConfiguration> {
    let copy = EncoderConfiguration::new(EncoderMethod::COPY);
    match choice % 3 {
        0 => vec![copy],
        1 => {
            let options = sevenz_turbo::encoder_options::AesEncoderOptions::new(
                sevenz_turbo::Password::new("fuzz"),
            )
            .with_num_cycles_power(0);
            vec![EncoderConfiguration::from(options), copy]
        }
        _ => vec![EncoderConfiguration::new(EncoderMethod::LZMA2)],
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    common::reset_peak();

    let blocks: Vec<BlockRecord> = (0..input.u8() % 4).filter_map(|_| input.record()).collect();
    let entries: Vec<ArchiveEntry> = (0..input.u8() % 8).map(|_| input.entry()).collect();
    let seed = (input.u8() & 1 == 1).then(|| {
        let mut seed = [0u8; 32];
        let b = input.bytes(32);
        seed[..b.len()].copy_from_slice(&b);
        seed
    });
    let open = (input.u8() & 1 == 1).then(|| (input.entry(), input.progress()));
    let flags = input.u8();
    let checkpoint = WriterCheckpoint::new(entries, blocks, seed, open);

    if let Ok(mut writer) = ArchiveWriter::resume(Sink::default(), methods(flags), checkpoint) {
        writer.set_store_header(flags & 4 == 4);
        writer.set_encrypt_header(flags & 8 == 8);
        if writer.stored_progress().is_some() {
            let more = input.bytes(4096);
            let _ = writer.write_stored(&more);
            let _ = writer.finish_stored_entry();
        }
        let planned = ArchiveEntry::new_file("planned");
        let _ = writer.predict_size(&[
            PlannedEntry::Stored(&planned),
            PlannedEntry::Unstreamed(&planned),
        ]);
        let _ = writer.checkpoint();
        let _ = writer.finish();
    }

    let peak = common::peak();
    assert!(
        peak <= common::MAX_RUN_BYTES,
        "one state allocated {peak} bytes, above the {}-byte ceiling",
        common::MAX_RUN_BYTES
    );
});
