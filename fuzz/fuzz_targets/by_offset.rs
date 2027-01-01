//! The walk by offset, over arbitrary header bytes.
//!
//! The same bytes as the `header` target, read through
//! `for_each_entries_by_offset` with a complete positional source and four
//! threads, so the folders whose LZMA2 runs are found ahead and decoded side
//! by side, and the plan that fits them in the memory limit, are the fuzzer's:
//! no panic, no allocation above the ceiling, no run that does not end, and
//! no entry handed over other than as promised. Every second folder is then
//! read again through `for_each_entries_by_offset_in`.
//!
//! The bytes are then read a second time as what an AES-256 folder decrypts
//! to, so that the runs found through the cipher are the fuzzer's too.
//!
//! Both archives are also extracted with `extract_to`, which writes such
//! folders at their offsets, into a temporary directory.
#![no_main]

mod common;

use libfuzzer_sys::fuzz_target;

#[global_allocator]
static ALLOC: common::CountingAllocator = common::CountingAllocator;

fuzz_target!(|data: &[u8]| {
    common::exercise_by_offset(common::wrap(data), sevenz_turbo::Password::empty());
    common::exercise_extract(common::wrap(data), sevenz_turbo::Password::empty());
    common::exercise_by_offset_encrypted(data);
});
