use std::io::{Read, Seek, SeekFrom, Write};

use js_sys::*;
use wasm_bindgen::prelude::*;

use crate::*;

/// Decompresses a 7z archive in WebAssembly environment.
///
/// This function is specifically designed for WASM targets and uses JavaScript interop
/// to handle the decompression process with a callback function.
///
/// # Arguments
/// * `src` - Uint8Array containing the compressed archive data
/// * `pwd` - Password string for encrypted archives (use empty string for unencrypted)
/// * `f` - JavaScript callback function to handle extracted entries
///
/// The archive's declared output is bounded to [`DECOMPRESS_MAX_UNPACK_BYTES`];
/// [`decompress_with_limits`] takes the caller's own limits as given.
#[wasm_bindgen]
pub fn decompress(src: Uint8Array, pwd: &str, f: &Function) -> Result<(), String> {
    decompress_with_limits(
        src,
        pwd,
        f,
        ArchiveLimits::default().with_max_unpack_bytes(DECOMPRESS_MAX_UNPACK_BYTES),
    )
}

/// The declared output [`decompress`] accepts: 1 GiB. Each member is collected
/// in a `Uint8Array` of its own, outside the guest's memory, and can be held
/// one and a half times over while that array grows.
const DECOMPRESS_MAX_UNPACK_BYTES: u64 = 1 << 30;

/// Returns the default limits, with mutable fields for JavaScript callers.
#[wasm_bindgen]
pub fn default_archive_limits() -> ArchiveLimits {
    ArchiveLimits::default()
}

/// Decompresses with explicit allocation, output and key-derivation limits.
#[wasm_bindgen]
pub fn decompress_with_limits(
    src: Uint8Array,
    pwd: &str,
    f: &Function,
    limits: ArchiveLimits,
) -> Result<(), String> {
    let mut src_reader = Uint8ArrayStream::new(src);
    let pos = src_reader.stream_position().map_err(|e| e.to_string())?;
    src_reader
        .seek(SeekFrom::Start(pos))
        .map_err(|e| e.to_string())?;
    let max_unpack_bytes = limits.max_unpack_bytes;
    let mut seven = ArchiveReader::with_limits(src_reader, Password::from(pwd), limits)
        .map_err(|e| e.to_string())?;
    seven
        .for_each_entries_direct(|entry, reader| {
            if !entry.is_directory() {
                let path = sanitize_entry_name(entry.name()).map_err(std::io::Error::other)?;

                if entry.size() > 0 {
                    // Refused before any of it is buffered.
                    let len =
                        crate::util::wasm_rules::member_buffer_len(entry.size(), max_unpack_bytes)
                            .map_err(std::io::Error::other)?;
                    let len = u32::try_from(len).map_err(std::io::Error::other)?;
                    let first = len.min(crate::reader::MAX_PREALLOC_BYTES as u32);
                    let mut output = JsOutput::new(first, len)?;
                    reader.write_rest(&mut output)?;
                    // A callback that throws ends the extraction: no later
                    // member is decoded, and the call fails with what it threw.
                    f.call2(&JsValue::NULL, &JsValue::from(path), &output.into_array())
                        .map_err(|thrown| {
                            crate::util::wasm_rules::callback_failure(js_error_string(&thrown))
                        })?;
                }
            }
            Ok(true)
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// The string form of a thrown JavaScript value: a thrown string as it is, an
/// `Error` as its `toString()`, anything else none.
fn js_error_string(thrown: &JsValue) -> Option<String> {
    thrown.as_string().or_else(|| {
        thrown
            .dyn_ref::<js_sys::Error>()
            .map(|error| String::from(error.to_string()))
    })
}

/// Validates an untrusted archive entry name and returns a safe *relative* path.
///
/// Both `/` and `\` are treated as separators, and any `..`, root, or drive-prefix
/// component is rejected so the host cannot be tricked into writing outside its
/// destination directory.
fn sanitize_entry_name(entry_name: &str) -> Result<String, String> {
    use std::path::{Component, Path, PathBuf};

    if let Some(reason) = crate::archive::unsafe_path_reason(entry_name) {
        return Err(format!("unsafe entry path: {reason}"));
    }
    let normalized = entry_name.replace('\\', "/");
    let mut result = PathBuf::new();
    for component in Path::new(&normalized).components() {
        match component {
            Component::Normal(part) => result.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "unsafe entry path escapes destination: {entry_name}"
                ));
            }
        }
    }
    if result.as_os_str().is_empty() {
        return Err("entry path has no normal components".into());
    }
    Ok(result.to_string_lossy().into_owned())
}

/// Compresses multiple entries into a 7z archive in WebAssembly environment.
///
/// This function creates a compressed archive from multiple file entries,
/// designed specifically for WASM targets.
///
/// # Arguments
/// * `entries` - Vector of JavaScript strings representing file names/paths
/// * `datas` - Vector of Uint8Arrays containing the file data corresponding to entries
///
/// Present only with the `compress` feature: the writer half of the crate
/// (`ArchiveWriter`, `SourceReader`) lives behind it, so a decode-only wasm guest
/// built with `util` exports `decompress` and nothing else.
#[cfg(feature = "compress")]
#[wasm_bindgen]
pub fn compress(entries: Vec<JsString>, datas: Vec<Uint8Array>) -> Result<Uint8Array, String> {
    let output = JsOutput::new(FIRST_ARCHIVE_LEN, u32::MAX).map_err(|e| e.to_string())?;
    let mut sz = ArchiveWriter::new(output).map_err(|e| e.to_string())?;
    let reader: Vec<SourceReader<_>> = datas
        .into_iter()
        .map(Uint8ArrayStream::new)
        .map(SourceReader::new)
        .collect();
    let entries = entries
        .into_iter()
        .map(|name| ArchiveEntry {
            name: name.into(),
            has_stream: true,
            ..Default::default()
        })
        .collect();

    sz.push_archive_entries(entries, reader)
        .map_err(|e| e.to_string())?;
    let out = sz.finish().map_err(|e| e.to_string())?;

    Ok(out.into_array())
}

/// What [`compress`] starts its output array with.
#[cfg(feature = "compress")]
const FIRST_ARCHIVE_LEN: u32 = 64 << 10;

#[wasm_bindgen]
extern "C" {
    /// `Uint8Array`, with a constructor that reports a refused allocation.
    type ByteArray;
    #[wasm_bindgen(constructor, catch, js_class = "Uint8Array")]
    fn allocate(len: u32) -> Result<ByteArray, JsValue>;
}

fn allocate(len: u32) -> std::io::Result<Uint8Array> {
    ByteArray::allocate(len)
        .map(|array| array.unchecked_into())
        .map_err(|_| std::io::ErrorKind::OutOfMemory.into())
}

/// A `Uint8Array` that grows as it is written. The bytes are JavaScript's
/// from the start: none are gathered in the guest's memory, which a module
/// cannot give back.
struct JsOutput {
    /// Longer than [`Self::len`] between growths.
    data: Uint8Array,
    /// `data.length()`, without a call out to ask.
    capacity: u32,
    /// What doubling stops at.
    most: u32,
    /// How many bytes have been written.
    len: u32,
    pos: u64,
}

impl JsOutput {
    fn new(capacity: u32, most: u32) -> std::io::Result<Self> {
        Ok(Self {
            data: allocate(capacity)?,
            capacity,
            most,
            len: 0,
            pos: 0,
        })
    }

    /// The bytes written, as an array of exactly that length.
    fn into_array(self) -> Uint8Array {
        if self.len == self.capacity {
            self.data
        } else {
            self.data.slice(0, self.len)
        }
    }
}

impl Write for JsOutput {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let needed = self.pos.saturating_add(buf.len() as u64);
        if needed > u64::from(self.capacity) {
            let capacity = crate::util::wasm_rules::grown_len(self.capacity, needed, self.most)
                .ok_or(std::io::ErrorKind::FileTooLarge)?;
            let data = allocate(capacity)?;
            data.set(&self.data.subarray(0, self.len), 0);
            self.data = data;
            self.capacity = capacity;
        }
        // Both fit: `needed` is within the capacity. Bytes skipped by a seek
        // past the end are the zeros the array was made with.
        let end = needed as u32;
        self.data.subarray(self.pos as u32, end).copy_from(buf);
        self.pos = needed;
        self.len = self.len.max(end);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "compress")]
impl Seek for JsOutput {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let to = match pos {
            SeekFrom::Start(to) => Some(to),
            SeekFrom::End(by) => u64::from(self.len).checked_add_signed(by),
            SeekFrom::Current(by) => self.pos.checked_add_signed(by),
        };
        self.pos = to.ok_or(std::io::ErrorKind::InvalidInput)?;
        Ok(self.pos)
    }
}

struct Uint8ArrayStream {
    data: Uint8Array,
    pos: usize,
}

impl Seek for Uint8ArrayStream {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        match pos {
            SeekFrom::Start(n) => {
                // Clamped like the other two: a position past the data would
                // make the next read or write underflow.
                self.pos = n.min(self.data.length() as u64) as usize;
            }
            SeekFrom::End(i) => {
                let posi = self.data.length() as i64 + i;
                if posi < 0 {
                    self.pos = 0;
                } else if posi >= self.data.length() as i64 {
                    self.pos = self.data.length() as usize;
                } else {
                    self.pos = posi as usize;
                }
            }
            SeekFrom::Current(i) => {
                if i != 0 {
                    let posi = self.pos as i64 + i;
                    if posi < 0 {
                        self.pos = 0;
                    } else if posi >= self.data.length() as i64 {
                        self.pos = self.data.length() as usize;
                    } else {
                        self.pos = posi as usize;
                    }
                }
            }
        }
        Ok(self.pos as u64)
    }
}

impl Uint8ArrayStream {
    fn new(data: Uint8Array) -> Self {
        Self { data, pos: 0 }
    }
}

impl Read for Uint8ArrayStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let len = buf
            .len()
            .min((self.data.length() as usize).saturating_sub(self.pos));
        if len == 0 {
            return Ok(0);
        }
        let end = self.pos + len;
        // A view: `slice` would copy the bytes once more on the way.
        self.data
            .subarray(self.pos as u32, end as u32)
            .copy_to(&mut buf[..len]);
        self.pos = end;
        Ok(len)
    }
}

#[cfg(test)]
mod path_tests {
    use super::sanitize_entry_name;

    #[test]
    fn rejects_names_unsafe_for_host_filesystems() {
        for name in [
            "C:/outside/file",
            "C:relative",
            "C:\\outside\\file",
            "",
            ".",
            "./",
            "dir/\0file",
            "../file",
            "/file",
            "\\\\server\\share",
        ] {
            assert!(sanitize_entry_name(name).is_err(), "accepted {name:?}");
        }
    }

    #[test]
    fn normalizes_safe_relative_names() {
        for name in ["dir/file", "./dir/file", "dir\\file"] {
            assert_eq!(sanitize_entry_name(name).unwrap(), "dir/file");
        }
    }
}
