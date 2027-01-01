use super::*;
#[test]
fn crc_wrappers_count_past_32_bit_and_reject_overflow_before_io() {
    let mut count = u32::MAX as u64 - 1;
    let mut output = Vec::new();
    {
        let mut writer = CompressWrapWriter::new(&mut output, &mut count);
        writer.write_all(b"abcd").unwrap();
        assert_eq!(writer.crc_value(), crc32_of(b"abcd"));
    }
    assert_eq!(count, u32::MAX as u64 + 3);
    count = u64::MAX;
    assert!(
        CompressWrapWriter::new(&mut output, &mut count)
            .write(b"x")
            .is_err()
    );
    assert_eq!(output, b"abcd");
    let mut read = u32::MAX as u64 - 1;
    let mut reader = CrcReader {
        inner: b"abcd".as_slice(),
        crc: Some(Crc32::new()),
        read: &mut read,
    };
    assert_eq!(reader.read(&mut [0; 8]).unwrap(), 4);
    assert_eq!(reader.crc.unwrap().finalize(), crc32_of(b"abcd"));
    assert_eq!(read, u32::MAX as u64 + 3);
    let mut read = u64::MAX;
    let mut reader = CrcReader {
        inner: b"x".as_slice(),
        crc: None,
        read: &mut read,
    };
    assert!(reader.read(&mut [0; 1]).is_err());
    assert_eq!(reader.inner, b"x");
}
