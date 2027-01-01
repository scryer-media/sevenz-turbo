use super::*;

#[test]
fn send_folder_requests_crc_and_count_bounded_pieces() {
    struct Observed<'a> {
        bytes: &'a [u8],
        requests: Vec<usize>,
    }
    impl Read for Observed<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.requests.push(out.len());
            self.bytes.read(out)
        }
    }
    let data: Vec<_> = (0..(3 << 20) + 19).map(|i| (i % 251) as u8).collect();
    let mut observed = Observed {
        bytes: &data,
        requests: Vec::new(),
    };
    let mut source = SourceReader::new(&mut observed);
    let mut count = 0;
    let crc = {
        let mut counted = CrcReader {
            inner: &mut source,
            crc: Some(Crc32::new()),
            read: &mut count,
        };
        let mut cap = FolderReadCap(&mut counted);
        let mut destination = vec![0; data.len()];
        let mut pos = 0;
        loop {
            // Deliberately request more than one chunk, as a finder
            // refill does; the underlying reader must see <= 1 MiB.
            let mut scratch = vec![0; 2 << 20];
            let n = cap.read(&mut scratch).unwrap();
            if n == 0 {
                break;
            }
            destination[pos..pos + n].copy_from_slice(&scratch[..n]);
            pos += n;
        }
        assert_eq!(destination, data);
        counted.crc.unwrap().finalize()
    };
    assert_eq!(count, data.len() as u64);
    assert_eq!(crc, crc32_of(&data));
    assert_eq!(source.read_count_u64(), data.len() as u64);
    assert_eq!(source.crc_value(), crc);
    assert!(observed.requests.iter().all(|n| *n == 1 << 20));
    assert_eq!(observed.requests.len(), 5);
}
