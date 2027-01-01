use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

use super::{Bcj2Packed, EncodeMessage, send_bcj2_tail};
use crate::{ordered::run, writer::unpack_info::Bcj2SideSizes};

fn tail(job: usize) -> Bcj2Packed {
    let stream = |len: usize, salt: u8| -> (Vec<u8>, u32) {
        (
            (0..len).map(|i| (i as u8) ^ salt ^ job as u8).collect(),
            salt.into(),
        )
    };
    Bcj2Packed {
        streams: [
            stream(40_000 + job, 1),
            stream(3_000, 2),
            stream(25_000 + 7 * job, 3),
        ],
        sizes: Bcj2SideSizes::default(),
    }
}

/// A BCJ2 folder's three side streams go through the stage like its main
/// stream: whatever the writer's pace, what the workers have parked never
/// passes the window times the cap, plus the one piece each worker and
/// the writer may be holding between the queue and the count. Before,
/// the streams rode whole on the folder's last message, which an empty
/// queue takes at once, so each folder could park all of them.
#[test]
fn a_bcj2_tail_never_parks_more_than_the_window_times_the_cap() {
    let staged = AtomicUsize::new(0);
    let peak = AtomicUsize::new(0);
    let (window, cap, chunk, workers, jobs) = (4, 8_192, 2_048, 2, 10);
    let got = Mutex::new(vec![Vec::new(); jobs]);
    let outcome = run::<EncodeMessage, (), _, _>(
        jobs,
        workers,
        window,
        cap,
        |job, tx| {
            let shipped = send_bcj2_tail(tail(job), chunk, |message, weight| {
                assert!(weight <= chunk);
                let now = staged.fetch_add(weight, Ordering::SeqCst) + weight;
                peak.fetch_max(now, Ordering::SeqCst);
                tx.send(message, weight)
            });
            assert!(shipped.is_ok());
        },
        |job, rx| {
            let mut streams = [Vec::new(), Vec::new(), Vec::new()];
            while let Some(message) = rx.recv() {
                let EncodeMessage::Tail { stream, bytes } = message else {
                    unreachable!("only tails are sent here");
                };
                staged.fetch_sub(bytes.len(), Ordering::SeqCst);
                streams[stream].extend_from_slice(&bytes);
            }
            got.lock().unwrap()[job] = streams.to_vec();
            Ok(())
        },
    );
    assert!(matches!(outcome, Some(Ok(()))));
    assert!(
        peak.load(Ordering::SeqCst) <= window * cap + (workers + 1) * chunk,
        "parked {} bytes",
        peak.load(Ordering::SeqCst)
    );
    // The writer gets every stream back whole and in pack order.
    let got = got.into_inner().unwrap();
    for (job, streams) in got.iter().enumerate() {
        let want = tail(job);
        for (i, (bytes, _)) in want.streams.iter().enumerate() {
            assert!(streams[i] == *bytes, "job {job} stream {i}");
        }
    }
}
