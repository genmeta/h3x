mod bi;
mod read;
mod view;
mod write;

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Wake, Waker},
};

use qtransport::{StopSending, StreamId, VarInt};

use crate::{
    ErrorCode,
    stream::{ArcH3Stream, H3Stream},
};

fn sid(id: u64) -> StreamId {
    StreamId::from(VarInt::try_from(id).unwrap())
}

#[test]
fn stream_state_retains_normal_and_failed_terminal_states() {
    let failed = ArcH3Stream::new(1);
    let error = ErrorCode::RequestCancelled.stream("cancelled");
    assert!(failed.fail(error.clone(), |io| *io += 1));
    assert!(
        !failed.fail(ErrorCode::InternalError.stream("later"), |_| panic!(
            "failed I/O is untouched"
        ))
    );
    assert_eq!(failed.0.lock().unwrap().as_ref().unwrap_err(), &error);

    let waker = Waker::noop().clone();
    let polling = ArcH3Stream(Arc::new(Mutex::new(Ok(H3Stream::Polling(3, waker)))));
    assert!(polling.fail(error.clone(), |io| *io += 1));

    let finished: ArcH3Stream<u8> = ArcH3Stream(Arc::new(Mutex::new(Ok(H3Stream::Finished))));
    assert!(matches!(
        *finished.0.lock().unwrap(),
        Ok(H3Stream::Finished)
    ));
    assert!(finished.fail(error.clone(), |_| {
        panic!("finished I/O has already been released")
    }));
    assert_eq!(finished.0.lock().unwrap().as_ref().unwrap_err(), &error);
}

#[derive(Debug, Default)]
struct Reader(usize);

impl StopSending for Reader {
    fn stop(&mut self, _: VarInt) {
        self.0 += 1;
    }
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn drain_on_close_retains_io_and_first_error_and_wakes_pending_reader_once() {
    let error = ErrorCode::InternalError.connection("transport closed");
    let later = ErrorCode::NoError.connection("later close");
    for polling in [false, true] {
        let wakes = Arc::new(WakeCount::default());
        let read = if polling {
            let waker = Waker::from(wakes.clone());
            ArcH3Stream(Arc::new(Mutex::new(Ok(H3Stream::Polling(
                Reader::default(),
                waker,
            )))))
        } else {
            ArcH3Stream::new(Reader::default())
        };
        assert!(read.drain_on_close(error.clone()));
        assert!(!read.drain_on_close(later.clone()));
        assert_eq!(wakes.0.load(Ordering::SeqCst), usize::from(polling));
        {
            let state = read.0.lock().unwrap();
            let Ok(H3Stream::Draining(io, first_error)) = state.as_ref() else {
                panic!("expected a draining reader, got {state:?}");
            };
            assert_eq!(io.0, 0);
            assert_eq!(first_error, &error);
        }

        let mut stops = 0;
        assert!(read.fail(later.clone(), |io| {
            io.stop(later.code.into());
            stops = io.0;
        }));
        assert_eq!(stops, 1);
        assert_eq!(read.0.lock().unwrap().as_ref().unwrap_err(), &later);
    }
}

#[test]
fn drain_on_close_preserves_finished_and_failed_streams() {
    let error = ErrorCode::InternalError.connection("transport closed");
    let finished: ArcH3Stream<Reader> = ArcH3Stream(Arc::new(Mutex::new(Ok(H3Stream::Finished))));
    assert!(!finished.drain_on_close(error.clone()));
    assert!(matches!(
        *finished.0.lock().unwrap(),
        Ok(H3Stream::Finished)
    ));

    let failed = ArcH3Stream::new(Reader::default());
    let failure = ErrorCode::RequestCancelled.stream("already failed");
    assert!(failed.fail(failure.clone(), |io| io.stop(failure.code.into())));
    assert!(!failed.drain_on_close(error));
    assert_eq!(failed.0.lock().unwrap().as_ref().unwrap_err(), &failure);
}
