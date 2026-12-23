use std::{
    future::{pending, ready},
    io,
    pin::{Pin, pin},
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

use futures::{
    FutureExt,
    task::{ArcWake, waker},
};
use qbase::varint::VarInt;
use qtransport::{CancelStream, StopSending};
use tokio::io::{AsyncRead, ReadBuf};

use super::sid;
use crate::{
    ArcQpack, Error, ErrorCode, H3ReadStream, H3WriteStream, ReadRequest, ReadResponse, Role,
    Settings, stream::bi::ArcBiStreams,
};

#[derive(Clone, Default)]
struct Io(Arc<Mutex<Vec<u64>>>);

impl StopSending for Io {
    fn stop(&mut self, code: VarInt) {
        self.0.lock().unwrap().push(code.inner());
    }
}

impl CancelStream for Io {
    fn cancel(&mut self, code: VarInt) {
        self.0.lock().unwrap().push(code.inner());
    }
}

impl Io {
    fn codes(&self) -> Vec<u64> {
        self.0.lock().unwrap().clone()
    }
}

type Streams = ArcBiStreams<Io, Io>;

fn register<R: StopSending + Send + 'static>(
    streams: &ArcBiStreams<R, Io>,
    role: Role,
    id: u64,
    recv: R,
    send: Io,
    qpack: &ArcQpack,
) -> (H3ReadStream<R>, H3WriteStream<Io>) {
    let mut cx = Context::from_waker(Waker::noop());
    let stream = (sid(id), (recv, send));
    let result = if stream.0.role() == role {
        streams.poll_open_bi(&mut cx, pin!(ready(Ok(Some(stream)))), qpack)
    } else {
        streams.poll_accept_bi(&mut cx, pin!(ready(Ok(stream))), qpack)
    };
    let Poll::Ready(Ok((write, read))) = result else {
        panic!("expected stream {id} to be admitted");
    };
    (read, write)
}

fn insert(
    streams: &Streams,
    role: Role,
    id: u64,
    qpack: &ArcQpack,
) -> (H3ReadStream<Io>, H3WriteStream<Io>, Io, Io) {
    let recv = Io::default();
    let send = Io::default();
    let (read, write) = register(streams, role, id, recv.clone(), send.clone(), qpack);
    (read, write, recv, send)
}

fn qpack() -> ArcQpack {
    ArcQpack::new(&Settings::default()).unwrap()
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl ArcWake for WakeCount {
    fn wake_by_ref(this: &Arc<Self>) {
        this.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn empty_registry_drains_only_after_local_goaway_and_wakes_waiter() {
    let streams = Streams::new(Role::Server);
    let mut drain = streams.drain();
    let count = Arc::new(WakeCount::default());
    let waker = waker(count.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(Pin::new(&mut drain).poll(&mut cx).is_pending());
    streams.goaway(&qpack()).unwrap();
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
    assert!(Pin::new(&mut drain).poll(&mut cx).is_ready());
    assert!(Pin::new(&mut streams.drain()).poll(&mut cx).is_ready());
}

#[test]
fn cancelling_either_direction_cancels_both_and_completes_drain() {
    for read_first in [true, false] {
        let streams = Streams::new(Role::Server);
        let qpack = qpack();
        let (mut read, write, recv, send) = insert(&streams, Role::Server, 0, &qpack);
        let mut drain = streams.drain();
        let count = Arc::new(WakeCount::default());
        let waker = waker(count.clone());
        let mut cx = Context::from_waker(&waker);
        streams.goaway(&qpack).unwrap();
        assert!(Pin::new(&mut drain).poll(&mut cx).is_pending());
        if read_first {
            read.stop(VarInt::from_u32(42));
        } else {
            (&write).cancel(VarInt::from_u32(42));
        }
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        assert!(Pin::new(&mut drain).poll(&mut cx).is_ready());
        drop((read, write));
        assert_eq!(recv.codes(), [ErrorCode::InternalError.as_u64()]);
        assert_eq!(send.codes(), [ErrorCode::InternalError.as_u64()]);
    }
}

#[test]
fn concurrent_direction_aborts_converge_without_duplicate_transport_cancellation() {
    let streams = Streams::new(Role::Server);
    let qpack = ArcQpack::new(&Settings::default()).unwrap();
    let (mut read, write, recv, send) = insert(&streams, Role::Server, 0, &qpack);
    let mut drain = streams.drain();
    let wake_count = Arc::new(WakeCount::default());
    let waker = waker(wake_count.clone());
    let mut cx = Context::from_waker(&waker);
    streams.goaway(&qpack).unwrap();
    assert!(Pin::new(&mut drain).poll(&mut cx).is_pending());

    let barrier = Arc::new(Barrier::new(2));
    std::thread::scope(|scope| {
        let read_barrier = barrier.clone();
        scope.spawn(move || {
            read_barrier.wait();
            read.stop(VarInt::from_u32(42));
        });
        scope.spawn(move || {
            barrier.wait();
            (&write).cancel(VarInt::from_u32(42));
        });
    });

    assert_eq!(recv.codes(), [ErrorCode::InternalError.as_u64()]);
    assert_eq!(send.codes(), [ErrorCode::InternalError.as_u64()]);
    assert_eq!(wake_count.0.load(Ordering::SeqCst), 1);
    assert!(Pin::new(&mut drain).poll(&mut cx).is_ready());
    assert!(qpack.lock().unwrap().is_ok());

    // Repeated stream-cancellation feedback remains non-fatal.
    let _feedback_before_duplicates = qpack
        .with_state(|state| Ok(state.decoder.take_feedback().0.len()))
        .unwrap();
    qpack.cancel_decode(vec![0]).unwrap();
    qpack.cancel_decode(vec![0]).unwrap();
    assert_eq!(
        qpack
            .with_state(|state| Ok(state.decoder.take_feedback().0.len()))
            .unwrap(),
        2
    );
    assert!(qpack.lock().unwrap().is_ok());
}

#[test]
fn stopping_read_with_no_error_preserves_write_direction() {
    let streams = Streams::new(Role::Server);
    let qpack = qpack();
    let (mut read, write, recv, send) = insert(&streams, Role::Server, 0, &qpack);
    streams.goaway(&qpack).unwrap();

    read.stop(ErrorCode::NoError.into());

    assert!(streams.drain().now_or_never().is_none());
    assert_eq!(recv.codes(), [ErrorCode::NoError.as_u64()]);
    assert!(send.codes().is_empty());

    drop(write);
    assert!(streams.drain().now_or_never().is_some());
}

#[test]
fn cancelling_write_with_no_error_preserves_read_direction() {
    let streams = Streams::new(Role::Client);
    let qpack = qpack();
    let (read, write, recv, send) = insert(&streams, Role::Client, 0, &qpack);
    streams.goaway(&qpack).unwrap();

    (&write).cancel(ErrorCode::NoError.into());

    assert!(streams.drain().now_or_never().is_none());
    assert!(recv.codes().is_empty());
    assert_eq!(send.codes(), [ErrorCode::NoError.as_u64()]);

    drop(read);
    assert!(streams.drain().now_or_never().is_some());
}

#[test]
fn no_error_cancels_qpack_decode_only_when_reading_stops() {
    for stop_read in [true, false] {
        let streams = Streams::new(Role::Client);
        let qpack = qpack();
        let (mut read, write, _, _) = insert(&streams, Role::Client, 0, &qpack);

        if stop_read {
            read.stop(ErrorCode::NoError.into());
        } else {
            (&write).cancel(ErrorCode::NoError.into());
        }

        let expected = if stop_read {
            vec!["[StreamCancellation(0)]"]
        } else {
            vec![]
        };
        let batch = qpack
            .with_state(|state| Ok(state.decoder.take_feedback().0))
            .unwrap();
        let feedback = if batch.is_empty() {
            vec![]
        } else {
            vec![format!("{batch:?}")]
        };
        assert_eq!(feedback, expected);
        assert!(qpack.error().is_none());
    }
}

#[test]
fn dropping_either_unfinished_handle_cancels_the_exchange_once() {
    for read_first in [true, false] {
        let streams = Streams::new(Role::Client);
        let qpack = qpack();
        let (read, write, recv, send) = insert(&streams, Role::Client, 0, &qpack);
        if read_first {
            drop(read);
            drop(write);
        } else {
            drop(write);
            drop(read);
        }
        streams.goaway(&qpack).unwrap();
        assert!(streams.drain().now_or_never().is_some());
        assert_eq!(recv.codes(), [ErrorCode::RequestCancelled.as_u64()]);
        assert_eq!(send.codes(), [ErrorCode::RequestCancelled.as_u64()]);
    }
}

#[test]
fn application_handles_do_not_keep_the_registry_alive() {
    let streams = Streams::new(Role::Client);
    let (mut read, _write, _, send) = insert(&streams, Role::Client, 0, &qpack());

    drop(streams);

    // Without the registry, stopping the reader cannot reach the paired writer.
    read.stop(ErrorCode::RequestCancelled.into());
    assert!(send.codes().is_empty());
}

#[test]
fn rejection_is_inclusive_directional_sorted_and_deduplicated() {
    let streams = Streams::new(Role::Client);
    let qpack = qpack();
    let handles: Vec<_> = [12, 1, 0, 8, 4, 9]
        .into_iter()
        .map(|id| (id, insert(&streams, Role::Client, id, &qpack)))
        .collect();
    streams.on_goaway(sid(4), &qpack).unwrap();
    streams.on_goaway(sid(4), &qpack).unwrap();
    for (id, (_, _, recv, send)) in &handles {
        let rejected = *id >= 4 && id % 4 == 0;
        let expected = if rejected {
            vec![ErrorCode::RequestRejected.as_u64()]
        } else {
            vec![]
        };
        assert_eq!(recv.codes(), expected);
        assert_eq!(send.codes(), expected);
    }
}

#[test]
fn goaway_batches_more_cancellations_than_the_feedback_queue_capacity() {
    let streams = Streams::new(Role::Client);
    let qpack = ArcQpack::new(&Settings::default()).unwrap();
    let mut handles = (0..=17)
        .map(|index| insert(&streams, Role::Client, index * 4, &qpack))
        .collect::<Vec<_>>();

    streams.on_goaway(sid(4), &qpack).unwrap();

    let batch = qpack
        .with_state(|state| Ok(state.decoder.take_feedback().0))
        .unwrap();
    assert_eq!(batch.len(), 17);
    let mut cancellations = batch
        .iter()
        .map(|instruction| format!("{instruction:?}"))
        .collect::<Vec<_>>();
    cancellations.sort();
    let mut expected = (1..=17)
        .map(|index| format!("StreamCancellation({})", index * 4))
        .collect::<Vec<_>>();
    expected.sort();
    assert_eq!(cancellations, expected);
    assert!(
        qpack
            .with_state(|state| Ok(state.decoder.take_feedback().0))
            .unwrap()
            .is_empty()
    );
    assert!(qpack.error().is_none());
    assert!(handles[0].2.codes().is_empty());
    assert!(handles[0].3.codes().is_empty());
    streams.goaway(&qpack).unwrap();
    assert!(streams.drain().now_or_never().is_none());
    // The rejected handles may outlive the only admitted request.
    drop(handles.swap_remove(0));
    assert!(streams.drain().now_or_never().is_some());
}

#[test]
fn local_goaway_freezes_acceptance_and_preserves_registered_streams() {
    for (role, first) in [(Role::Server, 0), (Role::Client, 1)] {
        let streams = Streams::new(role);
        let qpack = qpack();
        let admitted = insert(&streams, role, first + 4, &qpack);
        let mut notification = pin!(streams.local_goaway());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(notification.as_mut().poll(&mut cx).is_pending());
        assert_eq!(streams.goaway(&qpack).unwrap(), sid(first + 8));
        assert_eq!(
            notification.as_mut().poll(&mut cx),
            Poll::Ready(sid(first + 8))
        );
        assert!(!streams.can_open_bi());
        for id in [first, first + 8] {
            let accepting = pin!(ready(Ok((sid(id), (Io::default(), Io::default())))));
            let Poll::Ready(Err(error)) = streams.poll_accept_bi(&mut cx, accepting, &qpack) else {
                panic!("admitted stream after local GOAWAY");
            };
            assert_eq!(error.code, ErrorCode::RequestRejected);
        }
        assert!(admitted.2.codes().is_empty());
        assert!(admitted.3.codes().is_empty());
        assert!(streams.drain().now_or_never().is_none());
        streams.goaway(&qpack).unwrap();
        assert_eq!(streams.local_goaway().now_or_never(), Some(sid(first + 8)));
        drop(admitted);
        assert!(streams.drain().now_or_never().is_some());
    }
}

#[test]
fn pending_accept_rechecks_local_goaway_before_polling_the_transport_again() {
    let streams = Streams::new(Role::Server);
    let qpack = qpack();
    let mut cx = Context::from_waker(Waker::noop());
    let mut accepting = pin!(pending());
    assert!(
        streams
            .poll_accept_bi(&mut cx, accepting.as_mut(), &qpack)
            .is_pending()
    );

    streams.goaway(&qpack).unwrap();
    let Poll::Ready(Err(error)) = streams.poll_accept_bi(&mut cx, accepting, &qpack) else {
        panic!("accept remained pending after local GOAWAY");
    };
    assert_eq!(error.code, ErrorCode::RequestRejected);
}

#[test]
fn remote_goaway_blocks_opening_without_starting_local_drain() {
    let streams = Streams::new(Role::Client);
    let qpack = qpack();
    let accepted = insert(&streams, Role::Client, 0, &qpack);
    let rejected = insert(&streams, Role::Client, 4, &qpack);
    let mut notification = pin!(streams.peer_away());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(notification.as_mut().poll(&mut cx).is_pending());
    streams.on_goaway(sid(4), &qpack).unwrap();
    assert!(notification.as_mut().poll(&mut cx).is_ready());
    assert!(!streams.can_open_bi());
    assert!(accepted.2.codes().is_empty());
    assert!(accepted.3.codes().is_empty());
    assert_eq!(rejected.2.codes(), [ErrorCode::RequestRejected.as_u64()]);
    assert_eq!(rejected.3.codes(), [ErrorCode::RequestRejected.as_u64()]);
    streams.on_goaway(sid(0), &qpack).unwrap();
    assert_eq!(accepted.2.codes(), [ErrorCode::RequestRejected.as_u64()]);
    assert_eq!(accepted.3.codes(), [ErrorCode::RequestRejected.as_u64()]);
    assert!(streams.drain().now_or_never().is_none());
    // Peer GOAWAY does not prevent admission of peer-initiated requests.
    let _incoming = insert(&streams, Role::Client, 1, &qpack);
}

#[test]
fn close_clears_registries_propagates_error_and_completes_drain() {
    let streams = Streams::new(Role::Server);
    let qpack = qpack();
    let handles = [0, 4].map(|id| insert(&streams, Role::Server, id, &qpack));
    let mut drain = streams.drain();
    streams.goaway(&qpack).unwrap();
    streams.close(ErrorCode::InternalError.connection("test close"));
    streams.close(ErrorCode::InternalError.connection("repeat close"));
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    assert!(Pin::new(&mut drain).poll(&mut cx).is_ready());
    for (read, write, recv, send) in handles {
        drop((read, write));
        assert_eq!(recv.codes(), [ErrorCode::InternalError.as_u64()]);
        assert_eq!(send.codes(), [ErrorCode::InternalError.as_u64()]);
    }
}

struct TransportCloseReader {
    bytes: Option<&'static [u8]>,
    stopped: Io,
}

impl AsyncRead for TransportCloseReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.bytes {
            Some(bytes) => Pin::new(bytes).poll_read(cx, buf),
            None => Poll::Pending,
        }
    }
}

impl StopSending for TransportCloseReader {
    fn stop(&mut self, code: VarInt) {
        self.stopped.stop(code);
    }
}

#[test]
fn close_after_transport_clears_registries_and_drains_ready_readers() {
    let streams = ArcBiStreams::<TransportCloseReader, Io>::new(Role::Server);
    let qpack = qpack();
    let mut drain = streams.drain();
    let wakes = Arc::new(WakeCount::default());
    let waker = waker(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    let error = ErrorCode::InternalError.connection("transport closed");
    let [ready, pending, abandoned] = [
        (0, Some(&b"body"[..])),
        (4, None),
        (8, Some(&b"unread"[..])),
    ]
    .map(|(id, bytes)| {
        let stopped = Io::default();
        let send = Io::default();
        let reader = TransportCloseReader {
            bytes,
            stopped: stopped.clone(),
        };
        let (read, write) = register(&streams, Role::Server, id, reader, send.clone(), &qpack);
        (read, write, stopped, send)
    });
    streams.goaway(&qpack).unwrap();
    assert!(Pin::new(&mut drain).poll(&mut cx).is_pending());

    streams.close_after_transport(error.clone());
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert!(Pin::new(&mut drain).poll(&mut cx).is_ready());
    for (_, _, stopped, send) in [&ready, &pending, &abandoned] {
        assert!(stopped.codes().is_empty());
        assert_eq!(send.codes(), [error.code.as_u64()]);
    }

    let (mut ready, _write, stopped, _) = ready;
    for expected in [&b"bo"[..], &b"dy"[..], &b""[..]] {
        let mut bytes = [0; 2];
        let mut buf = ReadBuf::new(&mut bytes);
        assert!(matches!(
            Pin::new(&mut ready).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), expected);
    }
    drop(ready);
    assert!(stopped.codes().is_empty());

    let (mut pending, _write, stopped, _) = pending;
    let mut bytes = [0];
    let mut buf = ReadBuf::new(&mut bytes);
    let Poll::Ready(Err(actual)) = Pin::new(&mut pending).poll_read(&mut cx, &mut buf) else {
        panic!("a pending read must fail immediately after transport close");
    };
    assert_eq!(Error::from_stream_io(actual), error);
    assert_eq!(stopped.codes(), [error.code.as_u64()]);

    let (abandoned, _write, stopped, _) = abandoned;
    drop(abandoned);
    assert!(stopped.codes().is_empty());
}

struct ResetReader {
    bytes: &'static [u8],
    offset: usize,
}

struct FinReader {
    bytes: Vec<u8>,
    offset: usize,
}

impl AsyncRead for FinReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let count = (self.bytes.len() - self.offset).min(buf.remaining());
        if count != 0 {
            buf.put_slice(&self.bytes[self.offset..self.offset + count]);
            self.offset += count;
        }
        Poll::Ready(Ok(()))
    }
}

impl StopSending for FinReader {
    fn stop(&mut self, _: VarInt) {}
}

impl AsyncRead for ResetReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset == self.bytes.len() {
            let reset = qbase::frame::ResetStreamError::new(
                ErrorCode::RequestCancelled.into(),
                VarInt::try_from(self.offset).unwrap(),
            );
            return Poll::Ready(Err(qtransport::StreamError::Reset(reset).into()));
        }
        let count = (self.bytes.len() - self.offset).min(buf.remaining());
        buf.put_slice(&self.bytes[self.offset..self.offset + count]);
        self.offset += count;
        Poll::Ready(Ok(()))
    }
}

impl StopSending for ResetReader {
    fn stop(&mut self, _: VarInt) {}
}

#[tokio::test]
async fn reset_during_headers_emits_qpack_stream_cancellation() {
    let streams = ArcBiStreams::<ResetReader, Io>::new(Role::Server);
    let qpack = ArcQpack::new(&Settings::default()).unwrap();
    let send = Io::default();
    let (read, write) = register(
        &streams,
        Role::Server,
        0,
        // HEADERS length is 3, but only one payload byte arrives before RESET.
        ResetReader {
            bytes: &[0x01, 0x03, 0x00],
            offset: 0,
        },
        send.clone(),
        &qpack,
    );

    let result: crate::Result<http::Request<crate::Body>> = read.read_request().await;
    let Err(error) = result else {
        panic!("RESET during HEADERS must fail the request")
    };
    assert_eq!(error.code, ErrorCode::RequestCancelled);
    assert_eq!(
        format!(
            "{:?}",
            qpack
                .with_state(|state| Ok(state.decoder.take_feedback().0))
                .unwrap()
        ),
        "[StreamCancellation(0)]"
    );
    assert_eq!(send.codes(), [ErrorCode::RequestCancelled.as_u64()]);
    streams.goaway(&qpack).unwrap();
    assert!(streams.drain().now_or_never().is_some());
    drop(write);
}

#[tokio::test]
async fn eof_before_request_headers_cancels_the_response_direction() {
    let streams = ArcBiStreams::<FinReader, Io>::new(Role::Server);
    let qpack = qpack();
    let send = Io::default();
    let (read, write) = register(
        &streams,
        Role::Server,
        0,
        FinReader {
            bytes: Vec::new(),
            offset: 0,
        },
        send.clone(),
        &qpack,
    );

    let result: crate::Result<http::Request<crate::Body>> = read.read_request().await;
    let Err(error) = result else {
        panic!("EOF before request HEADERS must fail the request")
    };
    assert_eq!(error.code, ErrorCode::RequestIncomplete);
    assert_eq!(send.codes(), [ErrorCode::RequestIncomplete.as_u64()]);
    streams.goaway(&qpack).unwrap();
    assert!(streams.drain().now_or_never().is_some());
    assert!(qpack.error().is_none());
    drop(write);
}

#[tokio::test]
async fn eof_after_informational_headers_cancels_the_request_direction() {
    // Literal-only QPACK field section containing `:status: 103`.
    let mut block = vec![0, 0, 0x27, 0];
    block.extend_from_slice(b":status");
    block.extend_from_slice(&[3, b'1', b'0', b'3']);
    let mut wire = vec![1, block.len() as u8];
    wire.extend(block);

    let streams = ArcBiStreams::<FinReader, Io>::new(Role::Client);
    let qpack = qpack();
    let send = Io::default();
    let (read, write) = register(
        &streams,
        Role::Client,
        0,
        FinReader {
            bytes: wire,
            offset: 0,
        },
        send.clone(),
        &qpack,
    );

    let result: crate::Result<http::Response<crate::Body>> =
        read.read_response(http::Method::GET).await;
    let Err(error) = result else {
        panic!("EOF before final response HEADERS must fail the request")
    };
    assert_eq!(error.code, ErrorCode::RequestIncomplete);
    assert_eq!(send.codes(), [ErrorCode::RequestIncomplete.as_u64()]);
    streams.goaway(&qpack).unwrap();
    assert!(streams.drain().now_or_never().is_some());
    assert!(qpack.error().is_none());
    drop(write);
}
