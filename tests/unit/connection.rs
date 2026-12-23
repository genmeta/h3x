mod control;
mod settings;

use std::{
    collections::VecDeque,
    future::poll_fn,
    io,
    pin::Pin,
    result::Result,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

use qbase::{error::AppError, sid::Dir};
use qtransport::{CancelStream, StopSending, StreamId, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{
    Error, ErrorCode, H3Connection, Role, Settings, Transport, WriteRequest,
    connection::{control::Control, reject_push_stream},
    frame,
    stream::ArcH3Streams,
};

#[derive(Default)]
struct Io {
    bytes: VecDeque<u8>,
    pending_read: bool,
    writes_before_failure: Option<usize>,
    flush_acked: Option<Arc<AtomicBool>>,
    stop_codes: Option<Arc<Mutex<Vec<u64>>>>,
    cancel_codes: Option<Arc<Mutex<Vec<u64>>>>,
}

impl Io {
    fn from(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.iter().copied().collect(),
            ..Self::default()
        }
    }

    fn fail_after_writes(writes: usize) -> Self {
        Self {
            writes_before_failure: Some(writes),
            ..Self::default()
        }
    }

    fn recording_stops(codes: Arc<Mutex<Vec<u64>>>) -> Self {
        Self {
            stop_codes: Some(codes),
            ..Self::default()
        }
    }

    fn recording_cancels(codes: Arc<Mutex<Vec<u64>>>) -> Self {
        Self {
            cancel_codes: Some(codes),
            ..Self::default()
        }
    }
}

impl qtransport::GetStreamId for Io {
    fn stream_id(&self) -> StreamId {
        StreamId::new(Role::Client, Dir::Bi, 0)
    }
}

impl AsyncRead for Io {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending_read {
            return Poll::Pending;
        }
        while buf.remaining() > 0 {
            let Some(byte) = self.bytes.pop_front() else {
                break;
            };
            buf.put_slice(&[byte]);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Io {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(writes) = &mut self.writes_before_failure {
            if *writes == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "control stream write failed",
                )));
            }
            *writes -= 1;
        }
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // ACK-gated tests explicitly repoll after releasing this gate.
        if self
            .flush_acked
            .as_ref()
            .is_some_and(|acked| !acked.load(Ordering::SeqCst))
        {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl StopSending for Io {
    fn stop(&mut self, code: VarInt) {
        if let Some(codes) = &self.stop_codes {
            codes.lock().unwrap().push(code.inner());
        }
    }
}

impl CancelStream for Io {
    fn cancel(&mut self, code: VarInt) {
        if let Some(codes) = &self.cancel_codes {
            codes.lock().unwrap().push(code.inner());
        }
    }
}

type BiStream = (StreamId, (Io, Io));

#[derive(Clone)]
struct TestTransport {
    open: Arc<Mutex<Option<Option<BiStream>>>>,
    accept: Arc<Mutex<Option<BiStream>>>,
    closes: Arc<AtomicUsize>,
    uni_writes_before_failure: Option<usize>,
    uni_flush_acked: Option<Arc<AtomicBool>>,
    open_ready: Option<Arc<tokio::sync::Notify>>,
}

impl TestTransport {
    fn new(open: Option<BiStream>, accept: Option<BiStream>) -> Self {
        Self {
            open: Arc::new(Mutex::new(Some(open))),
            accept: Arc::new(Mutex::new(accept)),
            closes: Arc::default(),
            uni_writes_before_failure: None,
            uni_flush_acked: None,
            open_ready: None,
        }
    }

    fn failing_goaway(mut self) -> Self {
        self.uni_writes_before_failure = Some(1);
        self
    }

    fn wait_to_open(mut self, ready: Arc<tokio::sync::Notify>) -> Self {
        self.open_ready = Some(ready);
        self
    }
}

impl Transport for TestTransport {
    type StreamReader = Io;
    type StreamWriter = Io;

    fn role(&self) -> crate::Role {
        crate::Role::Client
    }
    async fn open_bi(&self) -> Result<Option<BiStream>, qtransport::Error> {
        if let Some(ready) = &self.open_ready {
            ready.notified().await;
        }
        Ok(self.open.lock().unwrap().take().unwrap())
    }
    async fn accept_bi(&self) -> Result<BiStream, qtransport::Error> {
        self.accept
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| AppError::new(ErrorCode::InternalError.into(), "accept failed").into())
    }
    async fn open_uni(&self) -> Result<Option<(StreamId, Io)>, qtransport::Error> {
        let mut io = self
            .uni_writes_before_failure
            .map_or_else(Io::default, Io::fail_after_writes);
        io.flush_acked = self.uni_flush_acked.clone();
        Ok(Some((StreamId::new(self.role(), Dir::Uni, 0), io)))
    }
    async fn accept_uni(&self) -> Result<(StreamId, Io), qtransport::Error> {
        Err(AppError::new(ErrorCode::InternalError.into(), "unused").into())
    }
    fn close(
        &self,
        code: VarInt,
        reason: &str,
    ) -> impl Future<Output = qtransport::Error> + Send + 'static {
        self.closes.fetch_add(1, Ordering::SeqCst);
        let error = AppError::new(code, reason.to_owned());
        async move {
            tokio::task::yield_now().await;
            error.into()
        }
    }
}

fn connection(transport: TestTransport) -> H3Connection<TestTransport> {
    let settings = Arc::new(Settings::default());
    let qpack = crate::unit::qpack::qpack();
    H3Connection {
        client_streams: ArcH3Streams::new(transport.clone(), qpack.clone()),
        server_streams: ArcH3Streams::new(transport.clone(), qpack.clone()),
        quic_conn: transport,
        qpack,
        control: Arc::new(Control::new(settings)),
        on_unreusable: Arc::new(Mutex::new(Some(Box::new(|_| {})))),
    }
}

#[tokio::test]
async fn bidirectional_admission_reports_transport_and_identifier_errors() {
    let error = connection(TestTransport::new(None, None))
        .client_streams
        .open_bi()
        .await
        .err()
        .expect("opening an unavailable stream must fail");
    assert_eq!(error.code, ErrorCode::StreamCreationError);

    let invalid = (
        StreamId::new(Role::Client, Dir::Bi, 0),
        (Io::default(), Io::default()),
    );
    let invalid_connection = connection(TestTransport::new(None, Some(invalid)));
    let error = invalid_connection
        .server_streams
        .accept_bi()
        .await
        .err()
        .expect("accepting a locally initiated stream must fail");
    assert_eq!(error.code, ErrorCode::InternalError);

    let opened = connection(TestTransport::new(
        Some((
            StreamId::new(Role::Client, Dir::Bi, 0),
            (Io::default(), Io::default()),
        )),
        None,
    ));
    assert!(opened.client_streams.open_bi().await.is_ok());
    let accepted = connection(TestTransport::new(
        None,
        Some((
            StreamId::new(Role::Server, Dir::Bi, 0),
            (Io::default(), Io::default()),
        )),
    ));
    assert!(accepted.server_streams.accept_bi().await.is_ok());
}

#[tokio::test]
async fn opened_stream_observes_peer_field_limit_received_after_open() {
    let connection = connection(TestTransport::new(
        Some((
            StreamId::new(Role::Client, Dir::Bi, 0),
            (
                Io {
                    pending_read: true,
                    ..Io::default()
                },
                Io::default(),
            ),
        )),
        None,
    ));
    let (writer, reader) = connection.get("/").await.unwrap();
    connection.qpack.configure(Default::default(), 0).unwrap();

    let request = http::Request::new(crate::Body::default());
    writer.write_request(request).await.unwrap();
    let error = reader.head_ready().await.unwrap_err();
    assert_eq!(error.code, ErrorCode::ExcessiveLoad);
    assert!(connection.qpack.error().is_none());
}

#[tokio::test]
async fn open_bi_rejects_both_halves_if_peer_goaway_arrives_while_pending() {
    let ready = Arc::new(tokio::sync::Notify::new());
    let stop_codes = Arc::new(Mutex::new(Vec::new()));
    let cancel_codes = Arc::new(Mutex::new(Vec::new()));
    let connection = connection(
        TestTransport::new(
            Some((
                StreamId::new(Role::Client, Dir::Bi, 0),
                (
                    Io::recording_stops(stop_codes.clone()),
                    Io::recording_cancels(cancel_codes.clone()),
                ),
            )),
            None,
        )
        .wait_to_open(ready.clone()),
    );
    let mut opening = Box::pin(connection.client_streams.open_bi());

    poll_fn(|cx| {
        assert!(opening.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    connection
        .client_streams
        .on_goaway(StreamId::new(Role::Client, Dir::Bi, 0))
        .unwrap();

    ready.notify_one();
    let error = match opening.await {
        Ok(_) => panic!("peer GOAWAY must reject a stream returned after admission closed"),
        Err(error) => error,
    };

    assert_eq!(error.code, ErrorCode::RequestRejected);
    assert!(matches!(error, Error::Stream(_)));
    assert_eq!(
        *stop_codes.lock().unwrap(),
        [ErrorCode::RequestRejected.as_u64()]
    );
    assert_eq!(
        *cancel_codes.lock().unwrap(),
        [ErrorCode::RequestRejected.as_u64()]
    );
}

#[tokio::test]
async fn local_goaway_rejects_late_requests_but_allows_opening() {
    let connection = connection(TestTransport::new(
        Some((
            StreamId::new(Role::Client, Dir::Bi, 0),
            (Io::default(), Io::default()),
        )),
        Some((
            StreamId::new(Role::Server, Dir::Bi, 0),
            (Io::default(), Io::default()),
        )),
    ));
    drop(connection.goaway());
    // The only queued request is rejected. The next accept fails in the transport.
    assert_eq!(
        connection
            .server_streams
            .accept_bi()
            .await
            .err()
            .unwrap()
            .reason,
        "accept failed"
    );
    assert!(connection.client_streams.open_bi().await.is_ok());
}

#[tokio::test]
async fn unidirectional_stream_types_and_duplicates_fail_the_connection() {
    let client_push = reject_push_stream(Role::Client);
    assert_eq!(client_push.code, ErrorCode::IdError);
    assert!(matches!(client_push, Error::Connection(_)));
    let server_push = reject_push_stream(Role::Server);
    assert_eq!(server_push.code, ErrorCode::StreamCreationError);
    assert!(matches!(server_push, Error::Connection(_)));

    for bytes in [
        &[][..],
        &[1][..],
        &[2][..],
        &[3][..],
        &[0][..],
        &[0, 4, 0, 7, 1, 0][..],
    ] {
        let connection = connection(TestTransport::new(None, None));
        connection
            .clone()
            .receive_uni(Io::from(bytes), Arc::new(AtomicU8::new(0)))
            .await;
        if !bytes.is_empty() {
            assert!(connection.qpack.error().is_some());
        }
    }

    let connection = connection(TestTransport::new(None, None));
    connection
        .clone()
        .receive_uni(Io::from(&[0]), Arc::new(AtomicU8::new(1)))
        .await;
    assert_eq!(
        connection.qpack.error().unwrap().code,
        ErrorCode::StreamCreationError
    );
}

#[tokio::test]
async fn close_starts_immediately_and_waits_for_transport_termination() {
    let connection = connection(TestTransport::new(None, None));
    let code = VarInt::from_u32(0x1234);
    let reason = String::from("finished");
    let closing = connection.close(code, &reason);
    assert_eq!(connection.quic_conn.closes.load(Ordering::SeqCst), 1);
    drop(reason);
    drop(connection);

    tokio::pin!(closing);
    assert!(futures::poll!(&mut closing).is_pending());
    assert_eq!(
        closing.await,
        qtransport::Error::App(AppError::new(code, "finished"))
    );
}

#[test]
fn dropping_close_future_still_closes_the_transport() {
    let connection = connection(TestTransport::new(None, None));
    drop(connection.close(ErrorCode::NoError.into(), "finished"));
    assert_eq!(connection.quic_conn.closes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn goaway_waits_for_flush_without_peer_goaway() {
    let acked = Arc::new(AtomicBool::new(false));
    let mut probe = TestTransport::new(None, None);
    probe.uni_flush_acked = Some(acked.clone());
    let connection = connection(probe);
    let qpack = connection.qpack.clone();
    let transport = connection.quic_connection().clone();
    let control = connection.control.clone();
    let control_transport = transport.clone();
    let control_qpack = qpack.clone();
    let mut initializing =
        Box::pin(control.open_uni_and_send_setting(control_transport, control_qpack));
    poll_fn(|cx| {
        assert!(matches!(
            initializing.as_mut().poll(cx),
            Poll::Ready(Ok(()))
        ));
        Poll::Ready(())
    })
    .await;
    let mut shutdown = Box::pin(connection.clone().goaway());
    // There are no admitted requests and the peer has not sent GOAWAY.
    // GOAWAY must still be acknowledged without closing the transport.
    poll_fn(|cx| {
        assert!(shutdown.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(transport.closes.load(Ordering::SeqCst), 0);
    acked.store(true, Ordering::SeqCst);
    shutdown.await.unwrap();
    assert_eq!(transport.closes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn goaway_waits_for_local_settings() {
    let connection = connection(TestTransport::new(None, None));
    let control = connection.control.clone();
    let transport = connection.quic_connection().clone();
    let qpack = connection.qpack.clone();
    let mut shutdown = Box::pin(connection.goaway());

    poll_fn(|cx| {
        assert!(shutdown.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(transport.closes.load(Ordering::SeqCst), 0);

    control
        .open_uni_and_send_setting(transport.clone(), qpack.clone())
        .await
        .unwrap();
    shutdown.await.unwrap();
    assert_eq!(transport.closes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn goaway_write_failure_fails_and_closes_the_connection() {
    let connection = connection(TestTransport::new(None, None).failing_goaway());
    connection
        .control
        .open_uni_and_send_setting(
            connection.quic_connection().clone(),
            connection.qpack.clone(),
        )
        .await
        .unwrap();
    let transport = connection.quic_connection().clone();
    let qpack = connection.qpack.clone();

    let error = connection.goaway().await.unwrap_err();

    assert_eq!(error.code, ErrorCode::ClosedCriticalStream);
    assert_eq!(qpack.error(), Some(error));
    assert_eq!(transport.closes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn constructor_starts_critical_stream_tasks_and_io_supports_writes() {
    let probe = TestTransport::new(None, None);
    assert_eq!(
        Error::from(probe.accept_uni().await.err().unwrap()).code,
        ErrorCode::InternalError
    );
    let connection =
        H3Connection::new(TestTransport::new(None, None), Settings::default(), |_| {}).unwrap();
    tokio::task::yield_now().await;
    assert!(connection.qpack.error().is_some());

    let mut io = Io::default();
    io.write_all(b"test").await.unwrap();
    io.flush().await.unwrap();
    io.shutdown().await.unwrap();
}

#[tokio::test]
async fn pool_registers_and_drains_established_connections() {
    let pool = crate::Pool::new(|_: u8, _callback| async {
        Err::<H3Connection<TestTransport>, crate::Error>(
            ErrorCode::InternalError.connection("factory should not run"),
        )
    });
    let second = connection(TestTransport::new(None, None));
    let rejected = connection(TestTransport::new(None, None));
    let connection = connection(TestTransport::new(None, None));

    assert!(pool.insert(1, connection.clone()).is_ok());
    assert!(pool.insert(1, connection.clone()).is_err());
    assert!(pool.insert(1, second.clone()).is_ok());
    assert!(pool.insert(1, rejected.clone()).is_err());
    assert!(!pool.remove_connection(&1, &rejected));
    let registered = pool.get(&1).await.unwrap();
    assert!(Arc::ptr_eq(&registered.control, &connection.control));
    let drained = pool.drain();
    assert_eq!(drained.len(), 2);
    assert!(Arc::ptr_eq(&drained[1].control, &second.control));
    assert!(!pool.remove(&1));
}

#[tokio::test]
async fn pool_keeps_two_connections_regardless_of_origin() {
    let pool = crate::Pool::new(|_: u8, _callback| async {
        Ok::<_, crate::Error>(connection(TestTransport::new(None, None)))
    });
    let outbound = pool.get(&1).await.unwrap();
    assert!(pool.insert(1, outbound.clone()).is_err());
    let inbound = connection(TestTransport::new(None, None));
    let rejected = connection(TestTransport::new(None, None));
    assert!(pool.insert(1, inbound.clone()).is_ok());
    assert!(pool.insert(1, rejected.clone()).is_err());
    assert!(!pool.remove_connection(&1, &rejected));
    let reused = pool.get(&1).await.unwrap();
    assert!(Arc::ptr_eq(&reused.control, &outbound.control));
    assert!(pool.remove_connection(&1, &outbound));
    let reused = pool.get(&1).await.unwrap();
    assert!(Arc::ptr_eq(&reused.control, &inbound.control));
    assert_eq!(pool.drain().len(), 1);
}

#[tokio::test]
async fn extended_connect_waits_for_validated_settings_and_reports_connection_failure() {
    let connection = connection(TestTransport::new(None, None));
    let waiting = connection.supports_extended_connect();
    tokio::pin!(waiting);
    poll_fn(|cx| {
        assert!(waiting.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;

    let mut wire = Vec::new();
    use crate::frame::WriteControl as _;
    wire.put_control(&frame::Control::Settings(
        frame::Frame::new(Settings::default().0).unwrap(),
    ));
    // EOF after SETTINGS closes the control stream; this direct parser call
    // lets the test inspect the SETTINGS notification before connection failure.
    connection
        .control
        .receive_control(
            &mut wire.as_slice(),
            crate::Role::Client,
            |_| Ok(()),
            |_| Ok(()),
        )
        .await
        .unwrap_err();
    assert!(waiting.await.unwrap());
    assert!(connection.supports_extended_connect().await.unwrap());

    let error = ErrorCode::ClosedCriticalStream.connection("control stream closed");
    connection.fail_connection(error.clone());
    assert_eq!(
        connection.supports_extended_connect().await.unwrap_err(),
        error
    );
}

#[tokio::test]
async fn extended_connect_is_disabled_when_omitted_or_zero() {
    // Empty SETTINGS and SETTINGS with ENABLE_CONNECT_PROTOCOL=0.
    for mut wire in [&[4, 0][..], &[4, 2, 8, 0]] {
        let connection = connection(TestTransport::new(None, None));
        let error = connection
            .control
            .receive_control(&mut wire, Role::Client, |_| Ok(()), |_| Ok(()))
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::ClosedCriticalStream);
        assert!(!connection.supports_extended_connect().await.unwrap());
    }
}

#[tokio::test]
async fn connection_failure_wakes_a_pending_extended_connect_waiter() {
    let connection = connection(TestTransport::new(None, None));
    let waiting = connection.supports_extended_connect();
    tokio::pin!(waiting);
    poll_fn(|cx| {
        assert!(waiting.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let error = ErrorCode::ClosedCriticalStream.connection("closed before SETTINGS");
    connection.fail_connection(error.clone());
    assert_eq!(waiting.await.unwrap_err(), error);
}

#[tokio::test]
async fn extended_connect_wakes_all_waiters_and_rejects_invalid_settings() {
    let active = connection(TestTransport::new(None, None));
    let first = active.supports_extended_connect();
    let second = active.supports_extended_connect();
    tokio::pin!(first, second);
    poll_fn(|cx| {
        assert!(first.as_mut().poll(cx).is_pending());
        assert!(second.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let mut wire = Vec::new();
    use crate::frame::WriteControl as _;
    wire.put_control(&frame::Control::Settings(
        frame::Frame::new(Settings::default().0).unwrap(),
    ));
    active
        .control
        .receive_control(&mut wire.as_slice(), Role::Client, |_| Ok(()), |_| Ok(()))
        .await
        .unwrap_err();
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        assert!(first.await.unwrap());
        assert!(second.await.unwrap());
    })
    .await
    .expect("all SETTINGS waiters must wake");

    let invalid = connection(TestTransport::new(None, None));
    // Control stream, SETTINGS with ENABLE_CONNECT_PROTOCOL=2 (only 0/1 are valid).
    invalid
        .clone()
        .receive_uni(Io::from(&[0, 4, 2, 8, 2]), Arc::new(AtomicU8::new(0)))
        .await;
    assert_eq!(
        invalid.supports_extended_connect().await.unwrap_err().code,
        ErrorCode::SettingsError
    );
}
