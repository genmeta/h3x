mod control;
mod settings;

#[path = "../fixtures/close.rs"]
mod close;

use std::{
    collections::VecDeque,
    future::poll_fn,
    io,
    pin::Pin,
    result::Result,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

use close::Close;
use dmaterial::{CancelStream, Dir, StopSending, StreamId, VarInt};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    sync::oneshot,
    time::{Duration, timeout},
};

use crate::{
    H3Connection, H3Error, H3ErrorCode, Role, Settings, Transport, WriteRequest, control::reject_push_stream, frame,
};

#[derive(Default)]
struct Io {
    bytes: VecDeque<u8>,
    pending_read: bool,
    read_error: Option<Close>,
    writes_before_failure: Option<usize>,
    flush_acked: Option<oneshot::Receiver<()>>,
    wire: Option<DuplexStream>,
    stop_codes: Option<Arc<Mutex<Vec<u64>>>>,
    cancel_codes: Option<Arc<Mutex<Vec<u64>>>>,
}

impl Io {
    fn from(bytes: &[u8]) -> Self {
        Self { bytes: bytes.iter().copied().collect(), ..Self::default() }
    }

    fn fail_after_writes(writes: usize) -> Self {
        Self { writes_before_failure: Some(writes), ..Self::default() }
    }

    fn recording_stops(codes: Arc<Mutex<Vec<u64>>>) -> Self {
        Self { stop_codes: Some(codes), ..Self::default() }
    }

    fn recording_cancels(codes: Arc<Mutex<Vec<u64>>>) -> Self {
        Self { cancel_codes: Some(codes), ..Self::default() }
    }
}

impl dmaterial::GetStreamId for Io {
    fn stream_id(&self) -> StreamId {
        StreamId::new(Role::Client, Dir::Bi, 0)
    }
}

impl AsyncRead for Io {
    fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = self.read_error.take() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionAborted, error)));
        }
        if self.pending_read && self.bytes.is_empty() {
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
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if let Some(writes) = &mut self.writes_before_failure {
            if *writes == 0 {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "control stream write failed")));
            }
            *writes -= 1;
        }
        match &mut self.wire {
            Some(wire) => Pin::new(wire).poll_write(cx, buf),
            None => Poll::Ready(Ok(buf.len())),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(acked) = &mut self.flush_acked {
            std::task::ready!(Pin::new(acked).poll(cx)).unwrap();
            self.flush_acked = None;
        }
        Poll::Ready(Ok(()))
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
    closed: Arc<std::sync::OnceLock<Close>>,
    uni_writer: Arc<Mutex<Option<Io>>>,
    opened_uni: Arc<AtomicUsize>,
    disconnect: Arc<tokio::sync::Notify>,
    uni_readers: Arc<Mutex<VecDeque<Io>>>,
    open_ready: Option<Arc<tokio::sync::Notify>>,
}

impl TestTransport {
    fn new(open: Option<BiStream>, accept: Option<BiStream>) -> Self {
        Self {
            open: Arc::new(Mutex::new(Some(open))),
            accept: Arc::new(Mutex::new(accept)),
            closes: Arc::default(),
            closed: Arc::default(),
            uni_writer: Arc::new(Mutex::new(Some(Io::default()))),
            opened_uni: Arc::default(),
            disconnect: Arc::default(),
            uni_readers: Arc::default(),
            open_ready: None,
        }
    }

    fn control_writer(self, writer: Io) -> Self {
        *self.uni_writer.lock().unwrap() = Some(writer);
        self
    }

    fn wait_to_open(mut self, ready: Arc<tokio::sync::Notify>) -> Self {
        self.open_ready = Some(ready);
        self
    }

    async fn wait_for_bi(&self) -> Result<(), Close> {
        if let Some(ready) = &self.open_ready {
            let notified = ready.notified();
            if self.closed.get().is_none() {
                notified.await;
            }
        }
        match self.closed.get() {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }
}

impl Transport for TestTransport {
    type Error = Close;
    type StreamReader = Io;
    type StreamWriter = Io;

    fn role(&self) -> crate::Role {
        crate::Role::Client
    }
    async fn open_bi(&self) -> Result<Option<BiStream>, Self::Error> {
        self.wait_for_bi().await?;
        Ok(self.open.lock().unwrap().take().unwrap())
    }
    async fn accept_bi(&self) -> Result<BiStream, Self::Error> {
        self.wait_for_bi().await?;
        self.accept.lock().unwrap().take().ok_or_else(|| Close::new(H3ErrorCode::InternalError.into(), "accept failed"))
    }
    async fn open_uni(&self) -> Result<Option<(StreamId, Io)>, Self::Error> {
        let index = self.opened_uni.fetch_add(1, Ordering::SeqCst);
        let id = StreamId::new(self.role(), Dir::Uni, index as u64);
        // The QPACK task opens both streams before the control writer runs.
        if index < 2 {
            return Ok(Some((id, Io::default())));
        }
        Ok(self.uni_writer.lock().unwrap().take().map(|io| (id, io)))
    }
    async fn accept_uni(&self) -> Result<(StreamId, Io), Self::Error> {
        if let Some(reader) = self.uni_readers.lock().unwrap().pop_front() {
            return Ok((StreamId::new(!self.role(), Dir::Uni, 0), reader));
        }
        self.disconnect.notified().await;
        if let Some(error) = self.closed.get() {
            return Err(error.clone());
        }
        Err(Close::new(H3ErrorCode::NoError.into(), "finished"))
    }
    fn close(&self, code: VarInt, reason: &str) -> impl Future<Output = Self::Error> + Send + 'static {
        self.closes.fetch_add(1, Ordering::SeqCst);
        // Like dquic, subsequent close calls wait for the first close reason.
        let error = self.closed.get_or_init(|| Close::new(code, reason)).clone();
        if let Some(ready) = &self.open_ready {
            ready.notify_waiters();
        }
        self.disconnect.notify_one();
        async move {
            tokio::task::yield_now().await;
            error
        }
    }
}

fn connection(transport: TestTransport) -> H3Connection<TestTransport> {
    H3Connection::new(transport, "example.com", Settings::default()).unwrap()
}

fn observe_errors(
    transport: TestTransport,
) -> (H3Connection<TestTransport>, tokio::sync::mpsc::UnboundedReceiver<H3Error>) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let conn = H3Connection::reusable(
        transport,
        "example.com",
        Settings::default(),
        Arc::new(move |error| tx.send(error).unwrap()),
        Arc::new(|_| {}),
    )
    .unwrap();
    (conn, rx)
}

#[tokio::test]
async fn pooled_connections_bind_the_service_name_including_the_port() {
    let pool = crate::Pool::new(|name| async move {
        assert_eq!(name, "example.com:8443");
        Ok(TestTransport::new(
            Some((
                StreamId::new(Role::Client, Dir::Bi, 0),
                (Io { pending_read: true, ..Io::default() }, Io::default()),
            )),
            None,
        ))
    });
    let client = pool.get("example.com:8443").await.unwrap();
    let (request, _response) = client.get("/items").await.unwrap();
    assert_eq!(request.uri().unwrap(), "https://example.com:8443/items");
    pool.add("[::1]:8443", TestTransport::new(None, None)).unwrap();
    assert_eq!(pool.get("[::1]:8443").await.unwrap().authority(), "[::1]:8443");
    for invalid in ["", "https://example.com", "name@example.com", "example.com:bad"] {
        let error = H3Connection::new(TestTransport::new(None, None), invalid, Settings::default()).err().unwrap();
        assert_eq!(error.code, H3ErrorCode::MessageError);
    }
}

#[tokio::test]
async fn pool_waiter_uses_a_replacement_after_goaway() {
    let pool = crate::Pool::new(|_| async { Ok(TestTransport::new(None, None)) });
    let mut waiting = std::pin::pin!(pool.get("example.com"));
    assert!(futures::poll!(&mut waiting).is_pending());

    // Evict the shared result after publication but before the first waiter resumes.
    let original = pool.get("example.com").await.unwrap();
    drop(original.goaway());
    let replacement = TestTransport::new(None, None);
    let id = pool.add("example.com", replacement.clone()).unwrap();
    let connection = waiting.await.unwrap();
    assert!(Arc::ptr_eq(&connection.quic_connection().closed, &replacement.closed));
    assert!(pool.remove("example.com", id));
}

#[tokio::test]
async fn pool_reuses_a_ready_connection_while_another_is_pending() {
    let pool = crate::Pool::new(|_| std::future::pending());
    let mut waiting = std::pin::pin!(pool.get("example.com"));
    assert!(futures::poll!(&mut waiting).is_pending());
    pool.add("example.com", TestTransport::new(None, None)).unwrap();
    let mut reuse = std::pin::pin!(pool.get("example.com"));
    assert!(matches!(futures::poll!(&mut reuse), Poll::Ready(Ok(_))));
}

#[tokio::test]
async fn pool_shares_a_factory_error_then_retries() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let pool = crate::Pool::new({
        let attempts = attempts.clone();
        move |_| {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt == 0 {
                    return Err(H3ErrorCode::InternalError.connection("dial failed"));
                }
                Ok(TestTransport::new(None, None))
            }
        }
    });
    let (first, second) = tokio::join!(pool.get("example.com"), pool.get("example.com"));
    let error = H3ErrorCode::InternalError.connection("dial failed");
    assert_eq!(first.err(), Some(error.clone()));
    assert_eq!(second.err(), Some(error));
    assert!(pool.get("example.com").await.is_ok());
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn bidirectional_admission_reports_transport_and_identifier_errors() {
    let error = connection(TestTransport::new(None, None))
        .client_streams
        .open_bi()
        .await
        .err()
        .expect("opening an unavailable stream must fail");
    assert_eq!(error.code, H3ErrorCode::StreamCreationError);

    let invalid = (StreamId::new(Role::Client, Dir::Bi, 0), (Io::default(), Io::default()));
    let invalid_connection = connection(TestTransport::new(None, Some(invalid)));
    let error = invalid_connection
        .server_streams
        .accept_bi()
        .await
        .err()
        .expect("accepting a locally initiated stream must fail");
    assert_eq!(error.code, H3ErrorCode::InternalError);

    let opened = connection(TestTransport::new(
        Some((StreamId::new(Role::Client, Dir::Bi, 0), (Io::default(), Io::default()))),
        None,
    ));
    assert!(opened.client_streams.open_bi().await.is_ok());
    let accepted = connection(TestTransport::new(
        None,
        Some((StreamId::new(Role::Server, Dir::Bi, 0), (Io::default(), Io::default()))),
    ));
    assert!(accepted.server_streams.accept_bi().await.is_ok());
}

#[tokio::test]
async fn first_request_writes_headers_without_peer_settings() {
    let (writer, mut wire) = tokio::io::duplex(128);
    let transport = TestTransport::new(
        Some((
            StreamId::new(Role::Client, Dir::Bi, 0),
            (Io { pending_read: true, ..Io::default() }, Io { wire: Some(writer), ..Io::default() }),
        )),
        None,
    );
    let connection = connection(transport);
    timeout(Duration::from_secs(1), async {
        let (mut request, _response) = connection.get("https://example.com/").await.unwrap();
        request.shutdown().await.unwrap();
        assert_eq!(wire.read_u8().await.unwrap(), 1); // HEADERS
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn opened_stream_observes_peer_field_limit_received_after_open() {
    let connection = connection(TestTransport::new(
        Some((StreamId::new(Role::Client, Dir::Bi, 0), (Io { pending_read: true, ..Io::default() }, Io::default()))),
        None,
    ));
    let (writer, reader) = connection.get("/").await.unwrap();
    connection.qpack.configure(Default::default(), 0).unwrap();

    let request = http::Request::new(crate::Body::default());
    writer.write_request(request).await.unwrap();
    let error = reader.head_ready().await.unwrap_err();
    assert_eq!(error.code, H3ErrorCode::ExcessiveLoad);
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
                (Io::recording_stops(stop_codes.clone()), Io::recording_cancels(cancel_codes.clone())),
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
    connection.client_streams.on_goaway(StreamId::new(Role::Client, Dir::Bi, 0)).unwrap();

    ready.notify_one();
    let error = match opening.await {
        Ok(_) => panic!("peer GOAWAY must reject a stream returned after admission closed"),
        Err(error) => error,
    };

    assert_eq!(error.code, H3ErrorCode::RequestRejected);
    assert!(matches!(error, H3Error::Stream(_)));
    assert_eq!(*stop_codes.lock().unwrap(), [H3ErrorCode::RequestRejected.as_u64()]);
    assert_eq!(*cancel_codes.lock().unwrap(), [H3ErrorCode::RequestRejected.as_u64()]);
}

#[tokio::test]
async fn local_goaway_rejects_late_requests_but_allows_opening() {
    let connection = connection(TestTransport::new(
        Some((StreamId::new(Role::Client, Dir::Bi, 0), (Io::default(), Io::default()))),
        Some((StreamId::new(Role::Server, Dir::Bi, 0), (Io::default(), Io::default()))),
    ));
    drop(connection.goaway());
    // The only queued request is rejected. The next accept fails in the transport.
    assert_eq!(connection.server_streams.accept_bi().await.err().unwrap().reason, "accept failed");
    assert!(connection.client_streams.open_bi().await.is_ok());
}

#[tokio::test]
async fn unidirectional_stream_types_and_duplicates_fail_the_connection() {
    let client_push = reject_push_stream(Role::Client);
    assert_eq!(client_push.code, H3ErrorCode::IdError);
    assert!(matches!(client_push, H3Error::Connection(_)));
    let server_push = reject_push_stream(Role::Server);
    assert_eq!(server_push.code, H3ErrorCode::StreamCreationError);
    assert!(matches!(server_push, H3Error::Connection(_)));

    for (bytes, expected) in [
        (&[1][..], H3ErrorCode::IdError),
        (&[2][..], H3ErrorCode::ClosedCriticalStream),
        (&[3][..], H3ErrorCode::ClosedCriticalStream),
        (&[0][..], H3ErrorCode::ClosedCriticalStream),
        (&[0, 4, 0, 7, 1, 0][..], H3ErrorCode::ClosedCriticalStream),
        (&[0, 4, 2, 8, 2][..], H3ErrorCode::SettingsError),
        (&[2, 0][..], H3ErrorCode::QpackEncoderStreamError),
        (&[3, 0][..], H3ErrorCode::QpackDecoderStreamError),
    ] {
        let transport = TestTransport::new(None, None);
        transport.uni_readers.lock().unwrap().push_back(Io::from(bytes));
        let (_connection, mut errors) = observe_errors(transport);
        let error = timeout(Duration::from_secs(1), errors.recv()).await.unwrap().unwrap();
        assert_eq!(error.code, expected, "{bytes:?}");
    }

    for ty in [0, 2, 3] {
        let transport = TestTransport::new(None, None);
        let stopped = Arc::new(Mutex::new(Vec::new()));
        let mut unknown = Io::recording_stops(stopped.clone());
        unknown.bytes.push_back(42);
        transport.uni_readers.lock().unwrap().extend([
            Io { pending_read: true, ..Io::default() },
            Io::default(),
            unknown,
            Io { pending_read: true, ..Io::from(&[ty]) },
            Io { pending_read: true, ..Io::from(&[ty]) },
        ]);
        let (_connection, mut errors) = observe_errors(transport);
        let error = timeout(Duration::from_secs(1), errors.recv()).await.unwrap().unwrap();
        assert_eq!(error.code, H3ErrorCode::StreamCreationError);
        assert_eq!(*stopped.lock().unwrap(), [H3ErrorCode::StreamCreationError.as_u64()]);
    }
}

#[tokio::test]
async fn invalid_settings_close_quic_and_wake_pending_requests() {
    let transport = TestTransport::new(None, None).wait_to_open(Arc::default());
    transport.uni_readers.lock().unwrap().push_back(Io::from(&[0, 4, 2, 8, 2]));
    let (conn, mut errors) = observe_errors(transport);
    let mut listen = std::pin::pin!(conn.listen(|_, _| async { Ok(()) }));
    let mut get = std::pin::pin!(conn.get("/"));
    assert!(futures::poll!(&mut listen).is_pending());
    assert!(futures::poll!(&mut get).is_pending());

    let error = timeout(Duration::from_secs(1), errors.recv()).await.unwrap().unwrap();
    assert_eq!(error.code, H3ErrorCode::SettingsError);
    assert_eq!(timeout(Duration::from_secs(1), listen).await.unwrap(), Err(error.clone()));
    assert_eq!(timeout(Duration::from_secs(1), get).await.unwrap().err(), Some(error.clone()));
    assert_eq!(conn.post("/").await.err(), Some(error.clone()));

    let closing = conn.close(H3ErrorCode::NoError.into(), "finished");
    tokio::pin!(closing);
    assert!(futures::poll!(&mut closing).is_pending());
    assert_eq!(closing.await, Close::new(error.code.into(), &error.reason));
    assert!(errors.try_recv().is_err());
}

#[tokio::test]
async fn close_starts_immediately_and_waits_for_transport_termination() {
    let connection = connection(TestTransport::new(None, None));
    let code = VarInt::from_u32(0x1234);
    let reason = String::from("finished");
    let closing = connection.close(code, &reason);
    assert_eq!(connection.quic_connection().closes.load(Ordering::SeqCst), 1);
    drop(reason);
    drop(connection);

    tokio::pin!(closing);
    assert!(futures::poll!(&mut closing).is_pending());
    assert_eq!(closing.await, Close::new(code, "finished"));
}

#[tokio::test]
async fn dropping_close_future_still_closes_the_transport() {
    let (connection, mut errors) = observe_errors(TestTransport::new(None, None));
    drop(connection.close(H3ErrorCode::NoError.into(), "finished"));
    assert_eq!(connection.quic_connection().closes.load(Ordering::SeqCst), 1);
    let expected = H3ErrorCode::NoError.connection("finished");
    assert_eq!(timeout(Duration::from_secs(1), errors.recv()).await.unwrap(), Some(expected.clone()));
    assert_eq!(connection.goaway().await.unwrap_err(), expected);
}

#[tokio::test]
async fn application_close_preserves_the_first_quic_error_in_both_stream_tables() {
    let (conn, mut errors) = observe_errors(TestTransport::new(None, None));
    let first = H3ErrorCode::SettingsError.connection("invalid settings");
    // Close again before accept_uni has a chance to observe the protocol error.
    drop(conn.close(first.code.into(), &first.reason));
    let closing = conn.close(H3ErrorCode::NoError.into(), "finished");
    assert_eq!(timeout(Duration::from_secs(1), errors.recv()).await.unwrap(), Some(first.clone()));
    assert_eq!(closing.await, Close::new(first.code.into(), &first.reason));
    assert_eq!(conn.get("/").await.err().unwrap(), first);
    assert_eq!(conn.goaway().await.unwrap_err(), first);
    assert!(errors.try_recv().is_err());
}

#[tokio::test]
async fn peer_application_close_takes_precedence_over_later_local_close() {
    let transport = TestTransport::new(None, None);
    let (conn, mut errors) = observe_errors(transport.clone());
    let peer = H3ErrorCode::ExcessiveLoad.connection("server busy");
    transport.closed.set(Close::new(peer.code.into(), &peer.reason)).unwrap();
    transport.disconnect.notify_one();

    // Close locally before the unidirectional accept loop can observe the peer's close.
    let closing = conn.close(H3ErrorCode::NoError.into(), "finished");
    assert_eq!(conn.get("/").await.err().unwrap(), peer);
    assert_eq!(conn.listen(|_, _| async { Ok(()) }).await.unwrap_err(), peer);
    assert_eq!(timeout(Duration::from_secs(1), errors.recv()).await.unwrap(), Some(peer.clone()));
    assert_eq!(conn.goaway().await.unwrap_err(), peer);
    assert_eq!(H3Error::from(&closing.await), peer);
    assert!(errors.try_recv().is_err());
}

#[tokio::test]
async fn concurrent_close_shares_the_first_result() {
    let (conn, mut errors) = observe_errors(TestTransport::new(None, None));
    let tasks = (0..8)
        .map(|i| {
            let conn = conn.clone();
            std::thread::spawn(move || {
                futures::executor::block_on(conn.close(H3ErrorCode::NoError.into(), &format!("end {i}")))
            })
        })
        .collect::<Vec<_>>();
    let mut results = Vec::new();
    for task in tasks {
        results.push(task.join().unwrap());
    }
    // Each caller asks QUIC for its own handle to the same termination.
    assert_eq!(conn.quic_connection().closes.load(Ordering::SeqCst), results.len());
    assert!(results.iter().all(|error| error == &results[0]));
    let error = timeout(Duration::from_secs(1), errors.recv()).await.unwrap();
    assert_eq!(results[0].code, VarInt::from(H3ErrorCode::NoError));
    assert_eq!(error, Some(H3ErrorCode::NoError.connection(&results[0].reason)));
    assert!(errors.try_recv().is_err());
}

#[tokio::test]
async fn callbacks_can_reenter_without_recursion_or_holding_connection_locks() {
    let transport = TestTransport::new(None, None);
    transport.uni_readers.lock().unwrap().push_back(Io { pending_read: true, ..Io::from(&[0, 4, 0, 7, 1, 8]) });
    let handle = Arc::new(std::sync::OnceLock::<std::sync::Weak<H3Connection<TestTransport>>>::new());
    let (events, mut observed) = tokio::sync::mpsc::unbounded_channel();
    let active = Arc::new(AtomicUsize::new(0));
    let on_error = {
        let handle = handle.clone();
        let events = events.clone();
        let active = active.clone();
        Arc::new(move |error: H3Error| {
            assert_eq!(active.fetch_add(1, Ordering::SeqCst), 0);
            let conn = handle.get().unwrap().upgrade().unwrap();
            assert_eq!(conn.qpack.error(), Some(error.clone()));
            assert_eq!(error, H3ErrorCode::NoError.connection("done"));
            drop(conn.close(H3ErrorCode::InternalError.into(), "second"));
            drop(conn.goaway());
            events.send(None).unwrap();
            active.fetch_sub(1, Ordering::SeqCst);
        })
    };
    let on_goaway = {
        let handle = handle.clone();
        Arc::new(move |frame: crate::Goaway| {
            assert_eq!(active.fetch_add(1, Ordering::SeqCst), 0);
            let conn = handle.get().unwrap().upgrade().unwrap();
            events.send(Some(frame.id.inner())).unwrap();
            drop(conn.goaway());
            drop(conn.close(H3ErrorCode::NoError.into(), "done"));
            active.fetch_sub(1, Ordering::SeqCst);
        })
    };
    let conn = Arc::new(
        H3Connection::reusable(transport.clone(), "example.com", Settings::default(), on_error, on_goaway).unwrap(),
    );
    handle.set(Arc::downgrade(&conn)).unwrap();
    for expected in [Some(8), None] {
        assert_eq!(timeout(Duration::from_secs(1), observed.recv()).await.unwrap(), Some(expected));
    }
    assert_eq!(transport.closed.get(), Some(&Close::new(H3ErrorCode::NoError.into(), "done")));
    assert!(observed.try_recv().is_err());
}

#[tokio::test]
async fn concurrent_local_and_peer_goaway_notify_once_and_apply_tighter_limits() {
    let stopped = Arc::new(Mutex::new(Vec::new()));
    let transport = TestTransport::new(
        Some((StreamId::new(Role::Client, Dir::Bi, 1), (Io::recording_stops(stopped.clone()), Io::default()))),
        None,
    );
    // The first peer boundary admits stream 4. The second rejects it.
    transport
        .uni_readers
        .lock()
        .unwrap()
        .push_back(Io { pending_read: true, ..Io::from(&[0, 4, 0, 7, 1, 8, 7, 1, 4]) });
    let (events, mut observed) = tokio::sync::mpsc::unbounded_channel();
    let conn = H3Connection::reusable(
        transport,
        "example.com",
        Settings::default(),
        Arc::new(|_| {}),
        Arc::new(move |frame| events.send(frame.id.inner()).unwrap()),
    )
    .unwrap();
    conn.client_streams.open_bi().await.unwrap();
    let other = conn.clone();
    let local = tokio::task::spawn_blocking(move || drop(other.goaway()));
    timeout(Duration::from_secs(1), async {
        local.await.unwrap();
        while stopped.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(*stopped.lock().unwrap(), [H3ErrorCode::RequestRejected.as_u64()]);
    assert!(matches!(observed.try_recv(), Ok(1 | 8)));
    assert!(observed.try_recv().is_err());
}

#[tokio::test]
async fn admission_returns_errors_without_notifying_a_second_time() {
    let transport = TestTransport::new(None, None);
    let (conn, mut errors) = observe_errors(transport.clone());
    conn.client_streams.on_goaway(StreamId::new(Role::Client, Dir::Bi, 0)).unwrap();
    assert_eq!(conn.get("/").await.err().unwrap().code, H3ErrorCode::RequestRejected);
    assert!(errors.try_recv().is_err());
    assert_eq!(transport.closes.load(Ordering::SeqCst), 0);

    let error = conn.listen(|_, _| async { Ok(()) }).await.unwrap_err();
    assert_eq!(error, H3ErrorCode::InternalError.connection("accept failed"));
    assert!(errors.try_recv().is_err());
    assert_eq!(transport.closes.load(Ordering::SeqCst), 0);
    conn.close(error.code.into(), &error.reason).await;
    assert_eq!(errors.try_recv().unwrap(), error);
    assert!(errors.try_recv().is_err());

    let (conn, mut errors) = observe_errors(TestTransport::new(None, None));
    let error = conn.get("/").await.err().unwrap();
    assert_eq!(error.code, H3ErrorCode::StreamCreationError);
    assert!(errors.try_recv().is_err());
}

#[tokio::test]
async fn request_io_connection_error_closes_both_halves_and_notifies_once() {
    let error = Close::new(H3ErrorCode::FrameUnexpected.into(), "request read failed");
    let reader = Io { read_error: Some(error), ..Io::default() };
    let transport = TestTransport::new(Some((StreamId::new(Role::Client, Dir::Bi, 0), (reader, Io::default()))), None);
    let (conn, mut errors) = observe_errors(transport);
    let (request, response) = conn.post("/").await.unwrap();
    let expected = H3ErrorCode::FrameUnexpected.connection("request read failed");
    assert_eq!(response.head_ready().await.unwrap_err(), expected);
    assert_eq!(timeout(Duration::from_secs(1), request.head_ready()).await.unwrap(), Err(expected.clone()));
    assert_eq!(timeout(Duration::from_secs(1), errors.recv()).await.unwrap(), Some(expected.clone()));
    let closed = conn.close(H3ErrorCode::NoError.into(), "finished").await;
    assert_eq!(H3Error::from(&closed), expected);
    assert_eq!(conn.clone().get("/").await.err().unwrap(), expected);
    assert!(errors.try_recv().is_err());
}

#[tokio::test]
async fn close_wakes_a_listener_on_another_clone_and_notifies_once() {
    let transport = TestTransport::new(None, None).wait_to_open(Arc::default());
    let (conn, mut errors) = observe_errors(transport);
    let other = conn.clone();
    let listener = tokio::spawn(async move { other.listen(|_, _| async { Ok(()) }).await });
    tokio::task::yield_now().await;
    assert!(!listener.is_finished());
    let first = H3ErrorCode::FrameUnexpected.connection("unexpected frame");
    let closing = conn.close(first.code.into(), &first.reason);
    assert!(errors.try_recv().is_err());
    let result = timeout(Duration::from_secs(1), listener).await.unwrap().unwrap();
    assert_eq!(result, Err(first.clone()));
    assert_eq!(timeout(Duration::from_secs(1), errors.recv()).await.unwrap(), Some(first.clone()));
    assert_eq!(conn.get("/").await.err().unwrap(), first);
    assert_eq!(conn.goaway().await.unwrap_err(), first);
    assert_eq!(closing.await, Close::new(first.code.into(), &first.reason));
    assert!(errors.try_recv().is_err());
}

#[tokio::test]
async fn dropping_blocked_decode_reports_feedback_exhaustion() {
    let transport = TestTransport::new(None, None);
    let (conn, mut errors) = observe_errors(transport.clone());
    // Fill feedback without yielding to the decoder writer.
    let ids = (1..crate::qpack::decoder::MAX_PENDING_FEEDBACK).map(|i| i as u64 * 4).collect();
    conn.qpack.cancel_decode(ids).unwrap();
    let mut decode = Box::pin(conn.qpack.decode(0, bytes::Bytes::from_static(&[2, 0, 0x80]), |_| Ok(())));
    assert!(futures::poll!(&mut decode).is_pending());
    drop(decode);
    let error = timeout(Duration::from_secs(1), errors.recv()).await.unwrap().unwrap();
    assert_eq!(error.code, H3ErrorCode::ExcessiveLoad);
    assert_eq!(conn.qpack.error(), Some(error.clone()));
    assert_eq!(transport.closes.load(Ordering::SeqCst), 1);
    assert_eq!(conn.get("/").await.err().unwrap(), error);
    let closed = conn.close(error.code.into(), &error.reason).await;
    assert_eq!(closed, Close::new(error.code.into(), &error.reason));
}

#[tokio::test]
async fn malformed_response_headers_report_once_and_wake_unsubmitted_request() {
    let transport = TestTransport::new(
        Some((StreamId::new(Role::Client, Dir::Bi, 0), (Io::from(&[1, 1, 0xff]), Io::default()))),
        None,
    );
    let (conn, mut errors) = observe_errors(transport);
    let (request, response) = conn.post("/").await.unwrap();
    let error = timeout(Duration::from_secs(1), errors.recv()).await.unwrap().unwrap();
    assert_eq!(error.code, H3ErrorCode::QpackDecompressionFailed);
    assert_eq!(response.head_ready().await.unwrap_err(), error);
    assert_eq!(timeout(Duration::from_secs(1), request.head_ready()).await.unwrap(), Err(error.clone()));
    assert_eq!(conn.goaway().await.unwrap_err(), error);
    let closed = conn.close(H3ErrorCode::NoError.into(), "finished").await;
    assert_eq!(closed, Close::new(error.code.into(), &error.reason));
    assert!(errors.try_recv().is_err());
}

#[tokio::test]
async fn goaway_completes_on_enqueue_and_follows_settings_on_wire() {
    let (ack, acked) = oneshot::channel();
    let (writer, mut wire) = tokio::io::duplex(128);
    let transport = TestTransport::new(None, None).control_writer(Io {
        wire: Some(writer),
        flush_acked: Some(acked),
        ..Io::default()
    });
    let connection = connection(transport.clone());
    timeout(Duration::from_secs(1), connection.goaway()).await.unwrap().unwrap();
    assert_eq!(wire.read_u8().await.unwrap(), 0);
    let frame::Control::Settings(settings) = frame::be_control(&mut wire).await.unwrap() else {
        panic!("SETTINGS must be sent first");
    };
    assert_eq!(settings.payload, Settings::default());
    let frame::Control::Goaway(goaway) = frame::be_control(&mut wire).await.unwrap() else {
        panic!("GOAWAY must follow SETTINGS without waiting for an ACK");
    };
    assert_eq!(goaway.payload.id.inner(), 1);
    ack.send(()).unwrap();
    assert!(futures::poll!(Box::pin(wire.read_u8())).is_pending());
    assert_eq!(transport.closes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn dropping_the_last_handle_keeps_the_critical_writer_until_termination() {
    let (writer, mut wire) = tokio::io::duplex(128);
    let connection =
        connection(TestTransport::new(None, None).control_writer(Io { wire: Some(writer), ..Io::default() }));
    let disconnect = connection.quic_connection().disconnect.clone();
    let qpack = connection.qpack.clone();
    assert_eq!(wire.read_u8().await.unwrap(), 0);
    assert!(matches!(frame::be_control(&mut wire).await.unwrap(), frame::Control::Settings(_)));
    drop(connection);
    tokio::task::yield_now().await;
    assert_eq!(qpack.error(), None);
    assert!(futures::poll!(Box::pin(wire.read_u8())).is_pending());
    disconnect.notify_one();
    assert_eq!(wire.read_u8().await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn short_writes_keep_queued_goaway_frames_in_order() {
    let (writer, mut wire) = tokio::io::duplex(1);
    let transport = TestTransport::new(None, None).control_writer(Io { wire: Some(writer), ..Io::default() });
    let (events, mut observed) = tokio::sync::mpsc::unbounded_channel();
    let connection = H3Connection::reusable(
        transport,
        "example.com",
        Settings::default(),
        Arc::new(|_| {}),
        Arc::new(move |frame| events.send(frame.id.inner()).unwrap()),
    )
    .unwrap();
    assert_eq!(wire.read_u8().await.unwrap(), 0);
    assert!(matches!(frame::be_control(&mut wire).await.unwrap(), frame::Control::Settings(_)));
    connection.goaway().await.unwrap();
    assert_eq!(wire.read_u8().await.unwrap(), 7);
    assert_eq!(observed.try_recv(), Ok(1));
    connection.clone().goaway().await.unwrap();
    let mut tail = [0; 5];
    wire.read_exact(&mut tail).await.unwrap();
    assert_eq!(tail, [1, 1, 7, 1, 1]);
    assert!(observed.try_recv().is_err());
}

#[tokio::test]
async fn terminal_error_reaches_goaway_waiting_for_queue_space() {
    let (writer, mut wire) = tokio::io::duplex(128);
    let (_ack, acked) = oneshot::channel();
    let connection = connection(TestTransport::new(None, None).control_writer(Io {
        wire: Some(writer),
        flush_acked: Some(acked),
        ..Io::default()
    }));
    assert_eq!(wire.read_u8().await.unwrap(), 0);
    assert!(matches!(frame::be_control(&mut wire).await.unwrap(), frame::Control::Settings(_)));
    connection.goaway().await.unwrap();
    assert!(matches!(frame::be_control(&mut wire).await.unwrap(), frame::Control::Goaway(_)));
    connection.goaway().await.unwrap();
    let mut blocked = Box::pin(connection.goaway());
    assert!(futures::poll!(&mut blocked).is_pending());
    let expected = H3ErrorCode::InternalError.connection("transport failed");
    connection.close(expected.code.into(), &expected.reason).await;
    assert_eq!(timeout(Duration::from_secs(1), blocked).await.unwrap(), Err(expected.clone()));
    assert_eq!(connection.goaway().await.unwrap_err(), expected);
}

#[tokio::test]
async fn control_write_failure_closes_quic_and_rejects_new_work() {
    for writes in [0, 1] {
        let transport = TestTransport::new(None, None).control_writer(Io::fail_after_writes(writes));
        let (connection, mut errors) = observe_errors(transport);
        if writes == 1 {
            connection.goaway().await.unwrap();
        }
        let error = timeout(Duration::from_secs(1), errors.recv()).await.unwrap().unwrap();
        assert_eq!(connection.goaway().await.unwrap_err(), error);
        assert_eq!(error.code, H3ErrorCode::ClosedCriticalStream);
        assert_eq!(connection.get("/").await.err().unwrap(), error);
        assert_eq!(connection.post("/").await.err().unwrap(), error);
        assert_eq!(connection.listen(|_, _| async { Ok(()) }).await.unwrap_err(), error);
        let closed = connection.close(H3ErrorCode::NoError.into(), "finished").await;
        assert_eq!(H3Error::from(&closed), error);
        assert_eq!(connection.qpack.error(), Some(error));
        assert!(errors.try_recv().is_err());
    }
}

#[tokio::test]
async fn critical_stream_exhaustion_and_transport_failure_preserve_the_first_error() {
    let exhausted = TestTransport::new(None, None);
    exhausted.uni_writer.lock().unwrap().take();
    let failed = TestTransport::new(None, None);
    failed.closed.set(Close::new(H3ErrorCode::InternalError.into(), "accept failed")).unwrap();
    failed.disconnect.notify_one();
    for (transport, code) in [(exhausted, H3ErrorCode::StreamCreationError), (failed, H3ErrorCode::InternalError)] {
        let (connection, mut errors) = observe_errors(transport);
        let error = timeout(Duration::from_secs(1), errors.recv()).await.unwrap().unwrap();
        assert_eq!(error.code, code);
        let closed = connection.close(H3ErrorCode::NoError.into(), "finished").await;
        assert_eq!(H3Error::from(&closed), error);
        assert!(errors.try_recv().is_err());
    }
}

#[test]
fn unknown_application_code_preserves_reason() {
    let error = H3Error::from(&Close::new(VarInt::MAX, "unknown code"));
    assert_eq!(error, H3ErrorCode::InternalError.connection("unknown code"));
}

#[tokio::test]
async fn connection_loss_before_stream_type_is_a_connection_error() {
    let error = Close::new(H3ErrorCode::IdError.into(), "closed");
    let mut reader = Io { read_error: Some(error), ..Io::default() };
    let error = frame::be_stream_type(&mut reader).await.unwrap_err();
    assert_eq!(error, H3ErrorCode::InternalError.connection("closed"));
}
