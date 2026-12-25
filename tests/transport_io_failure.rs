use std::{
    future::pending,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use futures::task::AtomicWaker;
use h3x::{Body, H3Connection, H3Error, H3ErrorCode, ReadResponse, Role, Settings, Transport};
use http_body_util::BodyExt;
use qbase::{
    error::AppError,
    frame::ResetStreamError,
    varint::{VarInt, WriteVarInt},
};
use qtransport::{CancelStream, StopSending, StreamError, StreamId};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{mpsc, watch},
};

enum Writer {
    Critical(watch::Sender<bool>),
    Request(Arc<ReadProgress>),
}

impl Drop for Writer {
    fn drop(&mut self) {
        if let Self::Critical(dropped) = self {
            dropped.send_replace(true);
        }
    }
}

impl CancelStream for Writer {
    fn cancel(&mut self, _: VarInt) {}
}

impl AsyncWrite for Writer {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, bytes: &[u8]) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if let Self::Request(progress) = &*self {
            progress.request_finished.store(true, Ordering::SeqCst);
            progress.reader.wake();
        }
        Poll::Ready(Ok(()))
    }
}

#[derive(Clone, Copy)]
enum ResponseEnd {
    Fin,
    Pending,
    ConnectionError,
}

#[derive(Default)]
struct ReadProgress {
    request_finished: AtomicBool,
    bytes_read: AtomicUsize,
    end_polls: AtomicUsize,
    reader: AtomicWaker,
    stops: Mutex<Vec<u64>>,
}

struct Reader {
    wire: Bytes,
    end: ResponseEnd,
    failure: watch::Receiver<Option<qtransport::Error>>,
    progress: Arc<ReadProgress>,
}

impl StopSending for Reader {
    fn stop(&mut self, code: VarInt) {
        self.progress.stops.lock().unwrap().push(code.inner());
    }
}

impl AsyncRead for Reader {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        // The mock peer sends its response only after receiving the request FIN.
        self.progress.reader.register(cx.waker());
        if !self.progress.request_finished.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        if !self.wire.is_empty() {
            let count = self.wire.len().min(buf.remaining());
            buf.put_slice(&self.wire.split_to(count));
            self.progress.bytes_read.fetch_add(count, Ordering::SeqCst);
            return Poll::Ready(Ok(()));
        }

        self.progress.end_polls.fetch_add(1, Ordering::SeqCst);
        match self.end {
            ResponseEnd::Fin => Poll::Ready(Ok(())),
            ResponseEnd::ConnectionError if self.failure.borrow().is_some() => {
                let code = VarInt::try_from(H3ErrorCode::InternalError.as_u64()).unwrap();
                let error = AppError::new(code, "connection closed during stream read");
                Poll::Ready(Err(StreamError::Connection(qbase::error::Error::App(error)).into()))
            }
            ResponseEnd::Pending | ResponseEnd::ConnectionError => Poll::Pending,
        }
    }
}

#[test]
fn stream_io_preserves_quic_reset_and_connection_errors() {
    let code = VarInt::try_from(H3ErrorCode::RequestCancelled.as_u64()).unwrap();
    let reset = std::io::Error::from(StreamError::Reset(ResetStreamError::new(code, VarInt::from_u32(0))));
    let reset = H3Error::from_stream_io(reset);
    assert!(matches!(reset, H3Error::Stream(_)));
    assert_eq!(reset.code, H3ErrorCode::RequestCancelled);

    let connection = std::io::Error::from(StreamError::Connection(qbase::error::Error::App(AppError::new(
        code,
        "connection closed",
    ))));
    let connection = H3Error::from_stream_io(connection);
    assert!(matches!(connection, H3Error::Connection(_)));
    assert_eq!(connection.code, H3ErrorCode::RequestCancelled);
    assert_eq!(connection.reason, "connection closed");
}

fn connection_failure(reason: &'static str) -> qtransport::Error {
    AppError::new(H3ErrorCode::InternalError.into(), reason).into()
}

#[derive(Clone)]
struct IoFailureTransport {
    failure: watch::Sender<Option<qtransport::Error>>,
    writers: Arc<std::sync::Mutex<Vec<watch::Receiver<bool>>>>,
}

impl Transport for IoFailureTransport {
    type StreamReader = Reader;
    type StreamWriter = Writer;
    fn role(&self) -> Role {
        Role::Client
    }

    async fn open_bi(&self) -> Result<Option<(StreamId, (Reader, Writer))>, qtransport::Error> {
        pending().await
    }

    async fn accept_bi(&self) -> Result<(StreamId, (Reader, Writer)), qtransport::Error> {
        pending().await
    }

    async fn open_uni(&self) -> Result<Option<(StreamId, Writer)>, qtransport::Error> {
        let (dropped, receiver) = watch::channel(false);
        self.writers.lock().unwrap().push(receiver);
        Ok(Some((StreamId::new(self.role(), qbase::sid::Dir::Uni, 0), Writer::Critical(dropped))))
    }

    async fn accept_uni(&self) -> Result<(StreamId, Reader), qtransport::Error> {
        let mut failure = self.failure.subscribe();
        let error = failure.wait_for(Option::is_some).await.unwrap().clone().unwrap();
        Err(error)
    }

    fn close(&self, code: VarInt, reason: &str) -> impl Future<Output = qtransport::Error> + Send + 'static {
        std::future::ready(AppError::new(code, reason.to_owned()).into())
    }
}

#[derive(Clone)]
struct ResponseTransport {
    io: IoFailureTransport,
    reader: Arc<Mutex<Option<Reader>>>,
    progress: Arc<ReadProgress>,
}

impl qtransport::GetStreamId for Writer {
    fn stream_id(&self) -> StreamId {
        StreamId::new(Role::Client, qbase::sid::Dir::Bi, 0)
    }
}

impl qtransport::GetStreamId for Reader {
    fn stream_id(&self) -> StreamId {
        StreamId::new(Role::Client, qbase::sid::Dir::Bi, 0)
    }
}

impl Transport for ResponseTransport {
    type StreamReader = Reader;
    type StreamWriter = Writer;

    fn role(&self) -> Role {
        self.io.role()
    }

    async fn open_bi(&self) -> Result<Option<(StreamId, (Reader, Writer))>, qtransport::Error> {
        let reader = self.reader.lock().unwrap().take().unwrap();
        let writer = Writer::Request(self.progress.clone());
        Ok(Some((StreamId::new(self.role(), qbase::sid::Dir::Bi, 0), (reader, writer))))
    }

    async fn accept_bi(&self) -> Result<(StreamId, (Reader, Writer)), qtransport::Error> {
        self.io.accept_bi().await
    }

    async fn open_uni(&self) -> Result<Option<(StreamId, Writer)>, qtransport::Error> {
        self.io.open_uni().await
    }

    async fn accept_uni(&self) -> Result<(StreamId, Reader), qtransport::Error> {
        // QUIC termination also wakes a pending stream read.
        self.io.accept_uni().await.inspect_err(|_| self.progress.reader.wake())
    }

    fn close(&self, code: VarInt, reason: &str) -> impl Future<Output = qtransport::Error> + Send + 'static {
        self.io.close(code, reason)
    }
}

const BODY_CHUNK: usize = 8 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(1);

async fn terminate_after_first_response_chunk(payload: &[u8], end: ResponseEnd) -> (Body, H3Error, Arc<ReadProgress>) {
    // HEADERS with a QPACK static-table reference to :status: 200 (index 25).
    let mut wire = vec![0x01, 0x03, 0x00, 0x00, 0xd9];
    for chunk in payload.chunks(BODY_CHUNK) {
        wire.push(0x00); // DATA
        wire.put_varint(&VarInt::from_u32(chunk.len() as u32));
        wire.extend_from_slice(chunk);
    }
    let wire_len = wire.len();
    let (failure, failure_rx) = watch::channel(None);
    let (tx, mut errors) = mpsc::unbounded_channel();
    let progress = Arc::new(ReadProgress::default());
    let connection = H3Connection::reusable(
        ResponseTransport {
            io: IoFailureTransport { failure: failure.clone(), writers: Arc::default() },
            reader: Arc::new(Mutex::new(Some(Reader {
                wire: wire.into(),
                end,
                failure: failure_rx,
                progress: progress.clone(),
            }))),
            progress: progress.clone(),
        },
        "example.com",
        Settings::default(),
        Arc::new(move |error| tx.send(error).unwrap()),
        Arc::new(|_| {}),
    )
    .unwrap();
    let (mut writer, reader) = connection.post("/").await.unwrap();
    writer.write_all(b"request").await.unwrap();
    writer.shutdown().await.unwrap();
    let response = reader.read_response(http::Method::POST).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let mut body = response.into_body();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(&first[..], &payload[..BODY_CHUNK]);

    if !matches!(end, ResponseEnd::Fin) {
        while progress.end_polls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    }

    let expected = H3ErrorCode::InternalError.connection("connection idle timeout");
    failure.send_replace(Some(connection_failure("connection idle timeout")));
    assert_eq!(errors.recv().await.unwrap(), expected);
    assert_eq!(connection.goaway().await.unwrap_err(), expected);
    if matches!(end, ResponseEnd::Fin) {
        // Only one chunk was consumed, so the window still leaves bytes in the transport.
        let bytes_read = progress.bytes_read.load(Ordering::SeqCst);
        assert!((2 * BODY_CHUNK..wire_len).contains(&bytes_read));
    }
    (body, expected, progress)
}

#[tokio::test]
async fn transport_close_drains_response_with_local_fin_through_backpressure() {
    tokio::time::timeout(IO_TIMEOUT, async {
        let payload: Vec<_> = (0..32 * 1024).map(|i| (i % 251) as u8).collect();
        let (body, _, progress) = terminate_after_first_response_chunk(&payload, ResponseEnd::Fin).await;
        let remaining = body.collect().await.unwrap().to_bytes();
        assert_eq!(&remaining[..], &payload[BODY_CHUNK..]);
        assert_eq!(progress.end_polls.load(Ordering::SeqCst), 1);
        assert!(progress.stops.lock().unwrap().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn transport_close_fails_response_when_reader_stays_pending() {
    tokio::time::timeout(IO_TIMEOUT, async {
        let payload = vec![b'x'; BODY_CHUNK];
        let (mut body, expected, progress) = terminate_after_first_response_chunk(&payload, ResponseEnd::Pending).await;
        let error = body.frame().await.unwrap().unwrap_err();
        assert_eq!(error.downcast_ref::<H3Error>(), Some(&expected));
        assert_eq!(progress.end_polls.load(Ordering::SeqCst), 2);
        assert_eq!(*progress.stops.lock().unwrap(), [expected.code.as_u64()]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn transport_close_propagates_connection_io_error_from_response_reader() {
    tokio::time::timeout(IO_TIMEOUT, async {
        let payload = vec![b'x'; BODY_CHUNK];
        let (mut body, expected, progress) =
            terminate_after_first_response_chunk(&payload, ResponseEnd::ConnectionError).await;
        let error = body.frame().await.unwrap().unwrap_err();
        assert_eq!(error.downcast_ref::<H3Error>(), Some(&expected));
        assert_eq!(progress.end_polls.load(Ordering::SeqCst), 2);
        assert!(progress.stops.lock().unwrap().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn accept_error_fails_later_goaway_and_releases_idle_critical_writers() {
    let (failure, _) = watch::channel(None);
    let writers = Arc::new(std::sync::Mutex::new(Vec::new()));
    let connection = H3Connection::new(
        IoFailureTransport { failure: failure.clone(), writers: writers.clone() },
        "example.com",
        Settings::default(),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while writers.lock().unwrap().len() < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let goaway = connection.clone().goaway();
    let expected = H3ErrorCode::InternalError.connection("accept observed connection failure");
    failure.send_replace(Some(connection_failure("accept observed connection failure")));
    let receivers = std::mem::take(&mut *writers.lock().unwrap());
    for mut receiver in receivers {
        tokio::time::timeout(Duration::from_secs(1), receiver.wait_for(|dropped| *dropped)).await.unwrap().unwrap();
    }
    assert_eq!(tokio::time::timeout(Duration::from_secs(1), goaway).await.unwrap(), Err(expected));
}
