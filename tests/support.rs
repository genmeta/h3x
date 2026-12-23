use std::{
    pin::Pin,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};

use futures::task::AtomicWaker;
use h3x::{Error, ErrorCode, H3Connection, Role, Settings, Transport};
use qbase::{error::AppError, sid::Dir};
use qtransport::{CancelStream, GetStreamId, StopSending, StreamId, VarInt};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, duplex},
    sync::{Mutex, mpsc},
};

const STREAM_CAPACITY: usize = 64 * 1024;

type BiStream = (StreamId, (Stream, Stream));
type UniStream = (StreamId, Stream);

/// Minimal in-memory QUIC connection used by the request/response examples.
#[derive(Clone)]
pub struct Connection(Arc<ConnectionState>);

struct ConnectionState {
    role: Role,
    next_bi: AtomicU64,
    next_uni: AtomicU64,
    outgoing_bi: mpsc::UnboundedSender<BiStream>,
    incoming_bi: Mutex<mpsc::UnboundedReceiver<BiStream>>,
    outgoing_uni: mpsc::UnboundedSender<UniStream>,
    incoming_uni: Mutex<mpsc::UnboundedReceiver<UniStream>>,
}

#[derive(Default)]
struct DirectionFailure {
    error: StdMutex<Option<Error>>,
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl DirectionFailure {
    fn fail(&self, code: u64, reason: &'static str) {
        let error = ErrorCode::try_from(code)
            .unwrap_or(ErrorCode::InternalError)
            .stream(reason);
        let mut stored = self.error.lock().unwrap();
        if stored.is_none() {
            *stored = Some(error);
            drop(stored);
            self.reader.wake();
            self.writer.wake();
        }
    }

    fn poll_error(&self, cx: &Context<'_>, reader: bool) -> Option<std::io::Error> {
        let waker = if reader { &self.reader } else { &self.writer };
        waker.register(cx.waker());
        self.error.lock().unwrap().clone().map(std::io::Error::from)
    }
}

pub struct Stream {
    id: StreamId,
    io: DuplexStream,
    recv: Arc<DirectionFailure>,
    send: Arc<DirectionFailure>,
}

impl GetStreamId for Stream {
    fn stream_id(&self) -> StreamId {
        self.id
    }
}

impl Stream {
    fn reader(id: StreamId, io: DuplexStream, recv: Arc<DirectionFailure>) -> Self {
        Self {
            id,
            io,
            recv,
            send: Arc::default(),
        }
    }

    fn writer(id: StreamId, io: DuplexStream, send: Arc<DirectionFailure>) -> Self {
        Self {
            id,
            io,
            recv: Arc::default(),
            send,
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(error) = self.recv.poll_error(cx, true) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if let Some(error) = self.send.poll_error(cx, false) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if let Some(error) = self.send.poll_error(cx, false) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if let Some(error) = self.send.poll_error(cx, false) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl StopSending for Stream {
    fn stop(&mut self, code: VarInt) {
        self.recv.fail(code.inner(), "peer stopped the stream");
    }
}

impl CancelStream for Stream {
    fn cancel(&mut self, code: VarInt) {
        self.send.fail(code.inner(), "peer reset the stream");
    }
}

fn closed(reason: &'static str) -> qtransport::Error {
    AppError::new(ErrorCode::InternalError.into(), reason).into()
}

impl Transport for Connection {
    type StreamReader = Stream;
    type StreamWriter = Stream;

    fn role(&self) -> Role {
        self.0.role
    }

    async fn open_bi(&self) -> Result<Option<BiStream>, qtransport::Error> {
        let id = StreamId::new(
            self.role(),
            Dir::Bi,
            self.0.next_bi.fetch_add(1, Ordering::Relaxed),
        );
        let (local, peer) = bi_stream(id);
        self.0
            .outgoing_bi
            .send((id, peer))
            .map_err(|_| closed("peer stopped accepting bidirectional streams"))?;
        Ok(Some((id, local)))
    }

    async fn accept_bi(&self) -> Result<BiStream, qtransport::Error> {
        self.0
            .incoming_bi
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| closed("peer closed the bidirectional stream queue"))
    }

    async fn open_uni(&self) -> Result<Option<UniStream>, qtransport::Error> {
        let id = StreamId::new(
            self.role(),
            Dir::Uni,
            self.0.next_uni.fetch_add(1, Ordering::Relaxed),
        );
        let (writer, reader) = duplex(STREAM_CAPACITY);
        let direction = Arc::new(DirectionFailure::default());
        self.0
            .outgoing_uni
            .send((id, Stream::reader(id, reader, direction.clone())))
            .map_err(|_| closed("peer stopped accepting unidirectional streams"))?;
        Ok(Some((id, Stream::writer(id, writer, direction))))
    }

    async fn accept_uni(&self) -> Result<UniStream, qtransport::Error> {
        self.0
            .incoming_uni
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| closed("peer closed the unidirectional stream queue"))
    }

    fn close(
        &self,
        code: VarInt,
        reason: &str,
    ) -> impl Future<Output = qtransport::Error> + Send + 'static {
        std::future::ready(AppError::new(code, reason.to_owned()).into())
    }
}

/// Build the client and server halves of one in-memory HTTP/3 connection.
pub fn connection_pair() -> (H3Connection<Connection>, H3Connection<Connection>) {
    connection_pair_with_callbacks(|_| {}, |_| {})
}

pub fn connection_pair_with_callbacks(
    client_callback: impl Fn(&H3Connection<Connection>) + Send + 'static,
    server_callback: impl Fn(&H3Connection<Connection>) + Send + 'static,
) -> (H3Connection<Connection>, H3Connection<Connection>) {
    let (client_bi, server_bi) = mpsc::unbounded_channel();
    let (server_bi_reply, client_bi_reply) = mpsc::unbounded_channel();
    let (client_uni, server_uni) = mpsc::unbounded_channel();
    let (server_uni_reply, client_uni_reply) = mpsc::unbounded_channel();

    let client = Connection(Arc::new(ConnectionState {
        role: Role::Client,
        next_bi: AtomicU64::new(0),
        next_uni: AtomicU64::new(0),
        outgoing_bi: client_bi,
        incoming_bi: Mutex::new(client_bi_reply),
        outgoing_uni: client_uni,
        incoming_uni: Mutex::new(client_uni_reply),
    }));
    let server = Connection(Arc::new(ConnectionState {
        role: Role::Server,
        next_bi: AtomicU64::new(0),
        next_uni: AtomicU64::new(0),
        outgoing_bi: server_bi_reply,
        incoming_bi: Mutex::new(server_bi),
        outgoing_uni: server_uni_reply,
        incoming_uni: Mutex::new(server_uni),
    }));

    (
        H3Connection::new(client, Settings::default(), client_callback).unwrap(),
        H3Connection::new(server, Settings::default(), server_callback).unwrap(),
    )
}

fn bi_stream(id: StreamId) -> ((Stream, Stream), (Stream, Stream)) {
    let (local_writer, peer_reader) = duplex(STREAM_CAPACITY);
    let (peer_writer, local_reader) = duplex(STREAM_CAPACITY);
    let local_to_peer = Arc::new(DirectionFailure::default());
    let peer_to_local = Arc::new(DirectionFailure::default());
    (
        (
            Stream::reader(id, local_reader, peer_to_local.clone()),
            Stream::writer(id, local_writer, local_to_peer.clone()),
        ),
        (
            Stream::reader(id, peer_reader, local_to_peer),
            Stream::writer(id, peer_writer, peer_to_local),
        ),
    )
}

/// Drive listen until one validated request reaches its handler.
#[allow(dead_code)]
pub async fn incoming(
    server: &H3Connection<Connection>,
) -> (h3x::Request<h3x::Read>, h3x::Response<h3x::Write>) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    tokio::select! {
        result = server.listen(|request, response| {
            tx.send((request, response)).unwrap();
            std::future::ready(Ok(()))
        }) => panic!("listener exited: {result:?}"),
        pair = rx.recv() => pair.unwrap(),
    }
}

/// A raw peer for tests which inject wire frames that a normal sender cannot produce.
#[allow(dead_code)]
pub async fn raw_response(
    client: &H3Connection<Connection>,
    server: &H3Connection<Connection>,
) -> (Stream, h3x::Response<h3x::Read>) {
    use tokio::io::AsyncWriteExt;
    let (mut request, response) = client.get("/").await.unwrap();
    let (_, (mut reader, writer)) = server.quic_connection().accept_bi().await.unwrap();
    request.shutdown().await.unwrap();
    tokio::io::copy(&mut reader, &mut tokio::io::sink())
        .await
        .unwrap();
    (writer, response)
}
