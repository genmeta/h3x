mod messages;

use std::{
    collections::VecDeque,
    future::pending,
    io,
    pin::{Pin, pin},
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use bytes::Bytes;
use futures::{FutureExt, task::AtomicWaker};
use qbase::{
    role::{Client, Server},
    sid::{Dir, StreamId},
    varint::VarInt,
};
use qtransport::{CancelStream, GetStreamId, StopSending};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{
    ArcQpack, H3Error, H3ErrorCode, Role, Settings, Transport,
    qpack::{Field, codec::instruction::DecoderInstruction},
    stream::{ArcH3ReadStream, ArcH3Streams, ArcH3WriteStream, reader::NextFrame},
    unit::borrow_field,
};

#[derive(Default)]
struct Io {
    bytes: Mutex<Vec<u8>>,
    stopped: Mutex<Vec<u64>>,
    blocked: bool,
    waker: AtomicWaker,
}

#[derive(Clone)]
struct Half(Arc<Io>, StreamId);

impl GetStreamId for Half {
    fn stream_id(&self) -> StreamId {
        self.1
    }
}

impl Half {
    fn pending(id: u64) -> Self {
        Self(
            Arc::new(Io {
                blocked: true,
                ..Io::default()
            }),
            sid(id),
        )
    }

    fn terminate(&self, code: VarInt) {
        self.0.stopped.lock().unwrap().push(code.inner());
        self.0.waker.wake();
    }

    fn codes(&self) -> Vec<u64> {
        self.0.stopped.lock().unwrap().clone()
    }

    fn poll<R>(
        &self,
        cx: &Context<'_>,
        operation: impl FnOnce(&mut Vec<u8>) -> R,
    ) -> Poll<io::Result<R>> {
        self.0.waker.register(cx.waker());
        if let Some(&code) = self.0.stopped.lock().unwrap().first() {
            return Poll::Ready(Err(H3ErrorCode::try_from(code)
                .unwrap()
                .stream("transport stopped")
                .into()));
        }
        if self.0.blocked {
            return Poll::Pending;
        }
        Poll::Ready(Ok(operation(&mut self.0.bytes.lock().unwrap())))
    }
}

impl AsyncRead for Half {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll(cx, |bytes| {
            let count = buf.remaining().min(bytes.len());
            buf.put_slice(&bytes[..count]);
            bytes.drain(..count);
        })
    }
}

impl AsyncWrite for Half {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll(cx, |bytes| {
            bytes.extend_from_slice(buf);
            buf.len()
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(cx, |_| ())
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(cx, |_| ())
    }
}

impl StopSending for Half {
    fn stop(&mut self, code: VarInt) {
        self.terminate(code)
    }
}

impl CancelStream for Half {
    fn cancel(&mut self, code: VarInt) {
        self.terminate(code)
    }
}

type Pair = (StreamId, (Half, Half));
#[derive(Clone)]
struct Quic {
    role: Role,
    pairs: Arc<Mutex<VecDeque<Pair>>>,
    available: Arc<tokio::sync::Notify>,
}

impl Quic {
    fn new(role: Role) -> Self {
        Self {
            role,
            pairs: Arc::default(),
            available: Arc::default(),
        }
    }

    fn push(&self, read: Half, write: Half) {
        assert_eq!(read.1, write.1);
        self.pairs
            .lock()
            .unwrap()
            .push_back((read.1, (read, write)));
        self.available.notify_one();
    }

    fn queue(&self, id: u64) -> (Half, Half) {
        let read = Half(Arc::default(), sid(id));
        let write = Half(Arc::default(), sid(id));
        self.push(read.clone(), write.clone());
        (read, write)
    }
}

impl Transport for Quic {
    type StreamReader = Half;
    type StreamWriter = Half;

    fn role(&self) -> Role {
        self.role
    }
    async fn open_bi(&self) -> Result<Option<Pair>, qtransport::Error> {
        self.accept_bi().await.map(Some)
    }
    async fn accept_bi(&self) -> Result<Pair, qtransport::Error> {
        loop {
            if let Some(pair) = self.pairs.lock().unwrap().pop_front() {
                return Ok(pair);
            }
            self.available.notified().await;
        }
    }
    async fn open_uni(&self) -> Result<Option<(StreamId, Half)>, qtransport::Error> {
        pending().await
    }
    async fn accept_uni(&self) -> Result<(StreamId, Half), qtransport::Error> {
        pending().await
    }
    fn close(
        &self,
        _: VarInt,
        _: &str,
    ) -> impl Future<Output = qtransport::Error> + Send + 'static {
        pending()
    }
}

fn sid(id: u64) -> StreamId {
    StreamId::from(VarInt::try_from(id).unwrap())
}

fn qpack() -> ArcQpack {
    ArcQpack::new(&Settings::new(65536u32.into(), 128u32.into(), 1u32.into())).unwrap()
}

fn feedback(qpack: &ArcQpack) -> Vec<DecoderInstruction> {
    qpack
        .with_state(|state| Ok(state.decoder.take_feedback().0))
        .unwrap()
}

type Active = ArcH3Streams<Quic, Client>;
type Passive = ArcH3Streams<Quic, Server>;

#[tokio::test]
async fn passive_goaway_remembers_completed_requests_and_keeps_reverse_requests_open() {
    for role in [Role::Client, Role::Server] {
        let io = Quic::new(role);
        let qpack = qpack();
        let client = Active::new(io.clone(), qpack.clone());
        let server = Passive::new(io.clone(), qpack.clone());
        let first = StreamId::new(!role, Dir::Bi, 0);
        let n = u64::from(first);
        let (read, write) = io.queue(n + 4);
        let (id, (mut w, mut r)) = server.accept_bi().await.unwrap();
        assert_eq!(id, sid(n + 4));
        w.shutdown().await.unwrap();
        assert_eq!(r.read(&mut [0]).await.unwrap(), 0);
        server.remove_write(id).unwrap();
        server.remove_read(id).unwrap();
        drop((w, r));
        assert!(read.codes().is_empty() && write.codes().is_empty());
        assert_eq!(Arc::strong_count(&read.0), 1);
        assert_eq!(Arc::strong_count(&write.0), 1);
        assert_eq!(server.goaway(&|_| {}).unwrap(), sid(n + 8));
        assert_eq!(server.clone().goaway(&|_| {}).unwrap(), sid(n + 8));

        let (late_read, late_write) = io.queue(n + 8);
        io.queue(n);
        let (id, (mut w, mut r)) = server.accept_bi().await.unwrap();
        assert_eq!(id, first);
        assert_eq!(late_read.codes(), [H3ErrorCode::RequestRejected.as_u64()]);
        assert_eq!(late_write.codes(), late_read.codes());
        assert_eq!(
            feedback(&qpack),
            [DecoderInstruction::StreamCancellation(n + 8)]
        );
        io.queue(role as u64);
        let (_, (mut reverse, _response)) = client.open_bi().await.unwrap();
        reverse.write_all(b"request").await.unwrap();
        w.write_all(b"response").await.unwrap();
        assert_eq!(r.read(&mut [0]).await.unwrap(), 0);
    }
}

#[tokio::test]
async fn passive_goaway_covers_either_remaining_half() {
    for read_finished in [true, false] {
        let io = Quic::new(Role::Server);
        io.queue(4);
        let server = Passive::new(io, qpack());
        let (id, _) = server.accept_bi().await.unwrap();
        if read_finished {
            server.remove_read(id).unwrap();
        } else {
            server.remove_write(id).unwrap();
        }
        assert_eq!(server.goaway(&|_| {}).unwrap(), sid(8));
    }
}

#[tokio::test]
async fn pending_accept_filters_late_streams_and_pending_open_rechecks_goaway() {
    let io = Quic::new(Role::Server);
    let qpack = qpack();
    let server = Passive::new(io.clone(), qpack.clone());
    {
        let mut accept = pin!(server.accept_bi());
        assert!(futures::poll!(&mut accept).is_pending());
        assert_eq!(server.goaway(&|_| {}).unwrap(), sid(0));
        for id in [0, 4] {
            let (read, write) = io.queue(id);
            assert!(futures::poll!(&mut accept).is_pending());
            assert_eq!(read.codes(), [H3ErrorCode::RequestRejected.as_u64()]);
            assert_eq!(read.codes(), write.codes());
        }
    }

    let client = Active::new(io.clone(), qpack);
    let mut open = pin!(client.open_bi());
    assert!(futures::poll!(&mut open).is_pending());
    client.on_goaway(sid(9)).unwrap();
    let (read, write) = io.queue(1);
    assert_eq!(open.await.err().unwrap().code, H3ErrorCode::RequestRejected);
    assert_eq!(read.codes(), [H3ErrorCode::RequestRejected.as_u64()]);
    assert_eq!(read.codes(), write.codes());
    let result = client.open_bi().now_or_never().unwrap();
    assert_eq!(result.err().unwrap().code, H3ErrorCode::RequestRejected);
}

#[tokio::test]
async fn goaway_wakes_native_io_once_and_only_rejects_at_or_above_the_boundary() {
    for op in 0..3 {
        let io = Quic::new(Role::Client);
        let qpack = qpack();
        let client = Active::new(io.clone(), qpack.clone());
        io.queue(0);
        let (_, (mut kept, _read)) = client.open_bi().await.unwrap();
        let (read, write) = (Half::pending(4), Half::pending(4));
        io.push(read.clone(), write.clone());
        let (_, (mut w, mut r)) = client.open_bi().await.unwrap();
        let reader = tokio::spawn(async move { r.read(&mut [0]).await.unwrap_err() });
        let writer = tokio::spawn(async move {
            match op {
                0 => w.write(b"x").await.unwrap_err(),
                1 => w.flush().await.unwrap_err(),
                _ => w.shutdown().await.unwrap_err(),
            }
        });
        tokio::task::yield_now().await;
        client.on_goaway(sid(4)).unwrap();
        client.on_goaway(sid(4)).unwrap();
        for task in [reader, writer] {
            let err = tokio::time::timeout(std::time::Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                H3Error::from_stream_io(err).code,
                H3ErrorCode::RequestRejected
            );
        }
        assert_eq!(read.codes(), [H3ErrorCode::RequestRejected.as_u64()]);
        assert_eq!(write.codes(), read.codes());
        assert_eq!(
            feedback(&qpack),
            [DecoderInstruction::StreamCancellation(4)]
        );
        kept.write_all(b"still open").await.unwrap();
        client.on_goaway(sid(0)).unwrap();
        assert_eq!(
            H3Error::from_stream_io(kept.flush().await.unwrap_err()).code,
            H3ErrorCode::RequestRejected
        );
    }
}

#[tokio::test]
async fn explicit_removal_is_independent_for_each_half() {
    let io = Quic::new(Role::Client);
    let (read, write) = io.queue(0);
    let client = Active::new(io, qpack());
    let (id, (mut w, mut r)) = client.open_bi().await.unwrap();
    CancelStream::cancel(&mut w, H3ErrorCode::NoError.into());
    assert!(client.remove_write(id).is_some());
    assert!(client.remove_write(id).is_none());
    assert_eq!(r.read(&mut [0]).await.unwrap(), 0);
    client.on_goaway(sid(0)).unwrap();
    StopSending::stop(&mut r, H3ErrorCode::NoError.into());
    assert_eq!(write.codes(), [H3ErrorCode::NoError.as_u64()]);
    assert_eq!(read.codes(), [H3ErrorCode::RequestRejected.as_u64()]);
    assert!(client.remove_read(id).is_none());
}

#[tokio::test]
async fn cancellation_through_clones_reaches_only_the_target_half() {
    let io = Quic::new(Role::Client);
    let (read, write) = io.queue(0);
    let client = Active::new(io, qpack());
    let (_, (mut w, mut r)) = client.open_bi().await.unwrap();

    r.clone().stop(H3ErrorCode::RequestCancelled.into());
    assert_eq!(read.codes(), [H3ErrorCode::RequestCancelled.as_u64()]);
    assert!(write.codes().is_empty());
    let error = r.read_u8().await.unwrap_err();
    assert_eq!(
        H3Error::from_stream_io(error).code,
        H3ErrorCode::RequestCancelled
    );

    w.clone().cancel(H3ErrorCode::NoError.into());
    assert_eq!(write.codes(), [H3ErrorCode::NoError.as_u64()]);
    let error = w.write(b"x").await.unwrap_err();
    assert_eq!(H3Error::from_stream_io(error).code, H3ErrorCode::NoError);
}

fn field(name: &'static [u8], value: &[u8]) -> Field {
    Field {
        name: Bytes::from_static(name),
        value: Bytes::copy_from_slice(value),
        never_index: false,
    }
}

async fn write_headers(stream: &mut ArcH3WriteStream<Quic>, qpack: &ArcQpack, fields: &[Field]) {
    let headers = stream.encode_headers(qpack, || fields.iter().map(borrow_field)).unwrap();
    stream.write_header_frame(headers).await.unwrap();
}

#[tokio::test]
async fn qpack_acknowledges_the_writers_full_stream_id() {
    let io = Quic::new(Role::Server);
    io.queue(9);
    let qpack = qpack();
    qpack
        .with_state(|state| {
            state.encoder.on_instruction(|_| Ok(()));
            Ok(())
        })
        .unwrap();
    let (settings, max_fields) = crate::qpack::limits(&Settings::default());
    qpack.configure(settings, max_fields).unwrap();
    let client = Active::new(io, qpack.clone());
    let (_, (mut writer, _)) = client.open_bi().await.unwrap();
    write_headers(&mut writer, &qpack, &[field(b"x-test", b"value")]).await;
    qpack
        .with_state(|state| {
            state.encoder.record_insert_written();
            state
                .encoder
                .on_decoder_instruction(DecoderInstruction::SectionAcknowledgment(9))
        })
        .unwrap();
}

#[tokio::test]
async fn qpack_fields_data_and_trailers_round_trip_in_both_directions() {
    let a = Quic::new(Role::Client);
    let b = Quic::new(Role::Server);
    let qa = qpack();
    let qb = qpack();
    let (ar, aw) = a.queue(8);
    b.push(aw, ar);
    let client = Active::new(a, qa.clone());
    let server = Passive::new(b, qb.clone());
    let (id, (mut send, mut response)): (
        StreamId,
        (ArcH3WriteStream<Quic>, ArcH3ReadStream<Quic>),
    ) = client.open_bi().await.unwrap();
    let (peer_id, (mut reply, mut recv)) = server.accept_bi().await.unwrap();
    assert_eq!(id, peer_id);
    let head = [field(b":method", b"GET"), field(b"x-test", b"value")];
    let tail = [field(b"x-trailer", b"ok")];
    let data = vec![0x42; crate::frame::MAX_BUFFERED_FRAME_PAYLOAD + 1];
    send.write_all(&[0x21, 2, 0xaa, 0xbb]).await.unwrap();
    write_headers(&mut send, &qa, &head).await;
    send.write_data_frame(&data).await.unwrap();
    write_headers(&mut send, &qa, &tail).await;
    send.shutdown().await.unwrap();
    assert_eq!(
        recv.read_header_frame(&qb, |fields| Ok(fields.eq(head.iter().cloned()))).await.unwrap(),
        Some(true)
    );
    assert_eq!(
        recv.read_next_frame(&qb).await.unwrap(),
        Some(NextFrame::Data(data.len()))
    );
    let mut payload = vec![0; data.len()];
    recv.read_exact(&mut payload).await.unwrap();
    assert_eq!(payload, data);
    let Some(NextFrame::Trailer(trailers)) = recv.read_next_frame(&qb).await.unwrap() else {
        panic!("expected trailers");
    };
    assert_eq!(trailers.len(), 1);
    assert_eq!(trailers["x-trailer"], "ok");
    assert_eq!(recv.read_next_frame(&qb).await.unwrap(), None);
    let status = [field(b":status", b"200")];
    write_headers(&mut reply, &qb, &status).await;
    reply.write_trailer_frame(&qb, &crate::Trailers::default()).await.unwrap();
    reply.shutdown().await.unwrap();
    assert_eq!(
        response.read_header_frame(&qa, |fields| Ok(fields.eq(status.iter().cloned()))).await.unwrap(),
        Some(true)
    );
    assert_eq!(response.read_next_frame(&qa).await.unwrap(), None);
    drop((send, response, reply, recv));
    assert!(feedback(&qa).is_empty() && feedback(&qb).is_empty());
}

#[tokio::test]
async fn blocked_decode_releases_its_budget_on_drop_or_goaway() {
    for cancel_future_first in [false, true] {
        let io = Quic::new(Role::Client);
        let qpack = qpack();
        let (read, _) = io.queue(8);
        let client = Active::new(io, qpack.clone());
        // A HEADERS frame referencing the first not-yet-received dynamic insertion.
        read.0.bytes.lock().unwrap().extend([1, 3, 2, 0, 0x80]);
        let (id, (w, mut r)) = client.open_bi().await.unwrap();
        {
            let mut decoding = pin!(r.read_header_frame(&qpack, |_| Ok(())));
            assert!(futures::poll!(&mut decoding).is_pending());
            if !cancel_future_first {
                client.on_goaway(sid(0)).unwrap();
                assert_eq!(
                    decoding.await.unwrap_err().code,
                    H3ErrorCode::RequestRejected
                );
            }
        }
        if cancel_future_first {
            client.remove_read(id).unwrap();
        }
        drop((r, w));
        assert_eq!(
            feedback(&qpack),
            [DecoderInstruction::StreamCancellation(8)]
        );
        let next = qpack.decode(4, Bytes::from_static(&[2, 0, 0x80]), |_| Ok(()));
        assert!(
            next.now_or_never().is_none(),
            "blocked-stream slot must have been returned"
        );
    }
}

#[tokio::test]
async fn close_preserves_the_first_error_and_local_fin() {
    let io = Quic::new(Role::Client);
    let (read, _) = io.queue(0);
    let client = Active::new(io, qpack());
    read.0.bytes.lock().unwrap().push(42);
    let (_, (_w, mut r)) = client.open_bi().await.unwrap();
    let error = H3ErrorCode::InternalError.connection("transport failed");
    client.close(error.clone());
    client.close(H3ErrorCode::NoError.connection("later"));
    assert_eq!(client.open_bi().await.err().unwrap(), error);
    assert_eq!(r.read_u8().await.unwrap(), 42);
    assert_eq!(r.read(&mut [0]).await.unwrap(), 0);
}
