mod codec {
    mod field;
    mod instruction;
    mod integer;
    mod string_literal;
}
mod decoder;
mod encoder;
mod feedback;
mod table;

use std::{
    io,
    pin::Pin,
    result::Result,
    sync::{
        Arc, Mutex, TryLockError,
        atomic::{AtomicUsize, Ordering},
        mpsc as std_mpsc,
    },
    task::{Context, Poll},
    thread,
};

use bytes::Bytes;
use qbase::{error::AppError, sid::Dir};
use qtransport::{CancelStream, StopSending, StreamId, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    ArcQpack, H3Error, H3ErrorCode, Transport,
    frame::StreamType,
    qpack::{
        Field, Qpack, Settings,
        codec::{
            field::{FieldLine, FieldSectionPrefix, WriteField},
            instruction::{DecoderInstruction, EncoderInstruction, WriteInstruction},
        },
        instruction_send_error, limits, should_never_index,
    },
    unit::borrow_fields,
};

#[derive(Default)]
pub(crate) struct TestIo;

struct FailingWriter;

struct FeedbackInterleavingWriter {
    writes: usize,
    insertion_visible: Option<std_mpsc::Sender<()>>,
    feedback_saw_lock: std_mpsc::Receiver<bool>,
}

impl AsyncWrite for FailingWriter {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::other("write failed")))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other("flush failed")))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other("shutdown failed")))
    }
}

impl AsyncWrite for FeedbackInterleavingWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writes += 1;
        if self.writes == 3 {
            self.insertion_visible.take().unwrap().send(()).unwrap();
            assert!(
                self.feedback_saw_lock.recv().unwrap(),
                "QPACK feedback could acquire the state lock before the insertion was recorded"
            );
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for TestIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TestIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl StopSending for TestIo {
    fn stop(&mut self, _: VarInt) {}
}

impl CancelStream for TestIo {
    fn cancel(&mut self, _: VarInt) {}
}

#[derive(Clone)]
pub(crate) struct TestTransport {
    mode: u8,
    closes: Arc<AtomicUsize>,
}

impl TestTransport {
    pub(crate) fn new(mode: u8) -> Self {
        Self {
            mode,
            closes: Arc::default(),
        }
    }
}

impl crate::Transport for TestTransport {
    type StreamReader = TestIo;
    type StreamWriter = TestIo;

    fn role(&self) -> crate::Role {
        crate::Role::Client
    }

    async fn open_bi(&self) -> Result<Option<(StreamId, (TestIo, TestIo))>, qtransport::Error> {
        Ok(None)
    }

    async fn accept_bi(&self) -> Result<(StreamId, (TestIo, TestIo)), qtransport::Error> {
        Err(AppError::new(H3ErrorCode::InternalError.into(), "unused").into())
    }

    async fn open_uni(&self) -> Result<Option<(StreamId, TestIo)>, qtransport::Error> {
        match self.mode {
            0 => Ok(None),
            1 => Ok(Some((StreamId::new(self.role(), Dir::Uni, 0), TestIo))),
            _ => Err(AppError::new(H3ErrorCode::InternalError.into(), "open failed").into()),
        }
    }

    async fn accept_uni(&self) -> Result<(StreamId, TestIo), qtransport::Error> {
        Err(AppError::new(H3ErrorCode::InternalError.into(), "unused").into())
    }

    fn close(
        &self,
        code: VarInt,
        reason: &str,
    ) -> impl Future<Output = qtransport::Error> + Send + 'static {
        self.closes.fetch_add(1, Ordering::SeqCst);
        std::future::ready(AppError::new(code, reason.to_owned()).into())
    }
}

fn field(name: &'static [u8], value: &'static [u8], never_index: bool) -> Field {
    Field {
        name: Bytes::from_static(name),
        value: Bytes::from_static(value),
        never_index,
    }
}

#[test]
fn extracts_qpack_limits_and_classifies_sensitive_fields() {
    let settings = crate::Settings::new(1234u32.into(), 5678u32.into(), 9u32.into());
    assert_eq!(
        limits(&settings),
        (
            Settings {
                max_table_capacity: 5678,
                blocked_streams: 9,
            },
            1234
        )
    );
    for name in [
        b"authorization".as_slice(),
        b"proxy-authorization",
        b"cookie",
        b"set-cookie",
    ] {
        assert!(should_never_index(name));
    }
    assert!(!should_never_index(b"content-type"));
}

#[tokio::test]
async fn static_and_literal_fields_round_trip_without_dynamic_state() {
    let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
    let mut fields = [
        field(b":method", b"GET", false),
        field(b":path", b"/custom", false),
        field(b"authorization", b"secret", false),
        field(b"x-test", b"value", false),
    ];

    let encoded = qpack.encode(0, borrow_fields(&fields)).unwrap();
    fields[2].never_index = true;
    assert!(qpack.decode(0, encoded, |decoded| Ok(decoded.eq(fields.iter().cloned()))).await.unwrap());
}

#[tokio::test]
async fn early_http_error_still_checks_the_remaining_fields_before_ack() {
    use crate::core::request::Request;

    let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
    qpack.recv_encoder_instruction(EncoderInstruction::SetDynamicTableCapacity(128)).unwrap();
    qpack.recv_encoder_instruction(EncoderInstruction::InsertWithLiteralName {
        name: Bytes::from_static(b"x-test"),
        value: Bytes::from_static(b"ok"),
    }).unwrap();

    // Two :method fields, a dynamic reference, then a truncated static index.
    let wire = Bytes::from_static(&[2, 0, 0xd1, 0xd1, 0x80, 0xff]);
    let error = qpack.decode(0, wire.clone(), Request::parse_head).await.unwrap_err();
    assert_eq!(error.code, H3ErrorCode::QpackDecompressionFailed);
    assert!(error.is_connection());

    // Without the truncated index the compression is valid, so only this stream gets an ACK.
    let error = qpack.decode(4, wire.slice(..5), Request::parse_head).await.unwrap_err();
    assert_eq!(error.code, H3ErrorCode::MessageError);
    assert!(!error.is_connection());
    assert_eq!(
        qpack.with_state(|state| Ok(state.decoder.take_feedback().0)).unwrap(),
        [DecoderInstruction::InsertCountIncrement(1), DecoderInstruction::SectionAcknowledgment(4)]
    );
}

#[tokio::test]
async fn connection_failure_is_sticky_and_wakes_blocked_decoding() {
    let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
    let mut waiting = Box::pin(qpack.decode(0, Bytes::from_static(&[2, 0, 0x80]), |_| Ok(())));
    assert!(futures::poll!(&mut waiting).is_pending());

    let first = H3ErrorCode::QpackDecompressionFailed.connection("first");
    let second = H3ErrorCode::InternalError.connection("second");
    assert!(qpack.on_conn_error(first.clone()));
    assert!(!qpack.on_conn_error(second));
    assert_eq!(qpack.error(), Some(first.clone()));
    assert_eq!(waiting.await.unwrap_err(), first);
    assert_eq!(qpack.encode(4, || []).unwrap_err(), first);
}

#[test]
fn instruction_queue_errors_map_to_connection_errors() {
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    sender.try_send(1).unwrap();
    assert_eq!(
        instruction_send_error(sender.try_send(2).unwrap_err()).code,
        H3ErrorCode::ExcessiveLoad
    );
    drop(receiver);
    assert_eq!(
        instruction_send_error(sender.try_send(3).unwrap_err()).code,
        H3ErrorCode::ClosedCriticalStream
    );
}

#[test]
fn caller_selects_error_scope_independently_of_the_code() {
    let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
    let stream_error = H3ErrorCode::InternalError.stream("stream");
    let stream_error = qpack.on_stream_error(0, stream_error.clone());
    assert!(matches!(stream_error, H3Error::Stream(_)));
    assert!(qpack.error().is_none());

    let connection_error = H3ErrorCode::InternalError.connection("connection");
    assert!(qpack.on_conn_error(connection_error.clone()));
    assert_eq!(qpack.error(), Some(connection_error));
}

#[tokio::test(start_paused = true)]
async fn idle_decoder_writer_resumes_for_each_kind_of_feedback_and_close() {
    use tokio::io::AsyncReadExt;

    use crate::qpack::codec::instruction::be_decoder_instruction;

    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
        let (mut writer, mut reader) = tokio::io::duplex(128);
        let writing = {
            let qpack = qpack.clone();
            tokio::spawn(async move { qpack.write_decoder(&mut writer).await })
        };
        assert_eq!(
            reader.read_u8().await.unwrap(),
            StreamType::QpackDecoder as u8
        );

        qpack
            .recv_encoder_instruction(EncoderInstruction::SetDynamicTableCapacity(128))
            .unwrap();
        qpack
            .recv_encoder_instruction(EncoderInstruction::InsertWithLiteralName {
                name: Bytes::from_static(b"x"),
                value: Bytes::from_static(b"value"),
            })
            .unwrap();
        assert_eq!(
            be_decoder_instruction(&mut reader).await.unwrap(),
            DecoderInstruction::InsertCountIncrement(1)
        );

        tokio::task::yield_now().await;
        qpack
            .decode(0, Bytes::from_static(&[2, 0, 0x80]), |_| Ok(()))
            .await
            .unwrap();
        assert_eq!(
            be_decoder_instruction(&mut reader).await.unwrap(),
            DecoderInstruction::SectionAcknowledgment(0)
        );

        tokio::task::yield_now().await;
        qpack.cancel_decode(vec![4]).unwrap();
        assert_eq!(
            be_decoder_instruction(&mut reader).await.unwrap(),
            DecoderInstruction::StreamCancellation(4)
        );

        tokio::task::yield_now().await;
        let mut blocked = Box::pin(qpack.decode(8, Bytes::from_static(&[3, 0, 0x80]), |_| Ok(())));
        assert!(futures::poll!(&mut blocked).is_pending());
        drop(blocked);
        assert_eq!(
            be_decoder_instruction(&mut reader).await.unwrap(),
            DecoderInstruction::StreamCancellation(8)
        );

        tokio::task::yield_now().await;
        let error = H3ErrorCode::NoError.connection("finished");
        qpack.on_conn_error(error.clone());
        assert_eq!(writing.await.unwrap().unwrap_err(), error);
    })
    .await
    .expect("idle decoder writer was not woken");
}

#[tokio::test]
async fn instruction_writers_process_batches_and_report_critical_close() {
    let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
    let (encoder_tx, encoder_rx) = tokio::sync::mpsc::channel(2);
    encoder_tx
        .send(vec![
            EncoderInstruction::SetDynamicTableCapacity(0),
            EncoderInstruction::InsertWithLiteralName {
                name: Bytes::from_static(b"x"),
                value: Bytes::from_static(b"y"),
            },
        ])
        .await
        .unwrap();
    drop(encoder_tx);
    assert_eq!(
        qpack
            .write_encoder(encoder_rx, &mut tokio::io::sink())
            .await
            .unwrap_err()
            .code,
        H3ErrorCode::ClosedCriticalStream
    );

    let (mut writer, mut reader) = tokio::io::duplex(128);
    qpack.cancel_decode(vec![4]).unwrap();
    let writing = {
        let qpack = qpack.clone();
        tokio::spawn(async move { qpack.write_decoder(&mut writer).await })
    };
    let mut wire = [0; 2];
    tokio::io::AsyncReadExt::read_exact(&mut reader, &mut wire)
        .await
        .unwrap();
    assert_eq!(wire, [StreamType::QpackDecoder as u8, 0x44]);
    let failed = H3ErrorCode::InternalError.connection("already failed");
    qpack.on_conn_error(failed.clone());
    assert_eq!(writing.await.unwrap().unwrap_err(), failed);
    let (_, encoder_rx) = tokio::sync::mpsc::channel(1);
    assert_eq!(
        qpack
            .write_encoder(encoder_rx, &mut tokio::io::sink())
            .await
            .unwrap_err(),
        failed
    );
}

#[tokio::test]
async fn insertion_write_and_completion_are_ordered_before_decoder_feedback() {
    let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
    let queued = Arc::new(Mutex::new(Vec::new()));
    let captured = queued.clone();
    qpack
        .with_state(|state| {
            state.encoder.on_instruction(move |batch| {
                captured.lock().unwrap().push(batch);
                Ok(())
            });
            Ok(())
        })
        .unwrap();
    qpack
        .configure(
            Settings {
                max_table_capacity: 128,
                blocked_streams: 1,
            },
            4096,
        )
        .unwrap();
    qpack
        .encode(0, borrow_fields(&[field(b"x-interleaved", b"value", false)]))
        .unwrap();

    let (instruction_tx, instruction_rx) = tokio::sync::mpsc::channel(2);
    let batches = std::mem::take(&mut *queued.lock().unwrap());
    assert_eq!(batches.len(), 2);
    for batch in batches {
        instruction_tx.send(batch).await.unwrap();
    }
    drop(instruction_tx);

    let (visible_tx, visible_rx) = std_mpsc::channel();
    let (lock_tx, lock_rx) = std_mpsc::channel();
    let feedback_qpack = qpack.clone();
    let feedback = thread::spawn(move || {
        visible_rx.recv().unwrap();
        let apply = |state: &mut Qpack| {
            state
                .encoder
                .on_decoder_instruction(DecoderInstruction::InsertCountIncrement(1))?;
            state
                .encoder
                .on_decoder_instruction(DecoderInstruction::SectionAcknowledgment(0))
        };
        match feedback_qpack.try_lock() {
            Ok(mut shared) => {
                lock_tx.send(false).unwrap();
                apply(shared.as_mut().unwrap())
            }
            Err(TryLockError::WouldBlock) => {
                lock_tx.send(true).unwrap();
                feedback_qpack.with_state(apply)
            }
            Err(TryLockError::Poisoned(_)) => panic!("QPACK state lock was poisoned"),
        }
    });
    let mut writer = FeedbackInterleavingWriter {
        writes: 0,
        insertion_visible: Some(visible_tx),
        feedback_saw_lock: lock_rx,
    };

    assert_eq!(
        qpack
            .write_encoder(instruction_rx, &mut writer)
            .await
            .unwrap_err()
            .code,
        H3ErrorCode::ClosedCriticalStream
    );
    feedback.join().unwrap().unwrap();
}

#[tokio::test]
async fn instruction_receivers_apply_valid_input_then_map_eof() {
    let settings = crate::Settings::new(4096u32.into(), 128u32.into(), 1u32.into());
    let qpack = ArcQpack::new(&settings).unwrap();
    let mut encoder_wire = Vec::new();
    encoder_wire
        .put_encoder_instruction(&EncoderInstruction::SetDynamicTableCapacity(128))
        .unwrap();
    encoder_wire
        .put_encoder_instruction(&EncoderInstruction::InsertWithLiteralName {
            name: Bytes::from_static(b"x-received"),
            value: Bytes::from_static(b"yes"),
        })
        .unwrap();
    assert_eq!(
        crate::control::Control::recv_and_deliver_encoder_stream(
            &mut encoder_wire.as_slice(),
            &qpack
        )
        .await
        .unwrap_err()
        .code,
        H3ErrorCode::ClosedCriticalStream
    );
    assert!(matches!(
        qpack
            .with_state(|state| Ok(state.decoder.take_feedback().0))
            .unwrap()
            .as_slice(),
        [DecoderInstruction::InsertCountIncrement(1)]
    ));

    let mut decoder_wire = Vec::new();
    decoder_wire
        .put_decoder_instruction(&DecoderInstruction::StreamCancellation(7))
        .unwrap();
    assert_eq!(
        crate::control::Control::recv_and_deliver_decoder_stream(
            &mut decoder_wire.as_slice(),
            &qpack
        )
        .await
        .unwrap_err()
        .code,
        H3ErrorCode::ClosedCriticalStream
    );
}

#[tokio::test]
async fn malformed_field_section_returns_a_connection_error() {
    let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
    let error = qpack
        .decode(0, Bytes::from_static(&[0xff]), |_| Ok(()))
        .await
        .unwrap_err();
    assert_eq!(error.code, H3ErrorCode::QpackDecompressionFailed);
    assert!(error.is_connection());
    assert!(qpack.error().is_none());
}

#[tokio::test]
async fn qpack_stream_sync_returns_failures_to_the_connection() {
    let smoke = TestTransport::new(0);
    assert_eq!(smoke.role(), crate::Role::Client);
    assert!(smoke.open_bi().await.unwrap().is_none());
    assert!(smoke.accept_bi().await.is_err());
    assert!(smoke.accept_uni().await.is_err());
    let mut io = TestIo;
    let mut byte = [0];
    assert_eq!(
        tokio::io::AsyncReadExt::read(&mut io, &mut byte)
            .await
            .unwrap(),
        0
    );
    tokio::io::AsyncWriteExt::write_all(&mut io, b"x")
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::flush(&mut io).await.unwrap();
    tokio::io::AsyncWriteExt::shutdown(&mut io).await.unwrap();
    io.stop(VarInt::from_u32(1));
    io.cancel(VarInt::from_u32(2));

    for mode in [0, 1, 2] {
        let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
        let transport = TestTransport::new(mode);
        let (_, encoder_rx) = tokio::sync::mpsc::channel(1);
        assert!(
            qpack
                .sync_encoder_with(transport.clone(), encoder_rx)
                .await
                .is_err()
        );
        assert_eq!(transport.closes.load(Ordering::SeqCst), 0);
    }
    for mode in [0, 1, 2] {
        let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
        let transport = TestTransport::new(mode);
        if mode == 1 {
            qpack.on_conn_error(H3ErrorCode::ClosedCriticalStream.connection("test peer closed"));
        }
        assert!(qpack.sync_decoder_with(transport.clone()).await.is_err());
        assert_eq!(transport.closes.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn configure_cancel_waiters_and_writer_io_errors_are_propagated() {
    let settings = crate::Settings::new(4096u32.into(), 128u32.into(), 1u32.into());
    let qpack = ArcQpack::new(&settings).unwrap();
    qpack
        .with_state(|state| {
            state.encoder.on_instruction(|_| Ok(()));
            Ok(())
        })
        .unwrap();
    qpack
        .configure(
            Settings {
                max_table_capacity: 128,
                blocked_streams: 1,
            },
            4096,
        )
        .unwrap();

    let mut wire = Vec::new();
    wire.put_field_section_prefix(
        &FieldSectionPrefix {
            required_insert_count: 1,
            base: 0,
        },
        128,
    )
    .unwrap();
    wire.put_field_line(&FieldLine::IndexedPostBase { index: 0 })
        .unwrap();
    let decoding = {
        let qpack = qpack.clone();
        tokio::spawn(async move { qpack.decode(4, wire.into(), |_| Ok(())).await })
    };
    tokio::task::yield_now().await;
    qpack.cancel_decode(vec![4]).unwrap();
    assert_eq!(
        decoding.await.unwrap().unwrap_err().code,
        H3ErrorCode::RequestCancelled
    );

    let (tx, rx) = tokio::sync::mpsc::channel(1);
    drop(tx);
    assert_eq!(
        qpack
            .write_encoder(rx, &mut FailingWriter)
            .await
            .unwrap_err()
            .code,
        H3ErrorCode::ClosedCriticalStream
    );
    assert_eq!(
        qpack
            .write_decoder(&mut FailingWriter)
            .await
            .unwrap_err()
            .code,
        H3ErrorCode::ClosedCriticalStream
    );
    assert!(
        tokio::io::AsyncWriteExt::flush(&mut FailingWriter)
            .await
            .is_err()
    );
    assert!(
        tokio::io::AsyncWriteExt::shutdown(&mut FailingWriter)
            .await
            .is_err()
    );

    let qpack = ArcQpack::new(&crate::Settings::default()).unwrap();
    assert_eq!(
        qpack
            .on_stream_error(0, H3ErrorCode::NoError.connection("cancel"))
            .code,
        H3ErrorCode::NoError
    );
}
