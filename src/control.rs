//! Local control stream and incoming unidirectional streams.
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};

use qbase::{
    role::Client,
    sid::{Dir, StreamId},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

use crate::{
    ArcQpack, Goaway, H3Error, H3ErrorCode, Result, Role, Settings, Transport,
    frame::{self, Control as ControlFrame, Frame, StreamType, WriteControl as _, be_control},
    qpack::{
        MAX_PENDING_INSTRUCTION,
        codec::instruction::{be_decoder_instruction, be_encoder_instruction},
    },
    stream::ArcH3Streams,
};

#[derive(Clone)]
pub(crate) struct Control(mpsc::Sender<Command>);

enum Command {
    Settings(Settings),
    Goaway(StreamId),
}

impl Control {
    pub(crate) fn new<T: Transport + Clone>(
        quic_conn: T,
        settings: Settings,
        qpack: ArcQpack,
        client_streams: ArcH3Streams<T, Client>,
        error_cb: impl FnOnce(H3Error) + Send + 'static,
        goaway_cb: Arc<dyn Fn(Goaway) + Send + Sync>,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel(1);
        // Queue SETTINGS before publishing the handle, even if open_uni stalls.
        tx.try_send(Command::Settings(settings))
            .expect("new control queue is empty and connected");
        let sender = tokio::spawn({
            let quic_conn = quic_conn.clone();
            async move {
                let mut writer = match quic_conn.open_uni().await {
                    Ok(Some((_, writer))) => writer,
                    Ok(None) => {
                        drop(quic_conn.close(
                            H3ErrorCode::StreamCreationError.into(),
                            "unable to open control stream",
                        ));
                        return;
                    }
                    Err(_) => return,
                };
                if let Err(error) = Self::send_control(&mut writer, &mut rx).await {
                    if !error.is_transport() {
                        drop(quic_conn.close(error.code.into(), &error.reason));
                    }
                    return;
                }
                // A critical writer lives until the connection ends.
                std::future::pending::<()>().await;
            }
        });
        tokio::spawn(async move {
            let error = Self::always_accept_uni(quic_conn, qpack, client_streams, goaway_cb).await;
            // The sender may be idle waiting for commands.
            sender.abort();
            error_cb(error);
        });
        Self(tx)
    }

    pub(crate) async fn goaway(&self, max_sid: StreamId) -> Result<()> {
        self.0
            .send(Command::Goaway(max_sid))
            .await
            .map_err(|_| H3ErrorCode::ClosedCriticalStream.connection("control sender stopped"))
    }

    async fn send_control(
        writer: &mut (impl AsyncWrite + Unpin),
        rx: &mut mpsc::Receiver<Command>,
    ) -> Result<()> {
        let Some(Command::Settings(settings)) = rx.recv().await else {
            return Err(H3ErrorCode::InternalError.connection("missing local SETTINGS"));
        };
        let mut bytes = vec![StreamType::Control as u8];
        bytes.put_control(&ControlFrame::Settings(Frame::new(settings.0)?));
        // Writes drive transmission. Only GOAWAY waits for acknowledgement.
        writer.write_all(&bytes).await.map_err(write_error)?;
        while let Some(command) = rx.recv().await {
            let Command::Goaway(id) = command else {
                return Err(H3ErrorCode::InternalError.connection("duplicate local SETTINGS"));
            };
            bytes.clear();
            bytes.put_control(&ControlFrame::Goaway(Frame::new(frame::Goaway {
                id: id.into(),
            })?));
            writer.write_all(&bytes).await.map_err(write_error)?;
            writer.flush().await.map_err(write_error)?;
        }
        Ok(())
    }

    async fn always_accept_uni<T: Transport + Clone>(
        quic_conn: T,
        qpack: ArcQpack,
        client_streams: ArcH3Streams<T, Client>,
        goaway_cb: Arc<dyn Fn(Goaway) + Send + Sync>,
    ) -> H3Error {
        let critical = Arc::new(AtomicU8::new(0));
        loop {
            let recv = match quic_conn.accept_uni().await {
                Ok((_, recv)) => recv,
                Err(error) => {
                    let error = H3Error::from(error);
                    // Idle QPACK writers are waiting on queues.
                    qpack.on_connection_error(error.clone());
                    return error;
                }
            };
            // A stalled stream type must not delay other critical streams.
            let quic_conn = quic_conn.clone();
            let qpack = qpack.clone();
            let client_streams = client_streams.clone();
            let critical = critical.clone();
            let goaway_cb = goaway_cb.clone();
            tokio::spawn(async move {
                if let Err(error) = Self::receive_uni(
                    recv,
                    quic_conn.role(),
                    &qpack,
                    &client_streams,
                    &critical,
                    &*goaway_cb,
                )
                .await
                    && !error.is_transport()
                {
                    drop(quic_conn.close(error.code.into(), &error.reason));
                }
            });
        }
    }

    async fn receive_uni<T: Transport>(
        mut recv: T::StreamReader,
        role: Role,
        qpack: &ArcQpack,
        client_streams: &ArcH3Streams<T, Client>,
        critical: &AtomicU8,
        goaway_cb: &(dyn Fn(Goaway) + Send + Sync),
    ) -> Result<()> {
        let Some(stream_type) = frame::be_stream_type(&mut recv).await? else {
            return Ok(());
        };
        // Claim each critical stream once, before reading its payload.
        let bit = 1 << (stream_type as u8);
        if stream_type != StreamType::Push && critical.fetch_or(bit, Ordering::Relaxed) & bit != 0 {
            return Err(H3ErrorCode::StreamCreationError
                .connection(format!("duplicate peer {stream_type:?} stream")));
        }
        match stream_type {
            StreamType::Control => {
                Self::recv_and_deliver_control_stream(
                    &mut recv,
                    role,
                    qpack,
                    client_streams,
                    goaway_cb,
                )
                .await
            }
            StreamType::QpackEncoder => {
                Self::recv_and_deliver_encoder_stream(&mut recv, qpack).await
            }
            StreamType::QpackDecoder => {
                Self::recv_and_deliver_decoder_stream(&mut recv, qpack).await
            }
            StreamType::Push => Err(reject_push_stream(role)),
        }
    }

    pub(crate) async fn recv_and_deliver_control_stream<T: Transport>(
        recv: &mut (impl AsyncRead + Unpin),
        role: Role,
        qpack: &ArcQpack,
        client_streams: &ArcH3Streams<T, Client>,
        goaway_cb: &(dyn Fn(Goaway) + Send + Sync),
    ) -> Result<()> {
        match be_control(recv).await {
            Ok(ControlFrame::Settings(frame)) => qpack.on_settings(&frame.payload)?,
            Err(error) if error.code != H3ErrorCode::FrameUnexpected => return Err(error),
            Err(error) => {
                return Err(H3ErrorCode::MissingSettings.connection(format!(
                    "control stream did not start with SETTINGS: {error}"
                )));
            }
            _ => {
                return Err(H3ErrorCode::MissingSettings
                    .connection("control stream did not start with SETTINGS"));
            }
        }

        let mut last_goaway_id = None;
        loop {
            match be_control(recv).await? {
                ControlFrame::Goaway(frame) => {
                    let id = StreamId::from(frame.payload.id);
                    if id.role() != role
                        || id.dir() != Dir::Bi
                        || last_goaway_id.is_some_and(|previous| id > previous)
                    {
                        return Err(
                            H3ErrorCode::IdError.connection("invalid stream or push identifier")
                        );
                    }
                    if last_goaway_id != Some(id) {
                        client_streams.on_goaway(id)?;
                        last_goaway_id = Some(id);
                        goaway_cb(frame.payload);
                    }
                }
                // Server push is not supported.
                ControlFrame::MaxPushId(_) | ControlFrame::CancelPush(_) => {
                    return Err(
                        H3ErrorCode::IdError.connection("invalid stream or push identifier")
                    );
                }
                ControlFrame::Unknown { length, .. } => {
                    let mut payload = (&mut *recv).take(length.inner());
                    tokio::io::copy(&mut payload, &mut tokio::io::sink())
                        .await
                        .map_err(|error| {
                            H3Error::from_io(error, H3ErrorCode::ClosedCriticalStream)
                        })?;
                    if payload.limit() != 0 {
                        return Err(H3ErrorCode::ClosedCriticalStream
                            .connection("control stream ended while skipping an unknown frame"));
                    }
                }
                _ => {
                    return Err(H3ErrorCode::FrameUnexpected
                        .connection("frame is not allowed in this context"));
                }
            }
        }
    }

    pub(crate) async fn recv_and_deliver_encoder_stream(
        recv: &mut (impl AsyncRead + Unpin),
        qpack: &ArcQpack,
    ) -> Result<()> {
        loop {
            for _ in 0..MAX_PENDING_INSTRUCTION {
                qpack.recv_encoder_instruction(be_encoder_instruction(recv).await?)?;
            }
            tokio::task::yield_now().await;
        }
    }

    pub(crate) async fn recv_and_deliver_decoder_stream(
        recv: &mut (impl AsyncRead + Unpin),
        qpack: &ArcQpack,
    ) -> Result<()> {
        loop {
            qpack.recv_decoder_instruction(be_decoder_instruction(recv).await?)?;
        }
    }
}

fn write_error(error: std::io::Error) -> H3Error {
    H3Error::from_io(error, H3ErrorCode::ClosedCriticalStream).connection()
}

pub(crate) fn reject_push_stream(role: Role) -> H3Error {
    match role {
        Role::Client => H3ErrorCode::IdError.connection("push received without MAX_PUSH_ID"),
        Role::Server => H3ErrorCode::StreamCreationError.connection("client created a push stream"),
    }
}
