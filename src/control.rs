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
    ArcQpack, Error, ErrorCode, Result, Role, Settings, Transport,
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
    ) -> Self {
        let (tx, mut rx) = mpsc::channel(1);
        // Queue SETTINGS before publishing the handle, even if open_uni stalls.
        tx.try_send(Command::Settings(settings))
            .expect("new control queue is empty and connected");
        tokio::spawn(Self::always_accept_uni(
            quic_conn.clone(),
            qpack.clone(),
            client_streams,
        ));
        tokio::spawn(async move {
            let opened = tokio::select! {
                biased;
                _ = qpack.failed() => return,
                result = quic_conn.open_uni() => result,
            };
            let mut writer = match opened {
                Ok(Some((_, writer))) => writer,
                Ok(None) => {
                    return fail(
                        &quic_conn,
                        &qpack,
                        ErrorCode::StreamCreationError.connection("unable to open control stream"),
                    );
                }
                Err(error) => return fail(&quic_conn, &qpack, error.into()),
            };
            // If all handles are dropped, send_control returns Ok and this
            // task keeps the critical writer alive until the transport ends.
            tokio::select! {
                biased;
                _ = qpack.failed() => {}
                Err(error) = Self::send_control(&mut writer, &mut rx) => fail(&quic_conn, &qpack, error),
            }
        });
        Self(tx)
    }

    pub(crate) async fn goaway(&self, max_sid: StreamId) -> Result<()> {
        self.0
            .send(Command::Goaway(max_sid))
            .await
            .map_err(|_| ErrorCode::ClosedCriticalStream.connection("control sender stopped"))
    }

    async fn send_control(
        writer: &mut (impl AsyncWrite + Unpin),
        rx: &mut mpsc::Receiver<Command>,
    ) -> Result<()> {
        let Some(Command::Settings(settings)) = rx.recv().await else {
            return Err(ErrorCode::InternalError.connection("missing local SETTINGS"));
        };
        let mut bytes = vec![StreamType::Control as u8];
        bytes.put_control(&ControlFrame::Settings(Frame::new(settings.0)?));
        // Writes drive transmission. Only GOAWAY waits for acknowledgement.
        writer.write_all(&bytes).await.map_err(write_error)?;
        while let Some(command) = rx.recv().await {
            let Command::Goaway(id) = command else {
                return Err(ErrorCode::InternalError.connection("duplicate local SETTINGS"));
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
    ) {
        let critical = Arc::new(AtomicU8::new(0));
        loop {
            let accepted = tokio::select! {
                biased;
                _ = qpack.failed() => return,
                accepted = quic_conn.accept_uni() => accepted,
            };
            match accepted {
                Ok((_, recv)) => {
                    // A stalled stream type must not delay other critical streams.
                    tokio::spawn(Self::receive_uni(
                        recv,
                        quic_conn.clone(),
                        qpack.clone(),
                        client_streams.clone(),
                        critical.clone(),
                    ));
                }
                Err(error) => {
                    fail(&quic_conn, &qpack, error.into());
                    return;
                }
            }
        }
    }

    async fn receive_uni<T: Transport>(
        mut recv: T::StreamReader,
        quic_conn: T,
        qpack: ArcQpack,
        client_streams: ArcH3Streams<T, Client>,
        critical: Arc<AtomicU8>,
    ) {
        let receiving = async {
            let Some(stream_type) = frame::be_stream_type(&mut recv).await? else {
                return Ok(());
            };
            // Claim each critical stream once, before reading its payload.
            let bit = 1 << (stream_type as u8);
            if stream_type != StreamType::Push
                && critical.fetch_or(bit, Ordering::Relaxed) & bit != 0
            {
                return Err(ErrorCode::StreamCreationError
                    .connection(format!("duplicate peer {stream_type:?} stream")));
            }
            match stream_type {
                StreamType::Control => {
                    Self::recv_and_deliver_control_stream(
                        &mut recv,
                        quic_conn.role(),
                        &qpack,
                        &client_streams,
                    )
                    .await
                }
                StreamType::QpackEncoder => {
                    Self::recv_and_deliver_encoder_stream(&mut recv, &qpack).await
                }
                StreamType::QpackDecoder => {
                    Self::recv_and_deliver_decoder_stream(&mut recv, &qpack).await
                }
                StreamType::Push => Err(reject_push_stream(quic_conn.role())),
            }
        };
        let result = tokio::select! {
            biased;
            _ = qpack.failed() => return,
            result = receiving => result,
        };
        if let Err(error) = result {
            fail(&quic_conn, &qpack, error);
        }
    }

    pub(crate) async fn recv_and_deliver_control_stream<T: Transport>(
        recv: &mut (impl AsyncRead + Unpin),
        role: Role,
        qpack: &ArcQpack,
        client_streams: &ArcH3Streams<T, Client>,
    ) -> Result<()> {
        match be_control(recv).await {
            Ok(ControlFrame::Settings(frame)) => qpack.on_settings(&frame.payload)?,
            Err(error) if error.code != ErrorCode::FrameUnexpected => return Err(error),
            Err(error) => {
                return Err(ErrorCode::MissingSettings.connection(format!(
                    "control stream did not start with SETTINGS: {error}"
                )));
            }
            _ => {
                return Err(ErrorCode::MissingSettings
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
                            ErrorCode::IdError.connection("invalid stream or push identifier")
                        );
                    }
                    last_goaway_id = Some(id);
                    client_streams.on_goaway(id)?;
                }
                // Server push is not supported.
                ControlFrame::MaxPushId(_) | ControlFrame::CancelPush(_) => {
                    return Err(ErrorCode::IdError.connection("invalid stream or push identifier"));
                }
                ControlFrame::Unknown { length, .. } => {
                    let mut payload = (&mut *recv).take(length.inner());
                    tokio::io::copy(&mut payload, &mut tokio::io::sink())
                        .await
                        .map_err(|error| Error::from_io(error, ErrorCode::ClosedCriticalStream))?;
                    if payload.limit() != 0 {
                        return Err(ErrorCode::ClosedCriticalStream
                            .connection("control stream ended while skipping an unknown frame"));
                    }
                }
                _ => {
                    return Err(ErrorCode::FrameUnexpected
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

fn fail(quic_conn: &impl Transport, qpack: &ArcQpack, error: Error) {
    let error = qpack.on_connection_error(error);
    drop(quic_conn.close(error.code.into(), &error.reason));
}

fn write_error(error: std::io::Error) -> Error {
    Error::from_io(error, ErrorCode::ClosedCriticalStream).connection()
}

pub(crate) fn reject_push_stream(role: Role) -> Error {
    match role {
        Role::Client => ErrorCode::IdError.connection("push received without MAX_PUSH_ID"),
        Role::Server => ErrorCode::StreamCreationError.connection("client created a push stream"),
    }
}
