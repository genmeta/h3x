use std::{
    future::poll_fn,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    task::{Poll, ready},
};

use qbase::varint::VarInt;
use qtransport::{CancelStream, StopSending};

use super::stream::{H3ReadStream, H3WriteStream, bi::ArcBiStreams};
use crate::{
    Error, ErrorCode, Result, Role, Transport,
    frame::{self, StreamType},
    qpack::{ArcQpack, MAX_PENDING_INSTRUCTION, instruction_send_error},
};

pub(crate) mod control;

use crate::ErrorCode::NoError;

pub(crate) fn reject_push_stream(role: Role) -> Error {
    match role {
        Role::Client => ErrorCode::IdError.connection("push received without MAX_PUSH_ID"),
        Role::Server => ErrorCode::StreamCreationError.connection("client created a push stream"),
    }
}

/// An HTTP/3 connection whose control and QPACK streams are driven automatically.
/// Construct inside a Tokio runtime. Tasks run until the transport terminates.
/// `goaway()` can drain requests and close the transport.
pub struct H3Connection<T: Transport> {
    pub(crate) quic_conn: T,
    pub(crate) qpack: ArcQpack,
    pub(crate) control: Arc<control::Control<T::StreamWriter>>,
    pub(crate) bi_streams: ArcBiStreams<T::StreamReader, T::StreamWriter>,
}

/// Called when a connection stops accepting new requests or its background driver exits.
/// The connection driver calls the callback once; it must not block or panic.
pub type UnreusableCallback<T> = Box<dyn Fn(&H3Connection<T>) + Send + 'static>;

impl<T: Transport> H3Connection<T> {
    /// Install the reuse-removal callback before starting the connection tasks.
    /// The driver invokes it on local/peer GOAWAY or connection termination.
    /// Pass `|_| {}` for a connection without a reuse pool.
    ///
    /// Cloning the transport must produce a handle to the same QUIC connection.
    /// On failure or cancellation, transport cleanup follows its own drop semantics.
    pub fn new(
        quic_conn: T,
        settings: Settings,
        on_unreusable: impl Fn(&Self) + Send + 'static,
    ) -> Result<Self>
    where
        T: Clone,
    {
        let settings = Arc::new(settings);
        let bi = ArcBiStreams::new(quic_conn.role());

        let qpack = ArcQpack::new(&settings)?;
        let (encoder_tx, encoder_rx) = tokio::sync::mpsc::channel(MAX_PENDING_INSTRUCTION);
        qpack.with_state(|state| {
            state.encoder.on_instruction(move |batch| {
                encoder_tx.try_send(batch).map_err(instruction_send_error)
            });
            Ok(())
        })?;
        tokio::spawn({
            let qpack = qpack.clone();
            let transport = quic_conn.clone();
            async move { qpack.sync_encoder_with(transport, encoder_rx).await }
        });
        tokio::spawn({
            let qpack = qpack.clone();
            let transport = quic_conn.clone();
            async move { qpack.sync_decoder_with(transport).await }
        });

        let control = Arc::new(control::Control::new(settings));
        tokio::spawn({
            let control = control.clone();
            let qpack = qpack.clone();
            let transport = quic_conn.clone();
            async move { control.open_uni_and_send_setting(transport, qpack).await }
        });
        let connection = Self {
            quic_conn,
            qpack,
            control,
            bi_streams: bi,
        };
        tokio::spawn({
            let connection = connection.clone();
            async move {
                let mut processing = pin!(connection.accept_and_process_uni());
                let terminated = tokio::select! {
                    _ = &mut processing => true,
                    _ = connection.local_goaway() => false,
                    _ = connection.peer_away() => false,
                };
                on_unreusable(&connection);
                if !terminated {
                    processing.await;
                }
            }
        });
        Ok(connection)
    }

    /// Borrow the underlying transport.
    pub fn quic_connection(&self) -> &T {
        &self.quic_conn
    }

    /// Wait for the peer's SETTINGS and report whether it enabled Extended CONNECT.
    /// Returns false if the setting is absent or zero, and an error if the connection fails.
    pub async fn supports_extended_connect(&self) -> Result<bool> {
        tokio::select! {
            biased;
            error = self.qpack.failed() => Err(error),
            settings = self.control.peer_settings() => {
                Ok(settings.get(crate::SETTINGS_ENABLE_CONNECT_PROTOCOL) == Some(1))
            }
        }
    }

    /// Send GOAWAY and wait for admitted requests before closing the transport.
    /// Admission freezes immediately; the returned future writes and flushes GOAWAY,
    /// then waits for admitted requests without requiring a peer GOAWAY.
    /// Dropping the future leaves admission frozen without completing shutdown.
    pub fn goaway(self) -> impl Future<Output = Result<()>> + Send {
        let qpack = self.qpack.clone();
        let local_goaway = self.bi_streams.lock().unwrap().goaway(&qpack);
        async move {
            let _control_stream = tokio::select! {
                biased;
                error = self.qpack.failed() => return Err(error),
                result = async {
                    let local_goaway = local_goaway?;
                    let control_stream = self.control
                        .write_goaway(local_goaway, |error| self.fail_connection(error))
                        .await?;
                    self.bi_streams.drain().await;
                    Ok::<_, crate::Error>(control_stream)
                } => result?,
            };
            drop(self.quic_conn.close(NoError.into(), ""));
            self.control.close();
            Ok(())
        }
    }

    pub(crate) async fn local_goaway(&self) {
        let notification = self.bi_streams.lock().unwrap().local_goaway();
        notification.await;
    }

    async fn peer_away(&self) {
        let notification = self.bi_streams.lock().unwrap().recv_goaway();
        let _ = notification.await;
    }

    /// Start closing immediately. Await the future for the terminal QUIC
    /// error, or drop it to let the transport finish closing in the background.
    /// Use `goaway` to drain admitted requests before closing.
    pub fn close(
        &self,
        code: VarInt,
        reason: &str,
    ) -> impl Future<Output = qtransport::Error> + Send + 'static {
        self.quic_conn.close(code, reason)
    }
}

impl<T: Transport> H3Connection<T> {
    /// Open a bidirectional stream, returning (send, receive).
    /// Admission stops on local or peer GOAWAY and connection close.
    pub async fn open_bi(
        &self,
    ) -> Result<(
        H3WriteStream<T::StreamWriter>,
        H3ReadStream<T::StreamReader>,
    )> {
        let mut opening = pin!(self.quic_conn.open_bi());
        // Pending releases the lock; Ready registers the stream before GOAWAY can run.
        poll_fn(|cx| {
            let mut guard = self.bi_streams.lock().unwrap();
            guard.local_not_goaway()?;
            let (id, (mut recv, mut send)) =
                ready!(opening.as_mut().poll(cx))?.ok_or_else(|| {
                    ErrorCode::StreamCreationError
                        .connection("transport cannot open a bidirectional stream")
                })?;
            if let Err(error) = guard.remote_not_goaway() {
                recv.stop(ErrorCode::RequestRejected.as_u64());
                send.cancel(ErrorCode::RequestRejected.as_u64());
                return Poll::Ready(Err(error));
            }
            let (read, write) =
                self.bi_streams
                    .insert(&mut guard, id.into(), recv, send, self.qpack.clone());
            Poll::Ready(Ok((write, read)))
        })
        .await
    }

    /// Accept and register one peer bidirectional stream, returning (write, read).
    /// Admission stops on local GOAWAY or connection close; peer GOAWAY does not
    /// affect peer-initiated streams.
    /// The application drives acceptance; no background request queue is maintained.
    pub async fn accept_bi(
        &self,
    ) -> Result<(
        H3WriteStream<T::StreamWriter>,
        H3ReadStream<T::StreamReader>,
    )> {
        let mut accepting = pin!(self.quic_conn.accept_bi());
        poll_fn(|cx| {
            let mut guard = self.bi_streams.lock().unwrap();
            guard.local_not_goaway()?;
            let (id, (mut recv, mut send)) = ready!(accepting.as_mut().poll(cx))?;
            if let Err(error) = guard.accept(id) {
                recv.stop(ErrorCode::RequestRejected.as_u64());
                send.cancel(ErrorCode::RequestRejected.as_u64());
                return Poll::Ready(Err(error));
            }
            let (read, write) =
                self.bi_streams
                    .insert(&mut guard, id.into(), recv, send, self.qpack.clone());
            Poll::Ready(Ok((write, read)))
        })
        .await
    }
}

impl<T: Transport> H3Connection<T> {
    async fn accept_and_process_uni(&self)
    where
        T: Clone,
    {
        let peer_critical_streams = Arc::new(AtomicU8::new(0));
        let error = loop {
            tokio::select! {
                biased;
                error = self.qpack.failed() => break error,
                accepted = self.quic_conn.accept_uni() => match accepted {
                    Ok((_, recv)) => {
                        tokio::spawn(self.clone().receive_uni(recv, peer_critical_streams.clone()));
                    }
                    Err(error) => break error.into(),
                },
            }
        };
        let error = self.qpack.on_connection_error(error);
        drop(self.quic_conn.close(error.code.into(), &error.reason));
        self.control.close();
        self.on_terminated(error);
    }

    pub(crate) async fn receive_uni(
        self,
        mut recv: T::StreamReader,
        peer_critical_streams: Arc<AtomicU8>,
    ) {
        let result = async {
            let Some(stream_type) = frame::be_stream_type(&mut recv).await? else {
                return Ok(());
            };
            if matches!(
                stream_type,
                StreamType::Control | StreamType::QpackEncoder | StreamType::QpackDecoder
            ) {
                // Claim before reading any payload. Receive tasks share this atomic
                // bitset for the connection's lifetime; claims are never released.
                let bit = 1 << (stream_type as u8);
                if peer_critical_streams.fetch_or(bit, Ordering::Relaxed) & bit != 0 {
                    return Err(ErrorCode::StreamCreationError
                        .connection(format!("duplicate peer {stream_type:?} stream")));
                }
            }
            match stream_type {
                StreamType::Control => {
                    self.control
                        .receive_control(
                            &mut recv,
                            self.quic_conn.role(),
                            |settings| {
                                let (peer, max_fields) = crate::qpack::limits(settings);
                                self.qpack.configure(peer, max_fields)
                            },
                            |id| {
                                self.bi_streams
                                    .lock()
                                    .unwrap()
                                    .on_goaway(id, self.qpack.clone())
                            },
                        )
                        .await
                }
                StreamType::Push => Err(reject_push_stream(self.quic_conn.role())),
                StreamType::QpackEncoder => self.qpack.receive_encoder(&mut recv).await,
                StreamType::QpackDecoder => self.qpack.receive_decoder(&mut recv).await,
            }
        };
        let result = tokio::select! {
            biased;
            error = self.qpack.failed() => Err(error),
            result = result => result,
        };
        // Retain the half until failure handling completes, including transport close.
        if let Err(error) = result {
            let error = self.qpack.on_connection_error(error);
            drop(self.quic_conn.close(error.code.into(), &error.reason));
        }
    }

    /// Apply the failure observed by stream I/O and wake H3-level waiters.
    fn on_terminated(&self, error: Error) {
        let error = self.qpack.on_connection_error(error);
        self.bi_streams.lock().unwrap().close_after_transport(error);
    }

    /// Apply a locally observed connection failure before transport termination is observed.
    pub(crate) fn fail_connection(&self, error: Error) -> Error {
        let error = self.qpack.on_connection_error(error);
        drop(self.quic_conn.close(error.code.into(), &error.reason));
        self.bi_streams.lock().unwrap().close(error.clone());
        error
    }
}

impl<T: Transport + Clone> Clone for H3Connection<T> {
    fn clone(&self) -> Self {
        Self {
            quic_conn: self.quic_conn.clone(),
            qpack: self.qpack.clone(),
            control: self.control.clone(),
            bi_streams: self.bi_streams.clone(),
        }
    }
}

// Local connection settings.

/// HTTP/3 settings advertised locally or received from a peer.
/// Local constructors always advertise Extended CONNECT support.
#[derive(Clone, Debug)]
pub struct Settings(pub(crate) frame::Settings);

impl Settings {
    /// Return the advertised value for a SETTINGS identifier, without applying defaults.
    /// Missing identifiers and IDs outside the QUIC variable-integer range return `None`.
    /// Unknown extension identifiers can be queried in the same way as known settings.
    pub fn get(&self, id: u64) -> Option<u64> {
        let id = VarInt::try_from(id).ok()?;
        self.0.values.get(&id).map(|value| value.into_u64())
    }

    pub fn new(
        max_field_section_size: u64,
        max_table_capacity: u64,
        blocked_streams: u64,
    ) -> Result<Self> {
        let values = [
            (frame::SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
            (frame::SETTINGS_QPACK_MAX_TABLE_CAPACITY, max_table_capacity),
            (
                frame::SETTINGS_MAX_FIELD_SECTION_SIZE,
                max_field_section_size,
            ),
            (frame::SETTINGS_QPACK_BLOCKED_STREAMS, blocked_streams),
        ]
        .into_iter()
        .map(|(id, value)| {
            Ok((
                VarInt::from_u32(id),
                VarInt::try_from(value).map_err(|error| {
                    ErrorCode::SettingsError.connection(format!(
                        "SETTINGS value exceeds the QUIC variable-integer range: {error}"
                    ))
                })?,
            ))
        })
        .collect::<Result<_>>()?;
        Ok(Self(frame::Settings { values }))
    }
}

impl Default for Settings {
    #[cfg(target_os = "espidf")]
    fn default() -> Self {
        Self::new(2 * 1024, 0, 0).unwrap()
    }

    #[cfg(not(target_os = "espidf"))]
    fn default() -> Self {
        Self::new(64 * 1024, 4096, 16).unwrap()
    }
}
