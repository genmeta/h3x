use std::sync::{Arc, Mutex};

use qbase::{
    error::AppError,
    role::{Client, Server},
    varint::VarInt,
};

use crate::{
    Error, ErrorCode, Goaway, Result, Transport,
    control::Control,
    frame,
    qpack::{ArcQpack, MAX_PENDING_INSTRUCTION, instruction_send_error},
    stream::ArcH3Streams,
};

/// An HTTP/3 connection whose control and QPACK streams are driven automatically.
/// Construct inside a Tokio runtime. Tasks run until the transport terminates.
/// Local GOAWAY limits incoming requests. Use `close` to end the connection.
pub struct H3Connection<T: Transport> {
    pub(crate) quic_conn: T,
    pub(crate) qpack: ArcQpack,
    pub(crate) control: Control,
    pub(crate) client_streams: ArcH3Streams<T, Client>,
    pub(crate) server_streams: ArcH3Streams<T, Server>,
    error: Arc<Mutex<Option<Error>>>,
    error_cb: Arc<dyn Fn(Error) + Send + Sync>,
    goaway_cb: Arc<dyn Fn(Goaway) + Send + Sync>,
}

impl<T: Transport> H3Connection<T> {
    /// Cloning the transport must produce a handle to the same QUIC connection.
    pub fn new(quic_conn: T, settings: Settings) -> Result<Self>
    where
        T: Clone,
    {
        Self::reusable(quic_conn, settings, Arc::new(|_| {}), Arc::new(|_| {}))
    }

    /// The first connection error or explicit close invokes `error_cb` once.
    /// Protocol errors close QUIC immediately. The application can still call
    /// `close` to release resources and wait for termination. Each new
    /// local or peer admission boundary invokes `goaway_cb`, independently
    /// of frame delivery. Callbacks run outside internal locks and should return promptly.
    pub fn reusable(
        quic_conn: T,
        settings: Settings,
        error_cb: Arc<dyn Fn(Error) + Send + Sync>,
        goaway_cb: Arc<dyn Fn(Goaway) + Send + Sync>,
    ) -> Result<Self>
    where
        T: Clone,
    {
        let qpack = ArcQpack::new(&settings)?;
        let client_streams = ArcH3Streams::new(quic_conn.clone(), qpack.clone());
        let server_streams = ArcH3Streams::new(quic_conn.clone(), qpack.clone());
        let error = Arc::new(Mutex::new(None));
        let error_cb: Arc<dyn Fn(Error) + Send + Sync> = {
            let state = error.clone();
            let quic_conn = quic_conn.clone();
            Arc::new(move |error| {
                let error = error.connection();
                let mut current = state.lock().unwrap();
                if current.is_some() {
                    return;
                }
                *current = Some(error.clone());
                drop(current);
                // QUIC wakes pending opens and accepts when closing starts.
                if !error.is_transport() {
                    drop(quic_conn.close(error.code.into(), &error.reason));
                }
                error_cb(error);
            })
        };
        let (encoder_tx, encoder_rx) = tokio::sync::mpsc::channel(MAX_PENDING_INSTRUCTION);
        qpack.with_state(|state| {
            state.encoder.on_instruction(move |batch| {
                encoder_tx.try_send(batch).map_err(instruction_send_error)
            });
            Ok(())
        })?;
        tokio::spawn({
            let qpack = qpack.clone();
            let quic_conn = quic_conn.clone();
            let error_cb = error_cb.clone();
            async move {
                if let Err(error) = qpack.sync_encoder_with(quic_conn, encoder_rx).await {
                    error_cb(error);
                }
            }
        });
        tokio::spawn({
            let qpack = qpack.clone();
            let quic_conn = quic_conn.clone();
            let error_cb = error_cb.clone();
            async move {
                if let Err(error) = qpack.sync_decoder_with(quic_conn).await {
                    error_cb(error);
                }
            }
        });
        let control = Control::new(
            quic_conn.clone(),
            settings,
            qpack.clone(),
            client_streams.clone(),
            error_cb.clone(),
            goaway_cb.clone(),
        );
        Ok(Self {
            quic_conn,
            qpack,
            control,
            client_streams,
            server_streams,
            error,
            error_cb,
            goaway_cb,
        })
    }

    /// Borrow the underlying transport.
    pub fn quic_connection(&self) -> &T {
        &self.quic_conn
    }

    pub(crate) fn error(&self) -> Option<Error> {
        self.error.lock().unwrap().clone()
    }

    /// Stop admitting new peer requests immediately. The future completes
    /// once GOAWAY is queued. Closing immediately can prevent delivery.
    /// Existing and locally initiated requests can continue.
    pub fn goaway(&self) -> impl Future<Output = Result<()>> + Send + 'static {
        let boundary = match self.error() {
            Some(error) => Err(error),
            None => self.server_streams.goaway(&*self.goaway_cb),
        };
        let control = self.control.clone();
        let state = self.error.clone();
        async move {
            let id = boundary?;
            if let Some(error) = state.lock().unwrap().clone() {
                return Err(error);
            }
            control
                .goaway(id)
                .await
                .map_err(|error| state.lock().unwrap().clone().unwrap_or(error))
        }
    }

    /// Release QPACK and request streams and start closing QUIC immediately.
    /// Await the future for the terminal QUIC error, or drop it to close in the background.
    pub fn close(
        &self,
        code: VarInt,
        reason: &str,
    ) -> impl Future<Output = qtransport::Error> + Send + 'static {
        let closing = self.quic_conn.close(code, reason);
        let error = qtransport::Error::App(AppError::new(code, reason.to_owned()));
        (self.error_cb)(error.into());
        let error = self
            .error()
            .expect("error_cb records the first connection error");
        self.qpack.on_connection_error(error.clone());
        self.client_streams.close(error.clone());
        self.server_streams.close(error);
        closing
    }

    pub(crate) fn on_error(&self, error: Error) {
        if error.is_connection() {
            (self.error_cb)(error);
        }
    }
}

impl<T: Transport + Clone> Clone for H3Connection<T> {
    fn clone(&self) -> Self {
        Self {
            quic_conn: self.quic_conn.clone(),
            qpack: self.qpack.clone(),
            control: self.control.clone(),
            client_streams: self.client_streams.clone(),
            server_streams: self.server_streams.clone(),
            error: self.error.clone(),
            error_cb: self.error_cb.clone(),
            goaway_cb: self.goaway_cb.clone(),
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
        self.0.values.get(&id).map(|value| value.inner())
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
