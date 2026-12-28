use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use dmaterial::{
    role::{Client, Server},
    varint::VarInt,
};
use http::{HeaderMap, uri::Authority};

use crate::{
    Goaway, H3Error, H3ErrorCode, Result, Transport,
    control::Control,
    core::request::valid_authority,
    frame,
    qpack::{ArcQpack, MAX_PENDING_INSTRUCTION, instruction_send_error},
    stream::ArcH3Streams,
};

pub(crate) type AddHeader = Arc<dyn Fn(&mut HeaderMap) + Send + Sync>;

/// An HTTP/3 connection whose control and QPACK streams are driven automatically.
/// Construct inside a Tokio runtime. Tasks run until the transport terminates.
/// Local GOAWAY limits incoming requests. Use `close` to end the connection.
#[derive(Clone)]
pub struct H3Connection<T: Transport> {
    pub(crate) quic_conn: T,
    authority: Authority,
    pub(crate) qpack: ArcQpack,
    pub(crate) control: Control,
    pub(crate) client_streams: ArcH3Streams<T, Client>,
    pub(crate) server_streams: ArcH3Streams<T, Server>,
    goaway_cb: Arc<dyn Fn(Goaway) + Send + Sync>,
    pub(crate) add_header_cb: AddHeader,
}

impl<T: Transport> H3Connection<T> {
    /// Bind locally initiated requests to an HTTPS authority, including any non-default port.
    /// Cloning the transport must produce a handle to the same QUIC connection.
    pub fn new(quic_conn: T, authority: impl TryInto<Authority>, settings: frame::Settings) -> Result<Self>
    where
        T: Clone,
    {
        Self::reusable(quic_conn, authority, settings, Arc::new(|_| {}), Arc::new(|_| {}))
    }

    /// The unidirectional accept loop invokes `error_cb` once when QUIC closes.
    /// Protocol errors start closing QUIC immediately. The first local or peer
    /// GOAWAY invokes `goaway_cb` once across all clones, independently of frame
    /// delivery. Callbacks run outside internal locks and should return promptly.
    pub fn reusable(
        quic_conn: T,
        authority: impl TryInto<Authority>,
        settings: frame::Settings,
        error_cb: Arc<dyn Fn(H3Error) + Send + Sync>,
        goaway_cb: Arc<dyn Fn(Goaway) + Send + Sync>,
    ) -> Result<Self>
    where
        T: Clone,
    {
        let authority = authority
            .try_into()
            .ok()
            .filter(valid_authority)
            .ok_or_else(|| H3ErrorCode::MessageError.stream("invalid connection authority"))?;
        let qpack = ArcQpack::new(&settings)?;
        let client_streams = ArcH3Streams::new(quic_conn.clone(), qpack.clone());
        let server_streams = ArcH3Streams::new(quic_conn.clone(), qpack.clone());
        let (encoder_tx, encoder_rx) = tokio::sync::mpsc::channel(MAX_PENDING_INSTRUCTION);
        qpack.with_state(|state| {
            state.encoder.on_instruction(move |batch| encoder_tx.try_send(batch).map_err(instruction_send_error));
            Ok(())
        })?;
        tokio::spawn({
            let qpack = qpack.clone();
            let quic_conn = quic_conn.clone();
            async move {
                let result = tokio::try_join!(
                    qpack.sync_encoder_with(quic_conn.clone(), encoder_rx),
                    qpack.sync_decoder_with(quic_conn.clone()),
                );
                if let Err(error) = result
                    && error.is_connection()
                {
                    drop(quic_conn.close(error.code.into(), &error.reason));
                }
            }
        });
        let notified = AtomicBool::new(false);
        let goaway_cb = Arc::new(move |goaway| {
            if !notified.swap(true, Ordering::Relaxed) {
                goaway_cb(goaway);
            }
        });
        let control = Control::new(
            quic_conn.clone(),
            settings,
            qpack.clone(),
            client_streams.clone(),
            {
                let client_streams = client_streams.clone();
                let server_streams = server_streams.clone();
                move |error: H3Error| {
                    client_streams.close(error.clone());
                    server_streams.close(error.clone());
                    error_cb(error);
                }
            },
            goaway_cb.clone(),
        );
        Ok(Self {
            quic_conn,
            authority,
            qpack,
            control,
            client_streams,
            server_streams,
            goaway_cb,
            add_header_cb: Arc::new(|_| {}),
        })
    }

    /// The response writer calls this once on the submitted headers before validation and encoding.
    /// Changes affect the outgoing response. The handler's submitted headers stay frozen.
    /// Register before cloning the connection for the listener.
    ///
    /// ```
    /// # fn configure<T: h3x::Transport>(conn: &mut h3x::H3Connection<T>, http_date: fn() -> http::HeaderValue) {
    /// use http::{HeaderValue, header::{DATE, SERVER}};
    ///
    /// conn.on_header_responsed(move |headers| {
    ///     headers.entry(SERVER).or_insert(HeaderValue::from_static("my-service"));
    ///     headers.entry(DATE).or_insert_with(http_date);
    /// });
    /// # }
    /// ```
    pub fn on_header_responsed(&mut self, callback: impl Fn(&mut HeaderMap) + Send + Sync + 'static) -> &mut Self {
        self.add_header_cb = Arc::new(callback);
        self
    }

    /// Borrow the underlying transport.
    pub fn quic_connection(&self) -> &T {
        &self.quic_conn
    }

    /// The HTTPS authority used for locally initiated requests.
    pub fn authority(&self) -> &Authority {
        &self.authority
    }

    /// Stop admitting new peer requests immediately. The future completes
    /// once GOAWAY is queued. Closing immediately can prevent delivery.
    /// Existing and locally initiated requests can continue.
    pub fn goaway(&self) -> impl Future<Output = Result<()>> + Send + 'static {
        let boundary = self.server_streams.goaway(&*self.goaway_cb);
        let control = self.control.clone();
        let streams = self.server_streams.clone();
        async move {
            let id = boundary?;
            if let Some(error) = streams.error() {
                return Err(error);
            }
            control.goaway(id).await.map_err(|error| streams.error().unwrap_or(error))
        }
    }

    /// Start closing QUIC for every clone immediately.
    /// The accept loop closes both stream tables with the error reported by the transport.
    /// Await the future for the terminal QUIC error, or drop it to close in the background.
    pub fn close(&self, code: VarInt, reason: &str) -> impl Future<Output = T::Error> + Send + 'static {
        self.quic_conn.close(code, reason)
    }
}
