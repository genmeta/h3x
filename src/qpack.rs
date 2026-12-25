//! Compression state for the two independent QPACK directions.

use std::{
    future::poll_fn,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::Poll,
};

use bytes::Bytes;
use codec::instruction::{DecoderInstruction, EncoderInstruction, WriteInstruction};
use qbase::varint::VARINT_MAX;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::{frame, frame::StreamType};
use crate::{H3Error, H3ErrorCode, Result};

pub(crate) mod codec;
pub(crate) mod decoder;
pub(crate) mod encoder;
pub(crate) mod table;

pub(crate) use codec::field::Field;
use decoder::Decoder;
use encoder::Encoder;

/// Maximum queued encoder batches; a full encoder queue falls back to literals.
pub(crate) const MAX_PENDING_INSTRUCTION: usize = 16;

/// Aggregate field bytes retained while waiting for dynamic-table insertions.
#[cfg(target_os = "espidf")]
const MAX_BLOCKED_FIELD_SECTION_BYTES: usize = 4 * 1024;
#[cfg(not(target_os = "espidf"))]
const MAX_BLOCKED_FIELD_SECTION_BYTES: usize = 64 * 1024;

/// Local policy permitted by RFC 9204 section 7.1.3; not an RFC-mandated list.
pub(crate) fn should_never_index(name: &[u8]) -> bool {
    matches!(
        name,
        b"authorization" | b"proxy-authorization" | b"cookie" | b"set-cookie"
    )
}

/// Decoder-advertised limits, RFC 9204 section 5. Both default to zero.
/// These are extracted from HTTP/3 SETTINGS; codec constructors validate their ranges. Remembered 0-RTT limits never carry table contents into a new connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Settings {
    /// SETTINGS_QPACK_MAX_TABLE_CAPACITY (0x01), in bytes, not entries.
    pub(crate) max_table_capacity: u64,
    /// SETTINGS_QPACK_BLOCKED_STREAMS (0x07), counting distinct streams.
    pub(crate) blocked_streams: u64,
}

/// Extract compression and field-section limits from HTTP/3 SETTINGS.
pub(crate) fn limits(settings: &frame::Settings) -> (Settings, u64) {
    let defaults = Settings::default();
    (
        Settings {
            max_table_capacity: settings
                .get(crate::SETTINGS_QPACK_MAX_TABLE_CAPACITY)
                .unwrap_or(defaults.max_table_capacity),
            blocked_streams: settings
                .get(crate::SETTINGS_QPACK_BLOCKED_STREAMS)
                .unwrap_or(defaults.blocked_streams),
        },
        settings
            .get(crate::SETTINGS_MAX_FIELD_SECTION_SIZE)
            .unwrap_or(VARINT_MAX),
    )
}

/// Encoder and decoder share one lock and one terminal error.
pub(crate) struct Qpack {
    pub(crate) encoder: Encoder,
    pub(crate) decoder: Decoder,
}

#[derive(Clone)]
pub(crate) struct ArcQpack(Arc<Mutex<Result<Qpack>>>);

impl From<Qpack> for ArcQpack {
    fn from(qpack: Qpack) -> Self {
        Self(Arc::new(Mutex::new(Ok(qpack))))
    }
}

impl std::ops::Deref for ArcQpack {
    type Target = Mutex<Result<Qpack>>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl ArcQpack {
    /// Run a synchronous operation while holding the shared state lock.
    pub(crate) fn with_state<T>(&self, f: impl FnOnce(&mut Qpack) -> Result<T>) -> Result<T> {
        let mut shared = self.lock().unwrap();
        f(shared.as_mut().map_err(|error| error.clone())?)
    }

    pub(crate) fn error(&self) -> Option<H3Error> {
        self.lock().unwrap().as_ref().err().cloned()
    }

    fn critical_stream_error(&self) -> H3Error {
        self.error().unwrap_or_else(|| {
            H3ErrorCode::ClosedCriticalStream.connection("critical HTTP/3 stream closed")
        })
    }

    /// Construct compression state. Register instruction callbacks before use.
    pub(crate) fn new(settings: &frame::Settings) -> Result<Self> {
        let (local, max_fields) = limits(settings);
        Ok(Qpack {
            encoder: Encoder::new(Settings::default())?,
            decoder: Decoder::new(local, MAX_BLOCKED_FIELD_SECTION_BYTES, max_fields)?,
        }
        .into())
    }

    pub(crate) fn on_settings(&self, settings: &frame::Settings) -> Result<()> {
        let (peer, max_fields) = limits(settings);
        self.configure(peer, max_fields)
    }

    pub(crate) fn configure(&self, peer: Settings, max_fields: u64) -> Result<()> {
        self.with_state(|state| state.encoder.configure(peer, max_fields))
    }

    /// Cancel only the affected request's QPACK decoding state.
    ///
    /// Error scope is selected by the caller from the context in which the
    /// error occurred; an HTTP/3 error code alone does not determine it.
    pub(crate) fn on_stream_error(&self, id: u64, error: H3Error) -> H3Error {
        match self.cancel_decode(vec![id]) {
            Ok(()) => error.stream(),
            Err(cancel_error) => cancel_error,
        }
    }

    /// Only the first caller changes both directions to the terminal state.
    pub(crate) fn on_conn_error(&self, error: H3Error) -> bool {
        let error = error.connection();
        let mut qpack = {
            let mut shared = self.lock().unwrap();
            if shared.is_err() {
                return false;
            }
            let Ok(qpack) = std::mem::replace(&mut *shared, Err(error)) else {
                unreachable!()
            };
            qpack
        };
        let wakes = qpack.decoder.take_waiters();
        // Releasing callbacks closes the instruction queues. Wake outside the shared lock.
        drop(qpack);
        for wake in wakes {
            wake.wake();
        }
        true
    }

    pub(crate) fn encode<'a, I>(&self, id: u64, fields: impl Fn() -> I) -> Result<Bytes>
    where
        I: IntoIterator<Item = Field<&'a [u8]>>,
    {
        self.with_state(|state| state.encoder.encode(id, fields))
    }

    /// Parse under the QPACK lock. Publish the result only after the whole section validates.
    pub(crate) async fn decode<T>(
        &self,
        id: u64,
        payload: Bytes,
        mut parse: impl FnMut(&mut dyn Iterator<Item = Field>) -> Result<T>,
    ) -> Result<T> {
        let (offset, prefix) = self.with_state(|state| state.decoder.begin_decode(id, &payload))?;
        let mut decoding = StreamDecoder {
            qpack: self,
            stream_id: id,
            pending: true,
        };
        let result = poll_fn(|cx| {
            let (result, wake) = self.with_state(|state| {
                let result = state.decoder.poll_registered_decode(cx, id, prefix, &payload[offset..], &mut parse);
                Ok((result, state.decoder.take_feedback_waker()))
            })?;
            if let Some(wake) = wake {
                wake.wake();
            }
            result
        })
        .await;
        // A valid section is acknowledged even if HTTP parsing failed.
        decoding.pending = false;
        result?
    }

    pub(crate) fn cancel_decode(&self, ids: Vec<u64>) -> Result<()> {
        let wakes = self.with_state(|state| state.decoder.cancel(ids))?;
        for wake in wakes {
            wake.wake();
        }
        Ok(())
    }
}

impl ArcQpack {
    pub(crate) async fn sync_encoder_with<T: crate::Transport>(
        &self,
        quic_conn: T,
        instructions: encoder::Instructions,
    ) -> Result<()> {
        let (_, mut send) = quic_conn.open_uni().await?.ok_or_else(|| {
            H3ErrorCode::StreamCreationError.connection("unable to create the required stream")
        })?;
        self.write_encoder(instructions, &mut send).await
    }

    pub(crate) async fn sync_decoder_with<T: crate::Transport>(&self, quic_conn: T) -> Result<()> {
        let (_, mut send) = quic_conn.open_uni().await?.ok_or_else(|| {
            H3ErrorCode::StreamCreationError.connection("unable to create the required stream")
        })?;
        self.write_decoder(&mut send).await
    }

    pub(crate) fn recv_encoder_instruction(&self, instruction: EncoderInstruction) -> Result<()> {
        let wakes = self.with_state(|state| state.decoder.on_encoder_instruction(instruction))?;
        for wake in wakes {
            wake.wake();
        }
        Ok(())
    }

    pub(crate) fn recv_decoder_instruction(&self, instruction: DecoderInstruction) -> Result<()> {
        self.with_state(|state| state.encoder.on_decoder_instruction(instruction))
    }

    pub(crate) async fn write_encoder<W: AsyncWrite + Unpin>(
        &self,
        mut instructions: encoder::Instructions,
        writer: &mut W,
    ) -> Result<()> {
        writer
            .write_all(&[StreamType::QpackEncoder as u8])
            .await
            .map_err(|error| crate::H3Error::from_io(error, H3ErrorCode::ClosedCriticalStream))?;
        let mut buf = Vec::new();
        while let Some(batch) = instructions.recv().await {
            for instruction in batch {
                buf.clear();
                buf.put_encoder_instruction(&instruction)?;
                if matches!(instruction, EncoderInstruction::SetDynamicTableCapacity(_)) {
                    writer.write_all(&buf).await.map_err(|error| {
                        crate::H3Error::from_io(error, H3ErrorCode::ClosedCriticalStream)
                    })?;
                } else {
                    self.write_insert(writer, &buf).await?;
                }
            }
        }
        Err(self.critical_stream_error())
    }

    /// Make the final bytes of an insertion and its completion count visible in
    /// the same order to decoder feedback. The lock is released whenever the
    /// transport cannot accept more bytes immediately.
    async fn write_insert<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        bytes: &[u8],
    ) -> Result<()> {
        let mut offset = 0;
        poll_fn(|cx| {
            let mut shared = self.lock().unwrap();
            let state = match &mut *shared {
                Ok(state) => state,
                Err(error) => return Poll::Ready(Err(error.clone())),
            };
            match Pin::new(&mut *writer).poll_write(cx, &bytes[offset..]) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(error)) => Poll::Ready(Err(crate::H3Error::from_io(
                    error,
                    H3ErrorCode::ClosedCriticalStream,
                ))),
                Poll::Ready(Ok(0)) => Poll::Ready(Err(crate::H3Error::from_io(
                    io::ErrorKind::WriteZero.into(),
                    H3ErrorCode::ClosedCriticalStream,
                ))),
                Poll::Ready(Ok(written)) => {
                    offset += written;
                    if offset == bytes.len() {
                        state.encoder.record_insert_written();
                        Poll::Ready(Ok(()))
                    } else {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                }
            }
        })
        .await
    }

    pub(crate) async fn write_decoder<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        writer
            .write_all(&[StreamType::QpackDecoder as u8])
            .await
            .map_err(|error| crate::H3Error::from_io(error, H3ErrorCode::ClosedCriticalStream))?;
        let mut buf = Vec::new();
        loop {
            let (batch, wakes) = poll_fn(|cx| match &mut *self.lock().unwrap() {
                Ok(state) => state.decoder.poll_feedback(cx).map(Ok),
                Err(error) => Poll::Ready(Err(error.clone())),
            })
            .await?;
            // The writer owns this bounded batch. Space is available for the next
            // bounded batch even when transport I/O is blocked; no detached sends.
            for wake in wakes {
                wake.wake();
            }
            buf.clear();
            for instruction in batch {
                buf.put_decoder_instruction(&instruction)?;
            }
            writer.write_all(&buf).await.map_err(|error| {
                crate::H3Error::from_io(error, H3ErrorCode::ClosedCriticalStream)
            })?;
            tokio::task::yield_now().await;
        }
    }
}

/// Only a registered decode owns cancellation; rejected and unpolled futures do not.
struct StreamDecoder<'a> {
    qpack: &'a ArcQpack,
    stream_id: u64,
    pending: bool,
}

impl Drop for StreamDecoder<'_> {
    fn drop(&mut self) {
        if !self.pending {
            return;
        }
        let result = {
            let mut shared = self.qpack.lock().unwrap();
            let Ok(qpack) = &mut *shared else {
                return;
            };
            qpack.decoder.cancel_registered(self.stream_id)
        };
        match result {
            Ok(wakes) => {
                for wake in wakes {
                    wake.wake();
                }
            }
            Err(error) => {
                self.qpack.on_conn_error(error);
            }
        }
    }
}

/// Channel producers run under QPACK state locks and must never block.
pub(crate) fn instruction_send_error<T>(
    error: tokio::sync::mpsc::error::TrySendError<T>,
) -> H3Error {
    match error {
        tokio::sync::mpsc::error::TrySendError::Full(_) => {
            H3ErrorCode::ExcessiveLoad.connection("QPACK instruction queue is full")
        }
        tokio::sync::mpsc::error::TrySendError::Closed(_) => {
            H3ErrorCode::ClosedCriticalStream.connection("QPACK instruction receiver is closed")
        }
    }
}
