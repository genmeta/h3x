use std::{
    future::poll_fn,
    io,
    pin::{Pin, pin},
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use dmaterial::{GetStreamId, StopSending, VarInt};
use tokio::io::{AsyncRead, ReadBuf};

use super::rejected;
use crate::{
    ArcQpack, Goaway, H3Error, H3ErrorCode, Transport,
    frame::{self, FrameType, H3Frame},
    qpack::Field,
};

pub(crate) struct ArcH3ReadStream<T: Transport>(Arc<Mutex<Result<T::StreamReader, Goaway>>>);

impl<T: Transport> Clone for ArcH3ReadStream<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: Transport> ArcH3ReadStream<T> {
    pub(super) fn new(reader: T::StreamReader) -> Self {
        Self(Arc::new(Mutex::new(Ok(reader))))
    }

    pub(super) fn goaway(&self, goaway: Goaway) {
        let mut guard = self.0.lock().unwrap();
        if guard.is_ok() {
            let mut reader = std::mem::replace(&mut *guard, Err(goaway)).unwrap();
            drop(guard);
            reader.stop(H3ErrorCode::RequestRejected.into());
        }
    }
}

impl<T: Transport<StreamReader: GetStreamId>> ArcH3ReadStream<T> {
    pub(super) async fn next_known_type(&mut self) -> io::Result<Option<FrameType>> {
        while let Some(ty) = frame::be_frame_type(self).await? {
            if !matches!(ty, FrameType::Unknown(_)) {
                return Ok(Some(ty));
            }
            let length = frame::be_frame_length(self).await?;
            frame::skip_payload(self, length.inner()).await?;
        }
        Ok(None)
    }

    /// DATA payloads remain on the stream. HEADERS can be checked before waiting on QPACK.
    pub(crate) async fn read_frame(&mut self) -> io::Result<Option<H3Frame>> {
        let Some(ty) = self.next_known_type().await? else {
            return Ok(None);
        };
        let length = frame::be_frame_length(self).await?;
        frame::be_frame_payload(self, ty, length).await.map(Some)
    }

    pub(super) async fn decode<R>(
        &self,
        qpack: &ArcQpack,
        headers: frame::Headers,
        parse: impl FnMut(&mut dyn Iterator<Item = Field>) -> crate::Result<R>,
    ) -> crate::Result<R> {
        let id = {
            let guard = self.0.lock().unwrap();
            let reader = guard.as_ref().map_err(|goaway| rejected(goaway.id.into()))?;
            reader.stream_id()
        };
        let mut decoding = pin!(qpack.decode(id.into(), headers.field_section, parse));
        // Serialize registration with GOAWAY, but release the half lock on every Pending.
        poll_fn(|cx| {
            let guard = self.0.lock().unwrap();
            guard.as_ref().map_err(|goaway| rejected(goaway.id.into()))?;
            decoding.as_mut().poll(cx)
        })
        .await
    }

    pub(crate) async fn read_header_frame<R>(
        &mut self,
        qpack: &ArcQpack,
        parse: impl FnMut(&mut dyn Iterator<Item = Field>) -> crate::Result<R>,
    ) -> crate::Result<Option<R>> {
        match self.read_frame().await.map_err(H3Error::from_conn_io::<T>)? {
            Some(H3Frame::Headers(frame)) => self.decode(qpack, frame.payload, parse).await.map(Some),
            Some(_) => Err(H3ErrorCode::FrameUnexpected.connection("expected HEADERS before message body")),
            None => Ok(None),
        }
    }
}

impl<T: Transport> StopSending for ArcH3ReadStream<T> {
    fn stop(&mut self, code: VarInt) {
        if let Ok(reader) = &mut *self.0.lock().unwrap() {
            reader.stop(code);
        }
    }
}

impl<T: Transport> AsyncRead for ArcH3ReadStream<T> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.0.lock().unwrap();
        let reader = guard.as_mut().map_err(|goaway| rejected(goaway.id.into()))?;
        Pin::new(reader).poll_read(cx, buf)
    }
}
