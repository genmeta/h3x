use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use qtransport::{CancelStream, GetStreamId, VarInt};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::rejected;
use crate::{
    ArcQpack, Goaway, H3Error, H3ErrorCode, Trailers, Transport,
    core::head,
    frame::{Data, Frame, Headers, Write as _},
    qpack::Field,
};

pub(crate) struct ArcH3WriteStream<T: Transport>(Arc<Mutex<Result<T::StreamWriter, Goaway>>>);

impl<T: Transport> Clone for ArcH3WriteStream<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: Transport> ArcH3WriteStream<T> {
    pub(super) fn new(writer: T::StreamWriter) -> Self {
        Self(Arc::new(Mutex::new(Ok(writer))))
    }

    pub(super) fn goaway(&self, goaway: Goaway) {
        let mut slot = self.0.lock().unwrap();
        if slot.is_ok() {
            let mut writer = std::mem::replace(&mut *slot, Err(goaway)).unwrap();
            drop(slot);
            writer.cancel(H3ErrorCode::RequestRejected.into());
        }
    }

    fn with_writer<R>(&self, f: impl FnOnce(Pin<&mut T::StreamWriter>) -> R) -> crate::Result<R> {
        let mut slot = self.0.lock().unwrap();
        let writer = slot.as_mut().map_err(|goaway| rejected(goaway.id.into()))?;
        Ok(f(Pin::new(writer)))
    }
}

impl<T: Transport<StreamWriter: GetStreamId>> ArcH3WriteStream<T> {
    pub(crate) fn encode_headers<'a, I>(&self, qpack: &ArcQpack, fields: impl Fn() -> I) -> crate::Result<Headers>
    where
        I: IntoIterator<Item = Field<&'a [u8]>>,
    {
        let field_section = self.with_writer(|writer| qpack.encode(writer.stream_id().into(), fields))??;
        Ok(Headers { field_section })
    }

    pub(crate) async fn write_header_frame(&mut self, headers: Headers) -> crate::Result<()> {
        let mut encoded = Vec::with_capacity(9 + headers.field_section.len());
        encoded.put_frame(&Frame::new(headers)?);
        self.write_all(&encoded)
            .await
            .map_err(H3Error::from_stream_io)
    }

    pub(crate) async fn write_data_frame(&mut self, chunk: &[u8]) -> crate::Result<()> {
        let mut header = Vec::with_capacity(9);
        header.put_frame(&Frame::new(Data(chunk.len()))?);
        self.write_all(&header)
            .await
            .map_err(H3Error::from_stream_io)?;
        self.write_all(chunk).await.map_err(H3Error::from_stream_io)
    }

    pub(crate) async fn write_trailer_frame(&mut self, qpack: &ArcQpack, trailers: &Trailers) -> crate::Result<()> {
        let headers = {
            let trailers = trailers.lock();
            if trailers.is_empty() {
                return Ok(());
            }
            self.encode_headers(qpack, || head::fields([], &trailers))?
        };
        self.write_header_frame(headers).await
    }
}

impl<T: Transport> CancelStream for ArcH3WriteStream<T> {
    fn cancel(&mut self, code: VarInt) {
        if let Ok(writer) = &mut *self.0.lock().unwrap() {
            writer.cancel(code);
        }
    }
}

impl<T: Transport> AsyncWrite for ArcH3WriteStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.with_writer(|writer| writer.poll_write(cx, buf))?
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with_writer(|writer| writer.poll_flush(cx))?
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with_writer(|writer| writer.poll_shutdown(cx))?
    }
}
