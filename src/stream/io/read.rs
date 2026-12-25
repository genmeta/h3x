use std::{future::poll_fn, pin::pin, task::Poll};

use qtransport::{GetStreamId, StopSending};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{
    super::{ArcH3ReadStream, reader::NextFrame},
    ReadRequest, ReadResponse, response_body_allowed,
};
use crate::{
    ArcHead, ArcQpack, ArcWndBuf, H3Error, H3ErrorCode, Result, Trailers, Transport,
    core::{Read, request::Request, response::Response},
    frame::{FrameType, MAX_DATA_CHUNK},
    qpack::Field,
};

impl<T: Transport<StreamReader: GetStreamId>> ArcH3ReadStream<T> {
    // A closed transport may still have buffered bytes and FIN. Only interrupt
    // a pending stream read, leaving writes to the body window alone.
    async fn receive<R>(
        &mut self,
        qpack: &ArcQpack,
        read: impl AsyncFnOnce(&mut Self) -> Result<R>,
    ) -> Result<R> {
        let result = {
            let mut read = pin!(read(self));
            poll_fn(|cx| match read.as_mut().poll(cx) {
                Poll::Ready(result) => Poll::Ready(Ok(result)),
                Poll::Pending => match qpack.error() {
                    Some(error) => Poll::Ready(Err(error)),
                    None => Poll::Pending,
                },
            })
            .await
        };
        result.unwrap_or_else(|error| {
            self.stop(error.code.into());
            Err(error)
        })
    }

    async fn read_head<R>(
        &mut self,
        qpack: &ArcQpack,
        parse: impl FnMut(&mut dyn Iterator<Item = Field>) -> Result<R>,
    ) -> Result<R> {
        self.receive(qpack, async |stream| stream.read_header_frame(qpack, parse).await)
            .await?
            .ok_or_else(|| {
                H3ErrorCode::RequestIncomplete.stream("stream ended before final HEADERS")
            })
    }

    async fn read_body(
        &mut self,
        qpack: &ArcQpack,
        body: &mut ArcWndBuf,
        trailers: &Trailers,
        allowed: bool,
    ) -> Result<()> {
        if allowed {
            loop {
                let frame = self
                    .receive(qpack, async |stream| stream.read_next_frame(qpack).await)
                    .await?;
                match frame {
                    Some(NextFrame::Data(len)) => self.read_data(qpack, len, body).await?,
                    Some(NextFrame::Trailer(fields)) => {
                        *trailers.lock() = fields;
                        break;
                    }
                    None => return body.shutdown().await.map_err(H3Error::from_stream_io),
                }
            }
        }
        // Reject a second HEADERS before it can block on QPACK.
        let next = self
            .receive(qpack, async |stream| {
                stream
                    .next_known_type()
                    .await
                    .map_err(H3Error::from_stream_io)
            })
            .await?;
        if let Some(ty) = next {
            if !allowed && matches!(ty, FrameType::Data | FrameType::Headers) {
                return Err(
                    H3ErrorCode::MessageError.stream("response cannot have a body or trailers")
                );
            }
            return Err(
                H3ErrorCode::FrameUnexpected.connection("unexpected frame at end of message")
            );
        }
        body.shutdown().await.map_err(H3Error::from_stream_io)
    }

    async fn read_data(
        &mut self,
        qpack: &ArcQpack,
        mut len: usize,
        body: &ArcWndBuf,
    ) -> Result<()> {
        let mut chunk = bytes::BytesMut::new();
        while len > 0 {
            if chunk.capacity() == 0 {
                chunk.reserve(len.min(MAX_DATA_CHUNK));
            }
            let n = self
                .receive(qpack, async |stream| {
                    stream
                        .take(len as u64)
                        .read_buf(&mut chunk)
                        .await
                        .map_err(H3Error::from_stream_io)
                })
                .await?;
            if n == 0 {
                return Err(H3ErrorCode::FrameError.connection("truncated DATA payload"));
            }
            len -= n;
            body.write_bytes(chunk.split().freeze())
                .await
                .map_err(H3Error::from_stream_io)?;
        }
        Ok(())
    }

    fn fail(&mut self, qpack: &ArcQpack, body: &ArcWndBuf, error: H3Error) -> H3Error {
        let error = qpack.error().unwrap_or_else(|| {
            self.stop(error.code.into());
            error
        });
        body.error(error.clone());
        error
    }
}

impl<T: Transport<StreamReader: GetStreamId>> ReadRequest for ArcH3ReadStream<T> {
    async fn read_request(mut self, mut request: Request<Read>, qpack: ArcQpack) -> Result<()> {
        let head = self
            .read_head(&qpack, Request::parse_head)
            .await
            .map_err(|error| {
                let error = self.fail(&qpack, &request.body, error);
                request.head.error(error.clone());
                error
            })?;
        request.head.map_inplace(|parts| *parts = head);
        request.head.submit();
        self.read_body(&qpack, &mut request.body, &request.trailers, true)
            .await
            .map_err(|error| self.fail(&qpack, &request.body, error))
    }
}

impl<T: Transport<StreamReader: GetStreamId>> ReadResponse for ArcH3ReadStream<T> {
    async fn read_response(
        mut self,
        mut response: Response<Read>,
        request: ArcHead<http::request::Parts>,
        qpack: ArcQpack,
    ) -> Result<()> {
        let (head, allowed) = async {
            loop {
                let head = self.read_head(&qpack, Response::parse_head).await?;
                if !head.status.is_informational() {
                    let allowed = request.map(|parts| response_body_allowed(&parts.method, head.status))?;
                    break Ok((head, allowed));
                }
                tokio::task::yield_now().await;
            }
        }
        .await
        .map_err(|error| {
            let error = self.fail(&qpack, &response.body, error);
            response.head.error(error.clone());
            error
        })?;
        drop(request);
        response.head.map_inplace(|parts| *parts = head);
        response.head.submit();
        self.read_body(&qpack, &mut response.body, &response.trailers, allowed)
            .await
            .map_err(|error| self.fail(&qpack, &response.body, error))
    }
}
