use std::{future::poll_fn, pin::pin, task::Poll};

use dbasis::{GetStreamId, StopSending};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{super::ArcH3ReadStream, BodyLength, ReadRequest, ReadResponse};
use crate::{
    ArcHead, ArcQpack, ArcWndBuf, H3Error, H3ErrorCode, Result, Trailers, Transport,
    core::{Read, request::Request, response::Response},
    frame::{self, FrameType, H3Frame, MAX_DATA_CHUNK},
    qpack::Field,
};

impl<T: Transport<StreamReader: GetStreamId>> ArcH3ReadStream<T> {
    // A closed transport may still have buffered bytes and FIN. Only interrupt
    // a pending stream read, leaving writes to the body window alone.
    async fn receive<R>(&mut self, qpack: &ArcQpack, read: impl AsyncFnOnce(&mut Self) -> Result<R>) -> Result<R> {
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
            .ok_or_else(|| H3ErrorCode::RequestIncomplete.stream("stream ended before final HEADERS"))
    }

    async fn read_body(
        &mut self,
        qpack: &ArcQpack,
        body: &mut ArcWndBuf,
        trailers: &Trailers,
        mut length: BodyLength,
    ) -> Result<()> {
        if !matches!(length, BodyLength::NoBody) {
            loop {
                let frame = self
                    .receive(qpack, async |stream| {
                        let Some(ty) = stream.next_known_type().await.map_err(H3Error::from_conn_io::<T>)? else {
                            return Ok(None);
                        };
                        if matches!(length, BodyLength::Tunnel) && ty != FrameType::Data {
                            return Err(H3ErrorCode::FrameUnexpected.connection("unexpected frame in CONNECT tunnel"));
                        }
                        let len = frame::be_frame_length(stream).await.map_err(H3Error::from_conn_io::<T>)?;
                        frame::be_frame_payload(stream, ty, len).await.map(Some).map_err(H3Error::from_conn_io::<T>)
                    })
                    .await?;
                match frame {
                    Some(H3Frame::Data(frame)) => {
                        let len = frame.payload.0;
                        length.consume(len)?;
                        self.read_data(qpack, len, body).await?;
                    }
                    Some(H3Frame::Headers(frame)) => {
                        length.finish()?;
                        let fields = self
                            .receive(qpack, async |stream| {
                                stream.decode(qpack, frame.payload, Trailers::parse_fields).await
                            })
                            .await?;
                        *trailers.lock() = fields;
                        break;
                    }
                    Some(_) => {
                        return Err(H3ErrorCode::FrameUnexpected.connection("frame is not allowed on a request stream"));
                    }
                    None => {
                        length.finish()?;
                        return body.shutdown().await.map_err(H3Error::from_stream_io);
                    }
                }
            }
        }
        // Reject a second HEADERS before it can block on QPACK.
        let next = self
            .receive(qpack, async |stream| stream.next_known_type().await.map_err(H3Error::from_conn_io::<T>))
            .await?;
        if let Some(ty) = next {
            if matches!(length, BodyLength::NoBody) && matches!(ty, FrameType::Data | FrameType::Headers) {
                return Err(H3ErrorCode::MessageError.stream("response cannot have a body or trailers"));
            }
            return Err(H3ErrorCode::FrameUnexpected.connection("unexpected frame at end of message"));
        }
        body.shutdown().await.map_err(H3Error::from_stream_io)
    }

    async fn read_data(&mut self, qpack: &ArcQpack, mut len: usize, body: &ArcWndBuf) -> Result<()> {
        let mut chunk = bytes::BytesMut::new();
        while len > 0 {
            if chunk.capacity() == 0 {
                chunk.reserve(len.min(MAX_DATA_CHUNK));
            }
            let n = self
                .receive(qpack, async |stream| {
                    stream.take(len as u64).read_buf(&mut chunk).await.map_err(H3Error::from_conn_io::<T>)
                })
                .await?;
            if n == 0 {
                return Err(H3ErrorCode::FrameError.connection("truncated DATA payload"));
            }
            len -= n;
            body.write_bytes(chunk.split().freeze()).await.map_err(H3Error::from_stream_io)?;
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
    async fn read_request(mut self, qpack: ArcQpack, mut request: Request<Read>) -> Result<()> {
        let (head, length) = self
            .read_head(&qpack, Request::parse_head)
            .await
            .and_then(|head| {
                let length = BodyLength::request(&head)?;
                Ok((head, length))
            })
            .map_err(|error| {
                let error = self.fail(&qpack, &request.body, error);
                request.head.error(error.clone());
                error
            })?;
        request.head.map_inplace(|parts| {
            let previous = std::mem::replace(parts, head);
            parts.extensions.extend(previous.extensions);
        });
        request.head.submit();
        self.read_body(&qpack, &mut request.body, &request.trailers, length)
            .await
            .map_err(|error| self.fail(&qpack, &request.body, error))
    }
}

impl<T: Transport<StreamReader: GetStreamId>> ReadResponse for ArcH3ReadStream<T> {
    async fn read_response(
        mut self,
        qpack: ArcQpack,
        mut response: Response<Read>,
        request: ArcHead<http::request::Parts>,
    ) -> Result<()> {
        let (head, length) = async {
            loop {
                let mut head = self.read_head(&qpack, Response::parse_head).await?;
                let length = request.map(|parts| {
                    // RFC 9110 §9.3.6: clients ignore Content-Length on successful CONNECT.
                    if parts.method == http::Method::CONNECT && head.status.is_success() {
                        head.headers.remove(http::header::CONTENT_LENGTH);
                    }
                    BodyLength::response(&parts.method, &head)
                })??;
                if !head.status.is_informational() {
                    break Ok((head, length));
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
        response.head.map_inplace(|parts| {
            let previous = std::mem::replace(parts, head);
            parts.extensions.extend(previous.extensions);
        });
        response.head.submit();
        self.read_body(&qpack, &mut response.body, &response.trailers, length)
            .await
            .map_err(|error| self.fail(&qpack, &response.body, error))
    }
}
