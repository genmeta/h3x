use qtransport::{GetStreamId, StopSending};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{
    super::{ArcH3ReadStream, reader::NextFrame},
    ReadRequest, ReadResponse, response_body_allowed,
};
use crate::{
    ArcQpack, ArcWndBuf, Error, ErrorCode, Result, Trailers, Transport,
    core::{Read, request::Request, response::Response},
    frame::{FrameType, MAX_DATA_CHUNK},
    qpack::Field,
};

impl<T: Transport<StreamReader: GetStreamId>> ArcH3ReadStream<T> {
    async fn read_head(&mut self, qpack: &ArcQpack) -> Result<Vec<Field>> {
        self.read_header_frame(qpack)
            .await?
            .ok_or_else(|| ErrorCode::RequestIncomplete.stream("stream ended before final HEADERS"))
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
                match self.read_next_frame(qpack).await? {
                    Some(NextFrame::Data(len)) => self.read_data(len, body).await?,
                    Some(NextFrame::Trailer(fields)) => {
                        trailers.extend_fields(fields)?;
                        break;
                    }
                    None => return body.shutdown().await.map_err(Error::from_stream_io),
                }
            }
        }
        // Reject a second HEADERS before it can block on QPACK.
        if let Some(ty) = self
            .next_known_type()
            .await
            .map_err(Error::from_stream_io)?
        {
            if !allowed && matches!(ty, FrameType::Data | FrameType::Headers) {
                return Err(
                    ErrorCode::MessageError.stream("response cannot have a body or trailers")
                );
            }
            return Err(ErrorCode::FrameUnexpected.connection("unexpected frame at end of message"));
        }
        body.shutdown().await.map_err(Error::from_stream_io)
    }

    async fn read_data(&mut self, len: usize, body: &ArcWndBuf) -> Result<()> {
        let mut payload = self.take(len as u64);
        let mut chunk = bytes::BytesMut::new();
        while payload.limit() > 0 {
            if chunk.capacity() == 0 {
                chunk.reserve((payload.limit() as usize).min(MAX_DATA_CHUNK));
            }
            if payload
                .read_buf(&mut chunk)
                .await
                .map_err(Error::from_stream_io)?
                == 0
            {
                return Err(ErrorCode::FrameError.connection("truncated DATA payload"));
            }
            body.write_bytes(chunk.split().freeze())
                .await
                .map_err(Error::from_stream_io)?;
        }
        Ok(())
    }

    fn fail(&mut self, body: &ArcWndBuf, error: &Error) {
        self.stop(error.code.into());
        body.error(error.clone());
    }
}

impl<T: Transport<StreamReader: GetStreamId>> ReadRequest for ArcH3ReadStream<T> {
    async fn read_request(mut self, mut request: Request<Read>, qpack: ArcQpack) -> Result<()> {
        let head = self
            .read_head(&qpack)
            .await
            .and_then(Request::parse_head)
            .inspect_err(|error| {
                self.fail(&request.body, error);
                request.head_ready().submit();
            })?;
        *request.head.lock() = head;
        request.head_ready().submit();
        self.read_body(&qpack, &mut request.body, &request.trailers, true)
            .await
            .inspect_err(|error| self.fail(&request.body, error))
    }
}

impl<T: Transport<StreamReader: GetStreamId>> ReadResponse for ArcH3ReadStream<T> {
    async fn read_response(
        mut self,
        mut response: Response<Read>,
        method: http::Method,
        qpack: ArcQpack,
    ) -> Result<()> {
        let head = loop {
            let head = self
                .read_head(&qpack)
                .await
                .and_then(Response::parse_head)
                .inspect_err(|error| {
                    self.fail(&response.body, error);
                    response.head_ready().submit();
                })?;
            if !head.status.is_informational() {
                break head;
            }
            tokio::task::yield_now().await;
        };
        let allowed = response_body_allowed(&method, head.status);
        *response.head.lock() = head;
        response.head_ready().submit();
        self.read_body(&qpack, &mut response.body, &response.trailers, allowed)
            .await
            .inspect_err(|error| self.fail(&response.body, error))
    }
}
