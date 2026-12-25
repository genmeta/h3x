use http::{Method, StatusCode};
use qtransport::{CancelStream, GetStreamId};
use tokio::io::AsyncWriteExt;

use super::{super::ArcH3WriteStream, WriteRequest, WriteResponse};
use crate::{
    ArcHead, ArcQpack, ArcWndBuf, H3Error, Result, Trailers, Transport,
    core::{
        Write,
        request::{self, Request},
        response::{self, Response},
    },
    frame::MAX_DATA_CHUNK,
};

impl<T: Transport<StreamWriter: GetStreamId>> ArcH3WriteStream<T> {
    async fn write_body(
        &mut self,
        qpack: &ArcQpack,
        body: &ArcWndBuf,
        trailers: &Trailers,
    ) -> Result<()> {
        loop {
            let chunk = body
                .read_chunk(MAX_DATA_CHUNK)
                .await
                .map_err(H3Error::from_stream_io)?;
            if chunk.is_empty() {
                break;
            }
            self.write_data_frame(&chunk).await?;
        }
        self.write_trailer_frame(qpack, trailers).await
    }

    fn fail(&mut self, body: &ArcWndBuf, error: &H3Error) {
        self.cancel(error.code.into());
        body.error(error.clone());
    }
}

impl<T: Transport<StreamWriter: GetStreamId>> WriteRequest for ArcH3WriteStream<T> {
    async fn write_request(mut self, mut request: Request<Write>, qpack: ArcQpack) -> Result<()> {
        async {
            request.head_ready().await?;
            let (method, headers) = request.head.map(|head| {
                (head.method.clone(), self.encode_headers(&qpack, || request::fields(head)))
            })?;
            self.write_header_frame(headers?).await?;
            if method == Method::GET {
                request
                    .body
                    .shutdown()
                    .await
                    .map_err(H3Error::from_stream_io)?;
            } else {
                self.write_body(&qpack, &request.body, &request.trailers)
                    .await?;
            }
            self.shutdown().await.map_err(H3Error::from_stream_io)
        }
        .await
        .inspect_err(|error| self.fail(&request.body, error))
    }
}

impl<T: Transport<StreamWriter: GetStreamId>> WriteResponse for ArcH3WriteStream<T> {
    async fn write_response(
        mut self,
        mut response: Response<Write>,
        request: ArcHead<http::request::Parts>,
        qpack: ArcQpack,
    ) -> Result<()> {
        async {
            response.head_ready().await?;
            let method = request.map(|parts| parts.method.clone())?;
            drop(request);
            let (status, headers) = response.head.map(|head| {
                (head.status, self.encode_headers(&qpack, || response::fields(head)))
            })?;
            self.write_header_frame(headers?).await?;
            if matches!(method, Method::HEAD | Method::OPTIONS)
                || status.is_informational()
                || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
            {
                response
                    .body
                    .shutdown()
                    .await
                    .map_err(H3Error::from_stream_io)?;
            } else {
                self.write_body(&qpack, &response.body, &response.trailers)
                    .await?;
            }
            self.shutdown().await.map_err(H3Error::from_stream_io)
        }
        .await
        .inspect_err(|error| self.fail(&response.body, error))
    }
}
