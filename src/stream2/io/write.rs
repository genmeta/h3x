use http::{Method, StatusCode};
use qtransport::{CancelStream, GetStreamId};
use tokio::io::AsyncWriteExt;

use super::{super::ArcH3WriteStream, WriteRequest, WriteResponse};
use crate::{
    ArcQpack, ArcWndBuf, Error, Result, Trailers, Transport,
    core::{Write, request::Request, response::Response},
    frame::MAX_DATA_CHUNK,
    qpack::Field,
};

impl<T: Transport<StreamWriter: GetStreamId>> ArcH3WriteStream<T> {
    async fn write_head(
        &mut self,
        qpack: &ArcQpack,
        fields: Vec<Field>,
        body: &ArcWndBuf,
    ) -> Result<()> {
        // Cancellation can also wake the task waiting for the head.
        body.window.lock().unwrap().as_ref().map_err(Clone::clone)?;
        self.write_header_frame(qpack, fields).await
    }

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
                .map_err(Error::from_stream_io)?;
            if chunk.is_empty() {
                break;
            }
            self.write_data_frame(&chunk).await?;
        }
        self.write_trailer_frame(qpack, trailers.fields()).await
    }

    fn fail(&mut self, body: &ArcWndBuf, error: &Error) {
        self.cancel(error.code.into());
        body.error(error.clone());
    }
}

impl<T: Transport<StreamWriter: GetStreamId>> WriteRequest for ArcH3WriteStream<T> {
    async fn write_request(mut self, mut request: Request<Write>, qpack: ArcQpack) -> Result<()> {
        request.head_ready().await;
        let (method, fields) = request.method_and_fields();
        async {
            self.write_head(&qpack, fields, &request.body).await?;
            if method == Method::GET {
                request
                    .body
                    .shutdown()
                    .await
                    .map_err(Error::from_stream_io)?;
            } else {
                self.write_body(&qpack, &request.body, &request.trailers)
                    .await?;
            }
            self.shutdown().await.map_err(Error::from_stream_io)
        }
        .await
        .inspect_err(|error| self.fail(&request.body, error))
    }
}

impl<T: Transport<StreamWriter: GetStreamId>> WriteResponse for ArcH3WriteStream<T> {
    async fn write_response(
        mut self,
        mut response: Response<Write>,
        method: Method,
        qpack: ArcQpack,
    ) -> Result<()> {
        response.head_ready().await;
        let (status, fields) = response.status_and_fields();
        async {
            self.write_head(&qpack, fields, &response.body).await?;
            if matches!(method, Method::HEAD | Method::OPTIONS)
                || status.is_informational()
                || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
            {
                response
                    .body
                    .shutdown()
                    .await
                    .map_err(Error::from_stream_io)?;
            } else {
                self.write_body(&qpack, &response.body, &response.trailers)
                    .await?;
            }
            self.shutdown().await.map_err(Error::from_stream_io)
        }
        .await
        .inspect_err(|error| self.fail(&response.body, error))
    }
}
