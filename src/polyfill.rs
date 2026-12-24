//! Standard HTTP message and streaming body adapters for Axum, Wasmtime and ESP.
//!
//! Keep a clone of the native message if you might abandon the operation.
//! You must call `stop` on it before discarding an unread body or `cancel` before
//! dropping an unfinished write future. Writes complete at local body EOF.
use http::{Method, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use tokio::io::AsyncWriteExt;

use crate::{ArcWndBuf, H3Error, H3ErrorCode, Read, Request, Response, Result, Trailers, Write};

pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;
pub type Body = http_body_util::combinators::UnsyncBoxBody<bytes::Bytes, BoxError>;

pub trait ReadRequest: Sized + Send {
    fn read_request(self) -> impl Future<Output = Result<http::Request<Body>>> + Send;
}

/// Send a request with any `http_body::Body<Data = Bytes>` or a shared body window.
/// `http_body_util::Empty<Bytes>` sends headers and finishes the write direction.
/// Standard bodies are consumed directly, including bodies that are not `Unpin`.
pub trait WriteRequest<B = Body>: Sized + Send {
    fn write_request(self, request: http::Request<B>) -> impl Future<Output = Result<()>> + Send;
}

pub trait ReadResponse: Sized + Send {
    /// Read the final response, allowing request upload to continue independently.
    fn read_response(
        self,
        method: http::Method,
    ) -> impl Future<Output = Result<http::Response<Body>>> + Send;
}

pub trait WriteResponse: Sized + Send {
    fn write_response(
        self,
        response: http::Response<Body>,
        method: http::Method,
    ) -> impl Future<Output = Result<()>> + Send;
}

impl ReadRequest for Request<Read> {
    async fn read_request(self) -> Result<http::Request<Body>> {
        self.head_ready().await?;
        Ok(http::Request::from_parts(
            self.head.into_inner(),
            incoming_body(self.body, self.trailers),
        ))
    }
}

impl<B> WriteRequest<B> for Request<Write>
where
    B: http_body::Body<Data = bytes::Bytes> + Send,
    B::Error: Into<BoxError>,
{
    async fn write_request(mut self, request: http::Request<B>) -> Result<()> {
        let (mut head, source) = request.into_parts();
        head.version = http::Version::HTTP_3;
        Self::normalize_websocket_scheme(&mut head);
        let method = head.method.clone();
        *self.head.lock() = head;
        self.head_ready().submit();
        if method == Method::GET {
            drop(source);
            return self.body.shutdown().await.map_err(H3Error::from_stream_io);
        }
        send_body(source, self.body, self.trailers).await
    }
}

impl WriteRequest<ArcWndBuf> for Request<Write> {
    async fn write_request(self, request: http::Request<ArcWndBuf>) -> Result<()> {
        let (mut head, source) = request.into_parts();
        let trailers = head.extensions.remove::<Trailers>().unwrap_or_default();
        self.write_request(http::Request::from_parts(
            head,
            incoming_body(source, trailers),
        ))
        .await
    }
}

impl ReadResponse for Response<Read> {
    async fn read_response(self, _method: Method) -> Result<http::Response<Body>> {
        self.head_ready().await?;
        Ok(http::Response::from_parts(
            self.head.into_inner(),
            incoming_body(self.body, self.trailers),
        ))
    }
}

impl WriteResponse for Response<Write> {
    async fn write_response(
        mut self,
        response: http::Response<Body>,
        method: Method,
    ) -> Result<()> {
        let (mut head, source) = response.into_parts();
        head.version = http::Version::HTTP_3;
        let status = head.status;
        *self.head.lock() = head;
        self.head_ready().submit();
        if matches!(method, Method::HEAD | Method::OPTIONS)
            || status.is_informational()
            || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
        {
            drop(source);
            return self.body.shutdown().await.map_err(H3Error::from_stream_io);
        }
        send_body(source, self.body, self.trailers).await
    }
}

fn incoming_body(window: ArcWndBuf, trailers: Trailers) -> Body {
    let frames = async_stream::try_stream! {
        loop {
            let bytes = window.read_chunk(crate::frame::MAX_DATA_CHUNK)
                .await.map_err(H3Error::from_stream_io)?;
            if bytes.is_empty() { break; }
            yield http_body::Frame::data(bytes);
        }

        let fields = trailers.headers();
        if !fields.is_empty() { yield http_body::Frame::trailers(fields); }
    };
    StreamBody::new(frames)
        .map_err(|error: H3Error| -> BoxError { Box::new(error) })
        .boxed_unsync()
}

async fn send_body<B>(source: B, mut window: ArcWndBuf, trailers: Trailers) -> Result<()>
where
    B: http_body::Body<Data = bytes::Bytes>,
    B::Error: Into<BoxError>,
{
    let mut source = std::pin::pin!(source);
    let mut has_trailers = false;
    loop {
        let frame = match source.frame().await {
            Some(frame) => frame.map_err(|source| {
                let error = H3ErrorCode::RequestCancelled
                    .stream("outgoing body failed")
                    .with_source(source.into());
                window.error(error.clone());
                error
            })?,
            None => break,
        };
        if has_trailers {
            let error = H3ErrorCode::MessageError.stream("body frame after trailers");
            window.error(error.clone());
            return Err(error);
        }
        match frame.into_data() {
            Ok(data) => window
                .write_bytes(data)
                .await
                .map_err(H3Error::from_stream_io)?,
            Err(frame) => {
                if let Ok(fields) = frame.into_trailers() {
                    has_trailers = true;
                    for (name, value) in &fields {
                        trailers.append(name.clone(), value.clone());
                    }
                }
            }
        }
    }
    // Publish EOF only after all trailer fields have been installed.
    window.shutdown().await.map_err(H3Error::from_stream_io)
}
