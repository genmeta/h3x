use std::{
    future::Future,
    io,
    marker::PhantomData,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use qtransport::{CancelStream, GetStreamId, StopSending, StreamId, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    Read, Write,
    head::{ArcHead, ArcHeadReady},
    trailers::Trailers,
};
use crate::{ArcWndBuf, Body, ErrorCode, Result, qpack::Field};

/// An HTTP request and its shared streaming body.
#[derive(Debug)]
pub struct Request<IO> {
    stream_id: StreamId,
    pub(crate) head: ArcHead<http::request::Parts>,
    head_ready: ArcHeadReady,
    pub(crate) body: ArcWndBuf,
    pub(crate) trailers: Trailers,
    _io: PhantomData<IO>,
}

impl<IO> GetStreamId for Request<IO> {
    fn stream_id(&self) -> StreamId {
        self.stream_id
    }
}

impl<IO> Request<IO> {
    /// Build a request from its metadata and shared streaming body.
    pub fn from_parts(
        stream_id: StreamId,
        mut head: http::request::Parts,
        body: ArcWndBuf,
    ) -> Self {
        let trailers = head.extensions.remove::<Trailers>().unwrap_or_default();
        Self {
            stream_id,
            head: ArcHead::new(head),
            head_ready: ArcHeadReady::default(),
            body,
            trailers,
            _io: PhantomData,
        }
    }

    /// Wait for this request's head to be submitted.
    pub fn head_ready(&self) -> ArcHeadReady {
        self.head_ready.clone()
    }

    /// Split this request into its metadata and shared streaming body.
    pub fn into_parts(self) -> (http::request::Parts, ArcWndBuf) {
        let mut head = self.head.into_inner();
        head.extensions.insert(self.trailers);
        (head, self.body)
    }

    pub fn method(&self) -> Method {
        self.head.lock().method.clone()
    }

    pub fn uri(&self) -> Uri {
        self.head.lock().uri.clone()
    }

    pub fn protocol(&self) -> Option<Arc<str>> {
        self.head.lock().extensions.get::<Arc<str>>().cloned()
    }

    pub fn authority(&self) -> String {
        self.head
            .lock()
            .uri
            .authority()
            .map_or("", http::uri::Authority::as_str)
            .to_owned()
    }

    pub fn path(&self) -> String {
        self.head
            .lock()
            .uri
            .path_and_query()
            .map_or("", http::uri::PathAndQuery::as_str)
            .to_owned()
    }

    pub fn scheme(&self) -> String {
        self.head.lock().uri.scheme_str().unwrap_or("").to_owned()
    }

    pub fn headers(&self) -> HeaderMap {
        self.head.lock().headers.clone()
    }

    /// Read pseudo-headers and regular fields under the same lock.
    pub(crate) fn fields(&self) -> Vec<Field> {
        self.method_and_fields().1
    }

    pub(crate) fn method_and_fields(&self) -> (Method, Vec<Field>) {
        let head = self.head.lock();
        let pseudo: [(&[u8], Option<&str>); 5] = [
            (b":method", Some(head.method.as_str())),
            (b":scheme", head.uri.scheme_str()),
            (
                b":authority",
                head.uri.authority().map(http::uri::Authority::as_str),
            ),
            (
                b":path",
                head.uri
                    .path_and_query()
                    .map(http::uri::PathAndQuery::as_str),
            ),
            (
                b":protocol",
                head.extensions.get::<Arc<str>>().map(AsRef::as_ref),
            ),
        ];
        (head.method.clone(), super::fields(pseudo, &head.headers))
    }

    pub fn body(&self) -> &ArcWndBuf {
        &self.body
    }

    pub fn into_body(self) -> ArcWndBuf {
        self.body
    }

    /// Return a snapshot of the trailer fields.
    ///
    /// Incoming trailers are complete after the body reaches EOF.
    pub fn trailers(&self) -> HeaderMap {
        self.trailers.headers()
    }
}

impl<IO> Clone for Request<IO> {
    fn clone(&self) -> Self {
        Self {
            stream_id: self.stream_id,
            head: self.head.clone(),
            head_ready: self.head_ready.clone(),
            body: self.body.clone(),
            trailers: self.trailers.clone(),
            _io: PhantomData,
        }
    }
}

impl Request<Write> {
    pub(crate) fn from_http(stream_id: StreamId, request: http::Request<ArcWndBuf>) -> Self {
        let (mut head, body) = request.into_parts();
        head.version = http::Version::HTTP_3;
        Self::normalize_websocket_scheme(&mut head);
        Self::from_parts(stream_id, head, body)
    }

    fn normalize_websocket_scheme(head: &mut http::request::Parts) {
        if head.method != Method::CONNECT
            || head.extensions.get::<Arc<str>>().map(AsRef::as_ref) != Some("websocket")
        {
            return;
        }
        let Some(scheme) = head.uri.scheme_str() else {
            return;
        };
        let scheme = match scheme {
            "ws" => "http",
            "wss" => "https",
            _ => return,
        };
        let mut uri = Uri::builder().scheme(scheme);
        if let Some(authority) = head.uri.authority() {
            uri = uri.authority(authority.clone());
        }
        if let Some(path) = head.uri.path_and_query() {
            uri = uri.path_and_query(path.clone());
        }
        head.uri = uri.build().expect("existing URI components remain valid");
    }

    fn update_target(&mut self, update: impl FnOnce(&mut http::request::Parts)) -> &mut Self {
        let mut head = self.head.lock();
        update(&mut head);
        Self::normalize_websocket_scheme(&mut head);
        drop(head);
        self
    }

    pub fn set_method(&mut self, method: Method) -> &mut Self {
        self.update_target(|head| head.method = method)
    }

    pub fn set_uri(&mut self, uri: Uri) -> &mut Self {
        self.update_target(|head| head.uri = uri)
    }

    pub fn set_protocol(&mut self, protocol: &str) -> &mut Self {
        self.update_target(|head| {
            head.extensions.insert(Arc::<str>::from(protocol));
        })
    }

    pub fn set_header(&mut self, name: HeaderName, value: HeaderValue) -> &mut Self {
        self.head.lock().headers.insert(name, value);
        self
    }

    pub fn append_header(&mut self, name: HeaderName, value: HeaderValue) -> &mut Self {
        self.head.lock().headers.append(name, value);
        self
    }

    /// Set an outgoing trailer field.
    ///
    /// All trailers must be set before the body is shut down.
    pub fn set_trailer(&self, name: HeaderName, value: HeaderValue) -> &Self {
        self.trailers.set(name, value);
        self
    }

    /// Append an outgoing trailer field without replacing existing values.
    ///
    /// All trailers must be appended before the body is shut down.
    pub fn append_trailer(&self, name: HeaderName, value: HeaderValue) -> &Self {
        self.trailers.append(name, value);
        self
    }
}

impl Request<Read> {
    pub(crate) fn from_fields(
        stream_id: StreamId,
        fields: Vec<Field>,
        body: ArcWndBuf,
    ) -> Result<Self> {
        Ok(Self::from_parts(stream_id, Self::parse_head(fields)?, body))
    }

    pub(crate) fn parse_head(fields: Vec<Field>) -> Result<http::request::Parts> {
        let mut method = None;
        let mut scheme = None;
        let mut authority = None;
        let mut path = None;
        let mut protocol = None;
        let mut request = http::Request::new(());

        for field in fields {
            if !request.headers().is_empty() && field.name.starts_with(b":") {
                return Err(
                    ErrorCode::MessageError.stream("pseudo-header after regular header field")
                );
            }
            match field.name.as_ref() {
                b":method" => {
                    let value = Method::from_bytes(&field.value)
                        .map_err(|_| ErrorCode::MessageError.stream("invalid :method"))?;
                    if method.replace(value).is_some() {
                        return Err(ErrorCode::MessageError.stream("duplicate :method"));
                    }
                }
                b":scheme" => {
                    let value = std::str::from_utf8(&field.value)
                        .map_err(|_| ErrorCode::MessageError.stream("invalid :scheme"))?
                        .to_owned();
                    if scheme.replace(value).is_some() {
                        return Err(ErrorCode::MessageError.stream("duplicate :scheme"));
                    }
                }
                b":authority" => {
                    let value = std::str::from_utf8(&field.value)
                        .map_err(|_| ErrorCode::MessageError.stream("invalid :authority"))?
                        .to_owned();
                    if authority.replace(value).is_some() {
                        return Err(ErrorCode::MessageError.stream("duplicate :authority"));
                    }
                }
                b":path" => {
                    let value = std::str::from_utf8(&field.value)
                        .map_err(|_| ErrorCode::MessageError.stream("invalid :path"))?
                        .to_owned();
                    if path.replace(value).is_some() {
                        return Err(ErrorCode::MessageError.stream("duplicate :path"));
                    }
                }
                b":protocol" => {
                    let value = std::str::from_utf8(&field.value)
                        .map_err(|_| ErrorCode::MessageError.stream("invalid :protocol"))?
                        .to_owned();
                    if protocol.replace(value).is_some() {
                        return Err(ErrorCode::MessageError.stream("duplicate :protocol"));
                    }
                }
                name if name.starts_with(b":") => {
                    return Err(ErrorCode::MessageError.stream("undefined request pseudo-header"));
                }
                name => {
                    let name = HeaderName::from_lowercase(name)
                        .map_err(|_| ErrorCode::MessageError.stream("invalid header name"))?;
                    let mut value = HeaderValue::from_bytes(&field.value)
                        .map_err(|_| ErrorCode::MessageError.stream("invalid header value"))?;
                    value.set_sensitive(field.never_index);
                    request.headers_mut().append(name, value);
                }
            }
        }

        let method =
            method.ok_or_else(|| ErrorCode::MessageError.stream("missing or invalid :method"))?;

        let mut uri = Uri::builder();
        if let Some(scheme) = &scheme {
            uri = uri.scheme(scheme.as_str());
        }
        if let Some(authority) = &authority {
            uri = uri.authority(authority.as_str());
        }
        if let Some(path) = &path {
            uri = uri.path_and_query(path.as_str());
        }
        *request.method_mut() = method;
        *request.uri_mut() = uri
            .build()
            .map_err(|_| ErrorCode::MessageError.stream("invalid request URI"))?;
        *request.version_mut() = http::Version::HTTP_3;
        if let Some(protocol) = protocol {
            request.extensions_mut().insert(Arc::<str>::from(protocol));
        }
        Ok(request.into_parts().0)
    }
}

impl<IO> From<Request<IO>> for http::Request<ArcWndBuf> {
    fn from(request: Request<IO>) -> Self {
        let (head, body) = request.into_parts();
        Self::from_parts(head, body)
    }
}

impl AsyncRead for Request<Read> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.body).poll_read(cx, buf)
    }
}

impl AsyncWrite for Request<Write> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !buf.is_empty() {
            self.head_ready.submit();
        }
        Pin::new(&mut self.body).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.head_ready.submit();
        Pin::new(&mut self.body).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.head_ready.submit();
        Pin::new(&mut self.body).poll_shutdown(cx)
    }
}

impl StopSending for Request<Read> {
    fn stop(&mut self, error_code: VarInt) {
        self.body.stop(error_code);
    }
}

impl CancelStream for Request<Write> {
    fn cancel(&mut self, error_code: VarInt) {
        self.body.cancel(error_code);
        self.head_ready.submit();
    }
}

pub trait ReadRequest: Sized + Send {
    fn read_request(self) -> impl Future<Output = Result<http::Request<Body>>> + Send;
}

/// Send a request with any `http_body::Body<Data = Bytes>` or a shared body window.
/// `http_body_util::Empty<Bytes>` sends headers and finishes the write direction.
/// Standard bodies are consumed directly, including bodies that are not `Unpin`.
pub trait WriteRequest<B = Body>: Sized + Send {
    fn write_request(self, request: http::Request<B>) -> impl Future<Output = Result<()>> + Send;
}
