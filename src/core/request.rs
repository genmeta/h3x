use std::{marker::PhantomData, sync::Arc};

use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use qtransport::{GetStreamId, StreamId};

use super::{
    Read, Write,
    head::{self, ArcHead},
    trailers::Trailers,
};
use crate::{ArcWndBuf, H3Error, H3ErrorCode, Result, qpack::Field};

#[derive(Debug)]
pub struct Request<IO> {
    stream_id: StreamId,
    pub(crate) head: ArcHead<http::request::Parts>,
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
            body,
            trailers,
            _io: PhantomData,
        }
    }

    /// Wait for this request's head to be submitted.
    pub fn head_ready(&self) -> ArcHead<http::request::Parts> {
        self.head.clone()
    }

    /// Split this request into its metadata and shared streaming body.
    pub fn into_parts(self) -> Result<(http::request::Parts, ArcWndBuf)> {
        let mut head = self.head.into_inner()?;
        head.extensions.insert(self.trailers);
        Ok((head, self.body))
    }

    pub fn method(&self) -> Result<Method> {
        self.head.map(|head| head.method.clone())
    }

    pub fn uri(&self) -> Result<Uri> {
        self.head.map(|head| head.uri.clone())
    }

    pub fn protocol(&self) -> Result<Option<Arc<str>>> {
        self.head.map(|head| head.extensions.get::<Arc<str>>().cloned())
    }

    pub fn authority(&self) -> Result<String> {
        self.head.map(|head| {
            head.uri
                .authority()
                .map_or("", http::uri::Authority::as_str)
                .to_owned()
        })
    }

    pub fn path(&self) -> Result<String> {
        self.head.map(|head| {
            head.uri
                .path_and_query()
                .map_or("", http::uri::PathAndQuery::as_str)
                .to_owned()
        })
    }

    pub fn scheme(&self) -> Result<String> {
        self.head.map(|head| head.uri.scheme_str().unwrap_or("").to_owned())
    }

    pub fn headers(&self) -> Result<HeaderMap> {
        self.head.map(|head| head.headers.clone())
    }

    /// Read pseudo-headers and regular fields under the same lock.
    pub(crate) fn method_and_fields(&self) -> Result<(Method, Vec<Field>)> {
        self.head.map(|head| {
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
            (head.method.clone(), head::fields(pseudo, &head.headers))
        })
    }

    /// Borrow the body window while holding the message handle.
    pub fn body(&self) -> &ArcWndBuf {
        &self.body
    }

    /// Return a snapshot of the trailer fields.
    ///
    /// Incoming trailers are complete after the body reaches EOF.
    pub fn trailers(&self) -> HeaderMap {
        self.trailers.headers()
    }

    // Only the transport can duplicate a message without its application lifetime.
    pub(crate) fn clone(&self) -> Self {
        Self {
            stream_id: self.stream_id,
            head: self.head.clone(),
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

    pub(crate) fn normalize_websocket_scheme(head: &mut http::request::Parts) {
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

    fn head_then(&self, update: impl FnOnce(&mut http::request::Parts)) -> &Self {
        self.head.map_inplace(|head| {
            update(head);
            Self::normalize_websocket_scheme(head);
        });
        self
    }

    pub fn set_method(&self, method: Method) -> &Self {
        self.head_then(|head| head.method = method)
    }

    pub fn set_uri(&self, uri: Uri) -> &Self {
        self.head_then(|head| head.uri = uri)
    }

    pub fn set_protocol(&self, protocol: &str) -> &Self {
        self.head_then(|head| {
            head.extensions.insert(Arc::<str>::from(protocol));
        })
    }

    pub fn set_header(&self, name: HeaderName, value: HeaderValue) -> &Self {
        self.head.map_inplace(|head| {
            head.headers.insert(name, value);
        });
        self
    }

    pub fn append_header(&self, name: HeaderName, value: HeaderValue) -> &Self {
        self.head.map_inplace(|head| {
            head.headers.append(name, value);
        });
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
                    H3ErrorCode::MessageError.stream("pseudo-header after regular header field")
                );
            }
            match field.name.as_ref() {
                b":method" => {
                    let value = Method::from_bytes(&field.value)
                        .map_err(|_| H3ErrorCode::MessageError.stream("invalid :method"))?;
                    if method.replace(value).is_some() {
                        return Err(H3ErrorCode::MessageError.stream("duplicate :method"));
                    }
                }
                b":scheme" => {
                    let value = std::str::from_utf8(&field.value)
                        .map_err(|_| H3ErrorCode::MessageError.stream("invalid :scheme"))?
                        .to_owned();
                    if scheme.replace(value).is_some() {
                        return Err(H3ErrorCode::MessageError.stream("duplicate :scheme"));
                    }
                }
                b":authority" => {
                    let value = std::str::from_utf8(&field.value)
                        .map_err(|_| H3ErrorCode::MessageError.stream("invalid :authority"))?
                        .to_owned();
                    if authority.replace(value).is_some() {
                        return Err(H3ErrorCode::MessageError.stream("duplicate :authority"));
                    }
                }
                b":path" => {
                    let value = std::str::from_utf8(&field.value)
                        .map_err(|_| H3ErrorCode::MessageError.stream("invalid :path"))?
                        .to_owned();
                    if path.replace(value).is_some() {
                        return Err(H3ErrorCode::MessageError.stream("duplicate :path"));
                    }
                }
                b":protocol" => {
                    let value = std::str::from_utf8(&field.value)
                        .map_err(|_| H3ErrorCode::MessageError.stream("invalid :protocol"))?
                        .to_owned();
                    if protocol.replace(value).is_some() {
                        return Err(H3ErrorCode::MessageError.stream("duplicate :protocol"));
                    }
                }
                name if name.starts_with(b":") => {
                    return Err(H3ErrorCode::MessageError.stream("undefined request pseudo-header"));
                }
                name => {
                    let name = HeaderName::from_lowercase(name)
                        .map_err(|_| H3ErrorCode::MessageError.stream("invalid header name"))?;
                    let mut value = HeaderValue::from_bytes(&field.value)
                        .map_err(|_| H3ErrorCode::MessageError.stream("invalid header value"))?;
                    value.set_sensitive(field.never_index);
                    request.headers_mut().append(name, value);
                }
            }
        }

        let method =
            method.ok_or_else(|| H3ErrorCode::MessageError.stream("missing or invalid :method"))?;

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
            .map_err(|_| H3ErrorCode::MessageError.stream("invalid request URI"))?;
        *request.version_mut() = http::Version::HTTP_3;
        if let Some(protocol) = protocol {
            request.extensions_mut().insert(Arc::<str>::from(protocol));
        }
        Ok(request.into_parts().0)
    }
}

impl<IO> TryFrom<Request<IO>> for http::Request<ArcWndBuf> {
    type Error = H3Error;

    fn try_from(request: Request<IO>) -> Result<Self> {
        let (head, body) = request.into_parts()?;
        Ok(Self::from_parts(head, body))
    }
}
