use std::{marker::PhantomData, sync::Arc};

use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Uri,
    header::HOST,
    uri::{self, Authority, PathAndQuery, Scheme},
};
use qtransport::{GetStreamId, StreamId};

use super::{
    Read, Write,
    head::{self, ArcHead, Safe},
    trailers::Trailers,
};
use crate::{ArcWndBuf, H3Error, H3ErrorCode, Result, qpack::Field};

#[derive(Debug)]
pub struct Request<IO> {
    stream_id: StreamId,
    pub(crate) bound_authority: Option<Authority>,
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
    pub fn from_parts(stream_id: StreamId, mut head: http::request::Parts, body: ArcWndBuf) -> Self {
        let trailers = head.extensions.remove::<Trailers>().unwrap_or_default();
        Self { stream_id, bound_authority: None, head: ArcHead::new(head), body, trailers, _io: PhantomData }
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
        self.head.map(|head| head.uri.authority().map_or("", Authority::as_str).to_owned())
    }

    pub fn path(&self) -> Result<String> {
        self.head.map(|head| head.uri.path_and_query().map_or("", PathAndQuery::as_str).to_owned())
    }

    pub fn scheme(&self) -> Result<String> {
        self.head.map(|head| head.uri.scheme_str().unwrap_or("").to_owned())
    }

    pub fn headers(&self) -> Result<HeaderMap> {
        self.head.map(|head| head.headers.clone())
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
            bound_authority: self.bound_authority.clone(),
            head: self.head.clone(),
            body: self.body.clone(),
            trailers: self.trailers.clone(),
            _io: PhantomData,
        }
    }
}

// RFC 3986 §§3.3–3.4. PathAndQuery also accepts unescaped characters and a bare query.
fn valid_path(path: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") {
        return false;
    }
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            if !(0..2).all(|_| bytes.next().is_some_and(|b| b.is_ascii_hexdigit())) {
                return false;
            }
        } else if !byte.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?".contains(&byte) {
            return false;
        }
    }
    true
}

pub(crate) fn valid_authority(authority: &Authority) -> bool {
    if authority.as_str().contains('@') {
        return false;
    }
    let host = authority.host();
    if host.is_empty() {
        return false;
    }
    if host.contains(['[', ']']) {
        let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return false;
        };
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
    }
    // Authority::port() alone cannot distinguish an absent port from an invalid one.
    let suffix = &authority.as_str()[host.len()..];
    suffix.is_empty()
        || suffix.strip_prefix(':').is_some_and(|port| !port.starts_with('+') && port.parse::<u16>().is_ok())
}

pub(crate) fn validate_target(head: &http::request::Parts, bound: Option<&Authority>) -> Result<()> {
    let uri = &head.uri;
    let authority = uri.authority().ok_or_else(|| H3ErrorCode::MessageError.stream("missing request authority"))?;
    let mut hosts = head.headers.get_all(HOST).iter();
    if let Some(host) = hosts.next()
        && (hosts.next().is_some() || !host.as_bytes().eq_ignore_ascii_case(authority.as_str().as_bytes()))
    {
        return Err(H3ErrorCode::MessageError.stream("duplicate or conflicting Host"));
    }
    if !valid_authority(authority) {
        return Err(H3ErrorCode::MessageError.stream("invalid request authority"));
    }

    let protocol = head.extensions.get::<Arc<str>>().map(AsRef::as_ref);
    if head.method == Method::CONNECT && protocol.is_none() {
        if authority.port().is_none() || uri.scheme().is_some() || uri.path_and_query().is_some() {
            return Err(H3ErrorCode::MessageError.stream("CONNECT requires only host:port"));
        }
        return Ok(());
    }
    let scheme = uri.scheme_str().ok_or_else(|| H3ErrorCode::MessageError.stream("missing :scheme"))?;
    if let Some(bound) = bound
        && (scheme != "https"
            || !authority.host().eq_ignore_ascii_case(bound.host())
            || authority.port_u16().unwrap_or(443) != bound.port_u16().unwrap_or(443))
    {
        return Err(H3ErrorCode::MessageError.stream("request target outside the connection origin"));
    }
    if !scheme.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        || !scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return Err(H3ErrorCode::MessageError.stream("invalid :scheme"));
    }
    let path = uri.path_and_query().ok_or_else(|| H3ErrorCode::MessageError.stream("missing :path"))?.as_str();
    if !valid_path(path) && !(head.method == Method::OPTIONS && path == "*") {
        return Err(H3ErrorCode::MessageError.stream("invalid :path"));
    }
    if let Some(protocol) = protocol {
        if head.method != Method::CONNECT
            || protocol.is_empty()
            || !protocol.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(H3ErrorCode::MessageError.stream("invalid :protocol"));
        }
        if protocol == "websocket" && !matches!(scheme, "http" | "https") {
            return Err(H3ErrorCode::MessageError.stream("invalid WebSocket :scheme"));
        }
    }
    Ok(())
}

pub(crate) fn fields(head: &http::request::Parts) -> impl Iterator<Item = Field<&[u8]>> {
    let pseudo: [(&[u8], Option<&str>); 5] = [
        (b":method", Some(head.method.as_str())),
        (b":scheme", head.uri.scheme_str()),
        (b":authority", head.uri.authority().map(Authority::as_str)),
        (b":path", head.uri.path_and_query().map(PathAndQuery::as_str)),
        (b":protocol", head.extensions.get::<Arc<str>>().map(AsRef::as_ref)),
    ];
    head::fields(pseudo, &head.headers)
}

impl Request<Write> {
    pub(crate) fn from_http(stream_id: StreamId, request: http::Request<ArcWndBuf>, authority: Authority) -> Self {
        let (mut head, body) = request.into_parts();
        head.version = http::Version::HTTP_3;
        Self::normalize_target(&mut head, Some(&authority));
        let mut request = Self::from_parts(stream_id, head, body);
        request.bound_authority = Some(authority);
        request
    }

    fn normalize_target(head: &mut http::request::Parts, bound: Option<&Authority>) {
        let authority = bound.filter(|_| head.uri.authority().is_none());
        let websocket =
            head.method == Method::CONNECT && head.extensions.get::<Arc<str>>().map(AsRef::as_ref) == Some("websocket");
        let scheme = match head.uri.scheme_str() {
            Some("ws") if websocket => Some(Scheme::HTTP),
            Some("wss") if websocket => Some(Scheme::HTTPS),
            _ => None,
        };
        // A URI like https://example.org?q=1 needs a leading slash in :path.
        let path = head
            .uri
            .path_and_query()
            .filter(|path| path.as_str().starts_with('?'))
            .and_then(|path| PathAndQuery::try_from(format!("/{}", path.as_str())).ok());
        if authority.is_some() || scheme.is_some() || path.is_some() {
            let mut uri = std::mem::take(&mut head.uri).into_parts();
            if let Some(authority) = authority {
                uri.authority = Some(authority.clone());
                uri.scheme = Some(Scheme::HTTPS);
            } else if let Some(scheme) = scheme {
                uri.scheme = Some(scheme);
            }
            uri.path_and_query = Some(path.or(uri.path_and_query).unwrap_or_else(|| PathAndQuery::from_static("/")));
            head.uri = Uri::from_parts(uri).expect("existing URI components remain valid");
        }
    }

    pub(crate) fn head_map_replace(&self, f: impl FnOnce(&mut http::request::Parts)) -> &Self {
        self.head.map_inplace(|head| {
            f(head);
            Self::normalize_target(head, self.bound_authority.as_ref());
        });
        self
    }

    pub fn set_method(&self, method: Method) -> &Self {
        self.head_map_replace(|head| head.method = method)
    }

    pub fn set_uri(&self, uri: Uri) -> &Self {
        self.head_map_replace(|head| head.uri = uri)
    }

    pub fn set_protocol(&self, protocol: &str) -> &Self {
        self.head_map_replace(|head| {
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
    pub(crate) fn parse_head(fields: &mut dyn Iterator<Item = Field>) -> Result<http::request::Parts> {
        let mut method = None;
        let mut uri = uri::Parts::default();
        let mut request = http::Request::new(());

        for field in fields {
            if !request.headers().is_empty() && field.name.starts_with(b":") {
                return Err(H3ErrorCode::MessageError.stream("pseudo-header after regular header field"));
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
                    let value = Scheme::try_from(field.value.as_ref())
                        .map_err(|_| H3ErrorCode::MessageError.stream("invalid :scheme"))?;
                    if uri.scheme.replace(value).is_some() {
                        return Err(H3ErrorCode::MessageError.stream("duplicate :scheme"));
                    }
                }
                b":authority" => {
                    let value = Authority::from_maybe_shared(field.value)
                        .map_err(|_| H3ErrorCode::MessageError.stream("invalid :authority"))?;
                    if uri.authority.replace(value).is_some() {
                        return Err(H3ErrorCode::MessageError.stream("duplicate :authority"));
                    }
                }
                b":path" => {
                    // PathAndQuery silently strips fragments.
                    if field.value.contains(&b'#') {
                        return Err(H3ErrorCode::MessageError.stream("fragment in :path"));
                    }
                    let value = PathAndQuery::from_maybe_shared(field.value)
                        .map_err(|_| H3ErrorCode::MessageError.stream("invalid :path"))?;
                    if uri.path_and_query.replace(value).is_some() {
                        return Err(H3ErrorCode::MessageError.stream("duplicate :path"));
                    }
                }
                b":protocol" => {
                    let value = std::str::from_utf8(&field.value)
                        .map_err(|_| H3ErrorCode::MessageError.stream("invalid :protocol"))?;
                    if request.extensions_mut().insert(Arc::<str>::from(value)).is_some() {
                        return Err(H3ErrorCode::MessageError.stream("duplicate :protocol"));
                    }
                }
                name if name.starts_with(b":") => {
                    return Err(H3ErrorCode::MessageError.stream("undefined request pseudo-header"));
                }
                _ => Safe::Request.append(request.headers_mut(), field)?,
            }
        }

        let method = method.ok_or_else(|| H3ErrorCode::MessageError.stream("missing or invalid :method"))?;

        if method != Method::CONNECT
            && uri.authority.is_none()
            && let Some(host) = request.headers().get(HOST)
        {
            uri.authority = Some(
                Authority::try_from(host.as_bytes()).map_err(|_| H3ErrorCode::MessageError.stream("invalid Host"))?,
            );
        }
        *request.method_mut() = method;
        *request.uri_mut() =
            Uri::from_parts(uri).map_err(|_| H3ErrorCode::MessageError.stream("invalid request URI"))?;
        *request.version_mut() = http::Version::HTTP_3;
        let (head, _) = request.into_parts();
        validate_target(&head, None)?;
        Ok(head)
    }
}

impl<IO> TryFrom<Request<IO>> for http::Request<ArcWndBuf> {
    type Error = H3Error;

    fn try_from(request: Request<IO>) -> Result<Self> {
        let (head, body) = request.into_parts()?;
        Ok(Self::from_parts(head, body))
    }
}
