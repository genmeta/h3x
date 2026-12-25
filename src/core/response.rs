use std::marker::PhantomData;

use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use qtransport::{GetStreamId, StreamId};

use super::{
    Read, Write,
    head::{self, ArcHead},
    trailers::Trailers,
};
use crate::{ArcWndBuf, H3Error, H3ErrorCode, Result, qpack::Field};

#[derive(Debug)]
pub struct Response<IO> {
    stream_id: StreamId,
    pub(crate) head: ArcHead<http::response::Parts>,
    pub(crate) body: ArcWndBuf,
    pub(crate) trailers: Trailers,
    _io: PhantomData<IO>,
}

impl<IO> GetStreamId for Response<IO> {
    fn stream_id(&self) -> StreamId {
        self.stream_id
    }
}

impl<IO> Response<IO> {
    /// Build a response from its metadata and shared streaming body.
    pub fn from_parts(
        stream_id: StreamId,
        mut head: http::response::Parts,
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

    /// Wait for this response's head to be submitted.
    pub fn head_ready(&self) -> ArcHead<http::response::Parts> {
        self.head.clone()
    }

    /// Split this response into its metadata and shared streaming body.
    pub fn into_parts(self) -> Result<(http::response::Parts, ArcWndBuf)> {
        let mut head = self.head.into_inner()?;
        head.extensions.insert(self.trailers);
        Ok((head, self.body))
    }

    pub fn status(&self) -> Result<StatusCode> {
        self.head.map(|head| head.status)
    }

    pub fn headers(&self) -> Result<HeaderMap> {
        self.head.map(|head| head.headers.clone())
    }

    /// Convert response metadata to QPACK fields.
    pub(crate) fn status_and_fields(&self) -> Result<(StatusCode, Vec<Field>)> {
        self.head.map(|head| {
            let fields = head::fields(
                [(b":status".as_slice(), Some(head.status.as_str()))],
                &head.headers,
            );
            (head.status, fields)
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

impl Response<Write> {
    pub(crate) fn from_http(stream_id: StreamId, response: http::Response<ArcWndBuf>) -> Self {
        let (mut head, body) = response.into_parts();
        head.version = http::Version::HTTP_3;
        Self::from_parts(stream_id, head, body)
    }

    pub fn set_status(&self, status: StatusCode) -> &Self {
        self.head.map_inplace(|head| head.status = status);
        self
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

impl Response<Read> {
    pub(crate) fn parse_head(fields: Vec<Field>) -> Result<http::response::Parts> {
        let mut status = None;

        let mut response = http::Response::new(());

        for field in fields {
            if field.name.iter().any(u8::is_ascii_uppercase) {
                return Err(H3ErrorCode::MessageError.stream("uppercase field name"));
            }
            if !response.headers().is_empty() && field.name.starts_with(b":") {
                return Err(
                    H3ErrorCode::MessageError.stream("pseudo-header after regular header field")
                );
            }
            match field.name.as_ref() {
                b":status" => {
                    let value = StatusCode::from_bytes(&field.value)
                        .map_err(|_| H3ErrorCode::MessageError.stream("invalid :status"))?;
                    if status.replace(value).is_some() {
                        return Err(H3ErrorCode::MessageError.stream("duplicate :status"));
                    }
                }
                name if name.starts_with(b":") => {
                    return Err(
                        H3ErrorCode::MessageError.stream("undefined response pseudo-header")
                    );
                }
                name => {
                    let name = HeaderName::from_bytes(name)
                        .map_err(|_| H3ErrorCode::MessageError.stream("invalid header name"))?;
                    let mut value = HeaderValue::from_bytes(&field.value)
                        .map_err(|_| H3ErrorCode::MessageError.stream("invalid header value"))?;
                    value.set_sensitive(field.never_index);
                    response.headers_mut().append(name, value);
                }
            }
        }

        *response.status_mut() =
            status.ok_or_else(|| H3ErrorCode::MessageError.stream("missing or invalid :status"))?;
        *response.version_mut() = http::Version::HTTP_3;
        Ok(response.into_parts().0)
    }
}

impl<IO> TryFrom<Response<IO>> for http::Response<ArcWndBuf> {
    type Error = H3Error;

    fn try_from(response: Response<IO>) -> Result<Self> {
        let (head, body) = response.into_parts()?;
        Ok(Self::from_parts(head, body))
    }
}
