//! Each operation drives one half of a request stream to completion.
mod read;
mod write;

use http::{HeaderMap, Method, StatusCode, header::CONTENT_LENGTH};

use crate::{
    ArcHead, ArcQpack, FutureResult, H3ErrorCode, Result,
    core::{Read, Write, request::Request, response::Response},
};

pub(crate) trait ReadRequest {
    fn read_request(self, request: Request<Read>, qpack: ArcQpack) -> impl Future<Output = Result<()>> + Send;
}

pub(crate) trait ReadResponse {
    fn read_response(
        self,
        response: Response<Read>,
        request: ArcHead<http::request::Parts>,
        qpack: ArcQpack,
    ) -> impl Future<Output = Result<()>> + Send;
}

pub(crate) trait WriteRequest {
    fn write_request(
        self,
        request: Request<Write>,
        qpack: ArcQpack,
        extended_connect: FutureResult<bool>,
    ) -> impl Future<Output = Result<()>> + Send;
}

pub(crate) trait WriteResponse {
    fn write_response(
        self,
        response: Response<Write>,
        request: ArcHead<http::request::Parts>,
        qpack: ArcQpack,
    ) -> impl Future<Output = Result<()>> + Send;
}

enum BodyLength {
    // Unlike Remaining(0), these messages cannot carry DATA or trailers.
    NoBody,
    Unknown,
    Remaining(u64),
}

impl BodyLength {
    fn parse(headers: &HeaderMap) -> Result<Self> {
        let mut values = headers.get_all(CONTENT_LENGTH).iter();
        let Some(value) = values.next() else {
            return Ok(Self::Unknown);
        };
        if values.next().is_some() {
            return Err(H3ErrorCode::MessageError.stream("duplicate Content-Length"));
        }
        // Rust accepts a leading '+' for unsigned integers. HTTP only allows digits.
        let length = value
            .to_str()
            .ok()
            .filter(|s| !s.starts_with('+'))
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| H3ErrorCode::MessageError.stream("invalid Content-Length"))?;
        Ok(Self::Remaining(length))
    }

    fn request(head: &http::request::Parts) -> Result<Self> {
        let length = Self::parse(&head.headers)?;
        if head.method == Method::CONNECT {
            // The request has no content. Subsequent DATA belongs to the tunnel.
            length.finish()?;
            return Ok(Self::Unknown);
        }
        Ok(length)
    }

    fn response(method: &Method, head: &http::response::Parts) -> Result<Self> {
        let tunnel = method == Method::CONNECT && head.status.is_success();
        if tunnel || head.status.is_informational() || head.status == StatusCode::NO_CONTENT {
            if head.headers.contains_key(CONTENT_LENGTH) {
                return Err(H3ErrorCode::MessageError.stream("Content-Length is forbidden in this response"));
            }
            return Ok(if tunnel { Self::Unknown } else { Self::NoBody });
        }
        let length = Self::parse(&head.headers)?;
        if method == Method::HEAD || head.status == StatusCode::NOT_MODIFIED {
            // Content-Length describes the selected representation, not the DATA on this stream.
            return Ok(Self::NoBody);
        }
        Ok(length)
    }

    fn consume(&mut self, len: usize) -> Result<()> {
        if let Self::Remaining(remaining) = self {
            *remaining = remaining
                .checked_sub(len as u64)
                .ok_or_else(|| H3ErrorCode::MessageError.stream("DATA exceeds Content-Length"))?;
        }
        Ok(())
    }

    fn finish(&self) -> Result<()> {
        if matches!(self, Self::Remaining(1..)) {
            return Err(H3ErrorCode::MessageError.stream("body shorter than Content-Length"));
        }
        Ok(())
    }
}
