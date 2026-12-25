//! Each operation drives one half of a request stream to completion.
mod read;
mod write;

use crate::{
    ArcHead, ArcQpack, Result,
    core::{Read, Write, request::Request, response::Response},
};

pub(crate) trait ReadRequest {
    fn read_request(
        self,
        request: Request<Read>,
        qpack: ArcQpack,
    ) -> impl Future<Output = Result<()>> + Send;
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

fn response_body_allowed(method: &http::Method, status: http::StatusCode) -> bool {
    method != http::Method::HEAD
        && !status.is_informational()
        && status != http::StatusCode::NO_CONTENT
        && status != http::StatusCode::NOT_MODIFIED
}
