use std::sync::Arc;

use dmaterial::{CancelStream, GetStreamId};
use http::Method;
use tokio::io::AsyncWriteExt;

use super::{super::ArcH3WriteStream, BodyLength, WriteRequest, WriteResponse};
use crate::{
    ArcHead, ArcQpack, ArcWndBuf, FutureResult, H3Error, H3ErrorCode, Result, Trailers, Transport,
    conn::AddHeader,
    core::{
        Write,
        head::Safe,
        request::{self, Request},
        response::{self, Response},
    },
    frame::MAX_DATA_CHUNK,
};

impl<T: Transport<StreamWriter: GetStreamId>> ArcH3WriteStream<T> {
    async fn write_body(
        &mut self,
        qpack: &ArcQpack,
        body: &mut ArcWndBuf,
        trailers: &Trailers,
        mut length: BodyLength,
    ) -> Result<()> {
        if matches!(length, BodyLength::NoBody) {
            return body.shutdown().await.map_err(H3Error::from_stream_io);
        }
        loop {
            let chunk = body.read_chunk(MAX_DATA_CHUNK).await.map_err(H3Error::from_stream_io)?;
            if chunk.is_empty() {
                break;
            }
            length.consume(chunk.len())?;
            self.write_data_frame(&chunk).await?;
        }
        length.finish()?;
        if matches!(length, BodyLength::Tunnel) {
            return check_tunnel_trailers(trailers);
        }
        self.write_trailer_frame(qpack, trailers).await
    }

    fn fail(&mut self, body: &ArcWndBuf, error: &H3Error) {
        self.cancel(error.code.into());
        body.error(error.clone());
    }
}

async fn wait_for_extended_connect(extended_connect: FutureResult<bool>, body: &ArcWndBuf) -> Result<()> {
    let enabled = tokio::select! {
        biased;
        error = body.cancelled() => return Err(error),
        result = extended_connect => result,
    };
    match enabled {
        Ok(true) => Ok(()),
        Ok(false) => Err(H3ErrorCode::RequestCancelled.stream("peer did not enable Extended CONNECT")),
        Err(Ok(error)) => Err(error),
        Err(Err(_)) => Err(H3ErrorCode::RequestCancelled.stream("SETTINGS wait cancelled")),
    }
}

impl<T: Transport<StreamWriter: GetStreamId>> WriteRequest for ArcH3WriteStream<T> {
    async fn write_request(
        mut self,
        qpack: ArcQpack,
        mut request: Request<Write>,
        extended_connect: FutureResult<bool>,
    ) -> Result<()> {
        async {
            request.head_ready().await?;
            let encode = |head: &http::request::Parts| self.encode_headers(&qpack, || request::fields(head));
            let (length, headers) = request.head.map(|head| -> Result<_> {
                Safe::Request.validate(&head.headers)?;
                request::validate_target(head, request.bound_authority.as_ref())?;
                let mut length = BodyLength::request(head)?;
                if head.method == Method::GET {
                    length.finish()?;
                    length = BodyLength::NoBody;
                }
                if matches!(length, BodyLength::Tunnel) {
                    check_tunnel_trailers(&request.trailers)?;
                    // RFC 9220 §3: defer QPACK until the peer enables Extended CONNECT.
                    if head.extensions.get::<Arc<str>>().is_some() {
                        return Ok((length, None));
                    }
                }
                Ok((length, Some(encode(head)?)))
            })??;
            let headers = match headers {
                Some(headers) => headers,
                None => {
                    wait_for_extended_connect(extended_connect, &request.body).await?;
                    request.head.map(encode)??
                }
            };
            self.write_header_frame(headers).await?;
            self.write_body(&qpack, &mut request.body, &request.trailers, length).await?;
            self.shutdown().await.map_err(H3Error::from_conn_io::<T>)
        }
        .await
        .inspect_err(|error| self.fail(&request.body, error))
    }
}

fn check_tunnel_trailers(trailers: &Trailers) -> Result<()> {
    if !trailers.lock().is_empty() {
        return Err(H3ErrorCode::MessageError.stream("CONNECT tunnel cannot carry trailers"));
    }
    Ok(())
}

impl<T: Transport<StreamWriter: GetStreamId>> WriteResponse for ArcH3WriteStream<T> {
    async fn write_response(
        mut self,
        qpack: ArcQpack,
        mut response: Response<Write>,
        request: ArcHead<http::request::Parts>,
        add_header_cb: AddHeader,
    ) -> Result<()> {
        async {
            response.head_ready().await?;
            let method = request.map(|parts| parts.method.clone())?;
            drop(request);
            let (length, headers) = {
                let mut head = response.head.map(Clone::clone)?;
                add_header_cb(&mut head.headers);
                Safe::Response.validate(&head.headers)?;
                if !(200..=599).contains(&head.status.as_u16()) {
                    return Err(H3ErrorCode::MessageError.stream("expected a final response status"));
                }
                let mut length = BodyLength::response(&method, &head)?;
                if method == Method::OPTIONS {
                    length.finish()?;
                    length = BodyLength::NoBody;
                }
                if matches!(length, BodyLength::Tunnel) {
                    check_tunnel_trailers(&response.trailers)?;
                }
                let headers = self.encode_headers(&qpack, || response::fields(&head))?;
                (length, headers)
            };
            self.write_header_frame(headers).await?;
            self.write_body(&qpack, &mut response.body, &response.trailers, length).await?;
            self.shutdown().await.map_err(H3Error::from_conn_io::<T>)
        }
        .await
        .inspect_err(|error| self.fail(&response.body, error))
    }
}
