use futures::{StreamExt, stream::FuturesUnordered};
use http::{Method, Uri};
use qtransport::{CancelStream, GetStreamId, StopSending, StreamId};
use tokio::sync::oneshot;

use crate::{
    ArcHeadReady, ArcRequest, ArcResponse, ArcWndBuf, H3Connection, H3Error, H3ErrorCode, Read,
    Result, Transport, Write,
    core::{request::Request, response::Response},
    frame::MAX_DATA_CHUNK,
    stream::{
        ArcH3ReadStream, ArcH3Streams, ReadRequest, ReadResponse, WriteRequest, WriteResponse,
    },
};

#[cfg(target_os = "espidf")]
const SEND_WINDOW_BYTES: usize = 4 * 1024;
#[cfg(not(target_os = "espidf"))]
const SEND_WINDOW_BYTES: usize = 64 * 1024;

impl<T> H3Connection<T>
where
    T: Transport<StreamReader: GetStreamId, StreamWriter: GetStreamId> + Clone,
{
    pub async fn get(
        &self,
        path: impl TryInto<Uri>,
    ) -> Result<(ArcRequest<Write>, ArcResponse<Read>)> {
        self.execute(Method::GET, path).await
    }

    pub async fn post(
        &self,
        path: impl TryInto<Uri>,
    ) -> Result<(ArcRequest<Write>, ArcResponse<Read>)> {
        self.execute(Method::POST, path).await
    }

    pub async fn head(
        &self,
        path: impl TryInto<Uri>,
    ) -> Result<(ArcRequest<Write>, ArcResponse<Read>)> {
        self.execute(Method::HEAD, path).await
    }

    pub async fn put(
        &self,
        path: impl TryInto<Uri>,
    ) -> Result<(ArcRequest<Write>, ArcResponse<Read>)> {
        self.execute(Method::PUT, path).await
    }

    pub async fn delete(
        &self,
        path: impl TryInto<Uri>,
    ) -> Result<(ArcRequest<Write>, ArcResponse<Read>)> {
        self.execute(Method::DELETE, path).await
    }

    pub async fn patch(
        &self,
        path: impl TryInto<Uri>,
    ) -> Result<(ArcRequest<Write>, ArcResponse<Read>)> {
        self.execute(Method::PATCH, path).await
    }

    /// Use `host:port` for CONNECT. For Extended CONNECT, pass a full URI
    /// and call `request.set_protocol(...)` before submitting the headers.
    pub async fn connect(
        &self,
        target: impl TryInto<Uri>,
    ) -> Result<(ArcRequest<Write>, ArcResponse<Read>)> {
        self.execute(Method::CONNECT, target).await
    }

    /// Use `"*"` to request options for the server as a whole.
    pub async fn options(
        &self,
        path: impl TryInto<Uri>,
    ) -> Result<(ArcRequest<Write>, ArcResponse<Read>)> {
        self.execute(Method::OPTIONS, path).await
    }

    pub async fn trace(
        &self,
        path: impl TryInto<Uri>,
    ) -> Result<(ArcRequest<Write>, ArcResponse<Read>)> {
        self.execute(Method::TRACE, path).await
    }

    pub async fn query(
        &self,
        path: impl TryInto<Uri>,
    ) -> Result<(ArcRequest<Write>, ArcResponse<Read>)> {
        self.execute(Method::QUERY, path).await
    }

    /// Open the request stream without waiting for a response. Write, flush or
    /// shut down the returned request to submit its headers.
    pub async fn execute(
        &self,
        method: Method,
        path: impl TryInto<Uri>,
    ) -> Result<(ArcRequest<Write>, ArcResponse<Read>)> {
        let uri = path
            .try_into()
            .map_err(|_| H3ErrorCode::MessageError.stream("invalid request URI"))?;
        let (id, (writer, reader)) = self.client_streams.open_bi().await?;
        let mut message = http::Request::new(ArcWndBuf::new(SEND_WINDOW_BYTES));
        *message.method_mut() = method.clone();
        *message.uri_mut() = uri;
        let request = Request::from_http(id, message);
        let response = Response::from_parts(
            id,
            http::Response::new(()).into_parts().0,
            ArcWndBuf::new(MAX_DATA_CHUNK),
        );
        let reading = reader
            .clone()
            .read_response(response.clone(), method, self.qpack.clone());
        let writing = writer.write_request(request.clone(), self.qpack.clone());
        self.start_tasks(
            &self.client_streams,
            id,
            (
                reader,
                reading,
                response.head_ready(),
                response.body.clone(),
            ),
            (writing, request.head_ready(), request.body.clone()),
        );
        Ok((ArcRequest::new(request), ArcResponse::new(response)))
    }

    /// Dispatch each request after its headers have been decoded.
    pub async fn listen<F, Fut>(&self, handler: F) -> Result<()>
    where
        F: Fn(ArcRequest<Read>, ArcResponse<Write>) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        let mut handlers = FuturesUnordered::new();
        let handler = &handler;
        loop {
            let (id, (writer, reader)) = tokio::select! {
                Some(()) = handlers.next(), if !handlers.is_empty() => continue,
                stream = self.server_streams.accept_bi() => stream?,
            };
            let request = Request::from_parts(
                id,
                http::Request::new(()).into_parts().0,
                ArcWndBuf::new(MAX_DATA_CHUNK),
            );
            let response =
                Response::from_http(id, http::Response::new(ArcWndBuf::new(SEND_WINDOW_BYTES)));
            let reading = reader
                .clone()
                .read_request(request.clone(), self.qpack.clone());
            let writing = {
                let head = request.head.clone();
                let response = response.clone();
                let qpack = self.qpack.clone();
                async move {
                    // Wait until the request method is available. Let write_response
                    // handle submission errors so it resets the QUIC writer too.
                    let _ = response.head_ready().await;
                    let method = head.lock().method.clone();
                    writer.write_response(response, method, qpack).await
                }
            };
            self.start_tasks(
                &self.server_streams,
                id,
                (reader, reading, request.head_ready(), request.body.clone()),
                (writing, response.head_ready(), response.body.clone()),
            );
            let request = ArcRequest::new(request);
            let response = ArcResponse::new(response);
            handlers.push(async move {
                // Keep the response alive until the handler's error has been published.
                let result = match request.head_ready().await {
                    Ok(()) => handler(request, response.clone())
                        .await
                        .map_err(H3Error::stream),
                    Err(error) => Err(error),
                };
                if let Err(error) = result {
                    response.head_ready().error(error.clone());
                    response.body.error(error);
                }
            });
        }
    }

    fn start_tasks<R: Send + 'static>(
        &self,
        streams: &ArcH3Streams<T, R>,
        id: StreamId,
        (mut reader, reading, read_head, read_body): (
            ArcH3ReadStream<T>,
            impl Future<Output = Result<()>> + Send + 'static,
            ArcHeadReady,
            ArcWndBuf,
        ),
        (writing, write_head, write_body): (
            impl Future<Output = Result<()>> + Send + 'static,
            ArcHeadReady,
            ArcWndBuf,
        ),
    ) {
        let (read_error, from_read) = oneshot::channel::<H3Error>();
        let (write_error, from_write) = oneshot::channel::<H3Error>();
        let (stop, stopped) = oneshot::channel();
        read_body.on_error(move |error| {
            let _ = stop.send(error);
        });
        let (cancel, cancelled) = oneshot::channel();
        write_body.on_error(move |error| {
            let _ = cancel.send(error);
        });

        let reads = streams.clone();
        let conn = self.clone();
        tokio::spawn(async move {
            let (error, forwarded) = tokio::select! {
                biased;
                Ok(error) = from_write => (error, true),
                Ok(error) = stopped => (error, false),
                result = reading => {
                    let registered = reads.remove_read(id).is_some();
                    if let Err(error) = result {
                        let error = if registered && !error.is_connection() {
                            conn.qpack.on_stream_error(id.into(), error)
                        } else {
                            error
                        };
                        conn.report(error, read_error);
                    }
                    return;
                }
            };
            // Cancelling a stream-local decode can itself fail the connection.
            let already_reported = forwarded && error.is_connection();
            let error = if reads.remove_read(id).is_some() && !error.is_connection() {
                conn.qpack.on_stream_error(id.into(), error)
            } else {
                error
            };
            reader.stop(error.code.into());
            read_head.error(error.clone());
            read_body.error(error.clone());
            if !already_reported {
                conn.report(error, read_error);
            }
        });

        let writes = streams.clone();
        let conn = self.clone();
        tokio::spawn(async move {
            let (error, forwarded) = tokio::select! {
                biased;
                Ok(error) = from_read => (error, true),
                Ok(error) = cancelled => (error, false),
                result = writing => {
                    writes.remove_write(id);
                    if let Err(error) = result {
                        conn.report(error, write_error);
                    }
                    return;
                }
            };
            if let Some(mut writer) = writes.remove_write(id) {
                writer.cancel(error.code.into());
            }
            write_head.error(error.clone());
            write_body.error(error.clone());
            if !forwarded {
                conn.report(error, write_error);
            }
        });
    }

    fn report(&self, error: H3Error, other: oneshot::Sender<H3Error>) {
        if error.is_connection() {
            // accept_uni observes QUIC termination even when no requests are active.
            if !error.is_transport() {
                drop(self.quic_conn.close(error.code.into(), &error.reason));
            }
        } else if error.code == H3ErrorCode::NoError {
            return;
        }
        let _ = other.send(error);
    }
}
