use std::{
    io,
    ops::{Deref, DerefMut},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use futures::FutureExt;
use qtransport::{CancelStream, GetStreamId, StopSending, StreamId, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use self::{body::ArcWndBuf, head::ArcHeadReady};
use crate::H3ErrorCode;

pub(crate) mod head;
pub(crate) mod request;
pub(crate) mod response;
pub(crate) mod trailers;
pub mod body;

#[derive(Debug)]
pub struct Read;
#[derive(Debug)]
pub struct Write;

/// Behavior of the last application handle in each direction.
pub trait Close {
    fn close(head: &ArcHeadReady, body: &mut ArcWndBuf);
}

impl Close for Read {
    fn close(head: &ArcHeadReady, body: &mut ArcWndBuf) {
        head.error(ArcWndBuf::cancel(body, H3ErrorCode::NoError.into()));
    }
}

impl Close for Write {
    fn close(head: &ArcHeadReady, body: &mut ArcWndBuf) {
        match head.has_submitted() {
            Some(true) => {
                // ArcWndBuf publishes EOF synchronously, even with queued bytes.
                let _ = body.shutdown().now_or_never();
            }
            Some(false) => head.error(ArcWndBuf::cancel(body, H3ErrorCode::RequestCancelled.into())),
            None => {}
        }
    }
}

// The transport tasks only hold the inner messages. The last application
// reference drops this layer, even while the transport is waiting for input.
#[derive(Debug)]
pub struct Request<IO: Close>(request::Request<IO>);
#[derive(Debug)]
pub struct Response<IO: Close>(response::Response<IO>);

/// A shared request handle. Clones share one body and one header outcome.
#[derive(Debug)]
pub struct ArcRequest<IO: Close>(Arc<Request<IO>>);

/// A shared response handle. Clones share one body and one header outcome.
#[derive(Debug)]
pub struct ArcResponse<IO: Close>(Arc<Response<IO>>);

macro_rules! impl_message {
    ($handle:ident, $message:ident, $module:ident) => {
        impl<IO: Close> Deref for $message<IO> {
            type Target = $module::$message<IO>;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl<IO: Close> DerefMut for $message<IO> {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0
            }
        }

        impl<IO: Close> Drop for $message<IO> {
            fn drop(&mut self) {
                IO::close(&self.0.head_ready, &mut self.0.body);
            }
        }

        impl<IO: Close> Clone for $handle<IO> {
            fn clone(&self) -> Self {
                Self(self.0.clone())
            }
        }

        impl<IO: Close> Deref for $handle<IO> {
            type Target = $message<IO>;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl<IO: Close> GetStreamId for $handle<IO> {
            fn stream_id(&self) -> StreamId {
                self.0.stream_id()
            }
        }

        impl<IO: Close> $handle<IO> {
            pub(crate) fn new(message: $module::$message<IO>) -> Self {
                Self(Arc::new($message(message)))
            }

            pub fn from_parts(id: StreamId, head: http::$module::Parts, body: ArcWndBuf) -> Self {
                Self::new($module::$message::from_parts(id, head, body))
            }
        }
    };
}

impl_message!(ArcRequest, Request, request);
impl_message!(ArcResponse, Response, response);

// Both the transport messages and the public handles use the same IO rules.
macro_rules! impl_message_io {
    ($reader:ty, $writer:ty) => {
        impl AsyncRead for $reader {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.body().clone()).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for $writer {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if !buf.is_empty() {
                    self.head_ready.submit();
                }
                Pin::new(&mut self.body().clone()).poll_write(cx, buf)
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.head_ready.submit();
                Pin::new(&mut self.body().clone()).poll_flush(cx)
            }

            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.head_ready.submit();
                Pin::new(&mut self.body().clone()).poll_shutdown(cx)
            }
        }

        impl StopSending for $reader {
            fn stop(&mut self, error_code: VarInt) {
                self.head_ready.error(self.body.cancel(error_code));
            }
        }

        impl CancelStream for $writer {
            fn cancel(&mut self, error_code: VarInt) {
                self.head_ready.error(self.body.cancel(error_code));
            }
        }
    };
}

impl_message_io!(request::Request<Read>, request::Request<Write>);
impl_message_io!(response::Response<Read>, response::Response<Write>);
impl_message_io!(ArcRequest<Read>, ArcRequest<Write>);
impl_message_io!(ArcResponse<Read>, ArcResponse<Write>);

/// Preserve repeated header values and QPACK sensitivity in both message kinds.
fn fields<'a>(
    pseudo: impl IntoIterator<Item = (&'static [u8], Option<&'a str>)>,
    headers: &http::HeaderMap,
) -> Vec<crate::qpack::Field> {
    use bytes::Bytes;

    use crate::qpack::Field;
    let mut fields: Vec<_> = pseudo
        .into_iter()
        .filter_map(|(name, value)| {
            value.map(|value| Field {
                name: Bytes::from_static(name),
                value: Bytes::copy_from_slice(value.as_bytes()),
                never_index: false,
            })
        })
        .collect();
    fields.extend(headers.iter().map(|(name, value)| Field {
        name: Bytes::copy_from_slice(name.as_str().as_bytes()),
        value: Bytes::copy_from_slice(value.as_bytes()),
        never_index: value.is_sensitive(),
    }));
    fields
}
