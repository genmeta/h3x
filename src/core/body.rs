use std::{
    collections::VecDeque,
    future::poll_fn,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use bytes::{Buf, Bytes};
use qtransport::VarInt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::H3Error;

/// A bounded FIFO with one pending reader and one pending writer.
#[derive(Debug)]
pub(crate) struct WndBuf {
    pub(crate) chunks: VecDeque<Chunk>,
    capacity: usize,
    pub(crate) len: usize,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    finished: bool,
}

#[derive(Debug)]
pub(crate) struct Chunk {
    bytes: Bytes,
    // Only this unread prefix has been accepted into the window.
    pub(crate) len: usize,
}

impl WndBuf {
    /// Panics if `capacity` is zero.
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        assert!(capacity > 0, "window capacity must be nonzero");
        Self { chunks: VecDeque::new(), capacity, len: 0, read_waker: None, write_waker: None, finished: false }
    }

    fn push_owned(&mut self, bytes: &mut Bytes, len: usize) {
        // A partial write retains a view of its input. A continuation can
        // extend that chunk only within the same view and at the next offset.
        if let Some(tail) = self.chunks.back_mut()
            && tail.bytes.len() - tail.len >= len
            && std::ptr::eq(tail.bytes[tail.len..].as_ptr(), bytes.as_ptr())
        {
            tail.len += len;
            bytes.advance(len);
            return;
        }

        let backing = if len == bytes.len() {
            std::mem::take(bytes)
        } else {
            let input = bytes.clone();
            bytes.advance(len);
            input
        };
        self.chunks.push_back(Chunk { bytes: backing, len });
    }
}

impl AsyncRead for WndBuf {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.len == 0 {
            if self.finished {
                return Poll::Ready(Ok(()));
            }
            self.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let len = buf.remaining().min(self.len);
        let mut remaining = len;
        while remaining > 0 {
            let chunk = self.chunks.front_mut().unwrap();
            let count = remaining.min(chunk.len);
            buf.put_slice(&chunk.bytes[..count]);
            chunk.bytes.advance(count);
            chunk.len -= count;
            remaining -= count;
            if chunk.len == 0 {
                self.chunks.pop_front();
            }
        }
        self.len -= len;
        if len > 0
            && let Some(waker) = self.write_waker.take()
        {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for WndBuf {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let len = buf.len().min(self.capacity.saturating_sub(self.len));
        if len == 0 {
            self.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        self.chunks.push_back(Chunk { bytes: Bytes::copy_from_slice(&buf[..len]), len });
        self.len += len;
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
        Poll::Ready(Ok(len))
    }

    // Writes are immediately available to the reader.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.finished = true;
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.write_waker.take() {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }
}

/// Shared window; the first error terminates both reading and writing.
#[derive(Clone)]
pub struct ArcWndBuf(pub(crate) Arc<Mutex<crate::Result<WndBuf>>>);

impl std::fmt::Debug for ArcWndBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArcWndBuf").finish_non_exhaustive()
    }
}

impl ArcWndBuf {
    pub fn with_capacity(capacity: usize) -> Self {
        Self(Arc::new(Mutex::new(Ok(WndBuf::with_capacity(capacity)))))
    }

    /// Read up to `limit` bytes by transferring a shared chunk, without copying
    /// its payload. Empty bytes mean EOF, after all queued data has been read.
    /// Like AsyncRead, this window supports only one pending consumer.
    /// Panics if `limit` is zero.
    pub fn poll_read_chunk(&self, cx: &mut Context<'_>, limit: usize) -> Poll<io::Result<Bytes>> {
        assert!(limit > 0, "chunk limit must be nonzero");
        self.poll_io(|mut window| {
            let mut chunk = match window.chunks.pop_front() {
                Some(chunk) => chunk,
                None if window.finished => return Poll::Ready(Ok(Bytes::new())),
                None => {
                    window.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            };
            let count = chunk.len.min(limit);
            let data = chunk.bytes.split_to(count);
            chunk.len -= count;
            if chunk.len > 0 {
                window.chunks.push_front(chunk);
            }
            window.len -= data.len();
            if let Some(waker) = window.write_waker.take() {
                waker.wake();
            }
            Poll::Ready(Ok(data))
        })
    }

    /// Async counterpart of [`Self::poll_read_chunk`]. Cancellation while
    /// waiting does not consume data.
    pub async fn read_chunk(&self, limit: usize) -> io::Result<Bytes> {
        poll_fn(|cx| self.poll_read_chunk(cx, limit)).await
    }

    /// Wait in place of the body reader, leaving queued data and EOF untouched.
    pub(crate) async fn cancelled(&self) -> H3Error {
        poll_fn(|cx| match &mut *self.0.lock().unwrap() {
            Err(error) => Poll::Ready(error.clone()),
            Ok(window) => {
                window.read_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }

    /// Transfer as many bytes as currently fit into the bounded queue. Only
    /// the accepted prefix is removed from `bytes`; Pending leaves it intact.
    /// Accepted bytes share their backing allocations. A later write of the
    /// same input can extend its queued prefix. The capacity limits queued
    /// bytes. Small slices may retain larger backing allocations.
    /// Only one producer may wait at a time, including AsyncWrite users.
    pub fn poll_write_bytes(&self, cx: &mut Context<'_>, bytes: &mut Bytes) -> Poll<io::Result<usize>> {
        self.poll_io(|mut window| {
            if bytes.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if window.finished {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let count = bytes.len().min(window.capacity.saturating_sub(window.len));
            if count == 0 {
                window.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            window.push_owned(bytes, count);
            window.len += count;
            if let Some(waker) = window.read_waker.take() {
                waker.wake();
            }
            Poll::Ready(Ok(count))
        })
    }

    /// Enqueue an owned chunk without copying its payload, waiting for space.
    /// Like write_all, cancelling this future can leave a prefix enqueued;
    /// use poll_write_bytes with a retained Bytes value to resume explicitly.
    pub async fn write_bytes(&self, mut bytes: Bytes) -> io::Result<()> {
        while !bytes.is_empty() {
            poll_fn(|cx| self.poll_write_bytes(cx, &mut bytes)).await?;
        }
        Ok(())
    }

    pub(crate) fn error(&self, error: H3Error) {
        let mut state = self.0.lock().unwrap();
        let Ok(window) = &mut *state else { return };
        let read = window.read_waker.take();
        let write = window.write_waker.take();
        *state = Err(error);
        drop(state);
        if let Some(waker) = read {
            waker.wake();
        }
        if let Some(waker) = write {
            waker.wake();
        }
    }

    pub(crate) fn cancel(&self, code: VarInt) -> H3Error {
        let error = crate::H3ErrorCode::try_from(code.inner())
            .unwrap_or(crate::H3ErrorCode::InternalError)
            .stream("body cancelled");
        self.error(error.clone());
        error
    }

    fn poll_io<T>(&self, poll: impl FnOnce(Pin<&mut WndBuf>) -> Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        match &mut *self.0.lock().unwrap() {
            Ok(window) => poll(Pin::new(window)),
            Err(error) => Poll::Ready(Err(error.clone().into())),
        }
    }
}

impl AsyncRead for ArcWndBuf {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.poll_io(|window| window.poll_read(cx, buf))
    }
}

impl AsyncWrite for ArcWndBuf {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.poll_io(|window| window.poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_io(|window| window.poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_io(|window| window.poll_shutdown(cx))
    }
}

impl qtransport::StopSending for &ArcWndBuf {
    fn stop(&mut self, error_code: VarInt) {
        ArcWndBuf::cancel(self, error_code);
    }
}

impl qtransport::StopSending for ArcWndBuf {
    fn stop(&mut self, error_code: VarInt) {
        ArcWndBuf::cancel(self, error_code);
    }
}

impl qtransport::CancelStream for &ArcWndBuf {
    fn cancel(&mut self, error_code: VarInt) {
        ArcWndBuf::cancel(self, error_code);
    }
}

impl qtransport::CancelStream for ArcWndBuf {
    fn cancel(&mut self, error_code: VarInt) {
        ArcWndBuf::cancel(self, error_code);
    }
}
