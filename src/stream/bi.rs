//! Connection ownership and GOAWAY dispatch for bidirectional streams.
use std::{
    collections::{HashMap, HashSet},
    mem,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll, ready},
};

use futures::task::AtomicWaker;
use qbase::sid::StreamId;
use qtransport::{CancelStream, StopSending};

use super::{ArcH3Stream, H3ReadStream, H3WriteStream, StreamEventHandler, view::StreamView};
use crate::{ArcQpack, Error, ErrorCode, Result, Role};

/// Admission boundaries and registered streams share the connection's lock.
struct BiStreams<R: StopSending, W: CancelStream> {
    view: StreamView,
    reads: HashMap<u64, ArcH3Stream<R>>,
    writes: HashMap<u64, ArcH3Stream<W>>,
    drain: ArcDrain,
}

impl<R: StopSending, W: CancelStream> BiStreams<R, W> {
    fn new(role: Role) -> Self {
        Self {
            view: StreamView::new(role),
            reads: HashMap::default(),
            writes: HashMap::default(),
            drain: ArcDrain::default(),
        }
    }

    fn try_wake(&self) {
        self.drain
            .clean_if(|| self.reads.is_empty() && self.writes.is_empty());
    }

    fn remove_read(&mut self, id: u64) {
        self.reads.remove(&id);
        self.try_wake();
    }

    fn remove_write(&mut self, id: u64) {
        self.writes.remove(&id);
        self.try_wake();
    }

    fn reject_from(&mut self, id: u64, qpack: &ArcQpack) -> Result<()> {
        let error = ErrorCode::RequestRejected.stream("request rejected by GOAWAY");
        let mut rejected = HashSet::new();
        for (id, read) in remove_rejected(&mut self.reads, id) {
            if read.fail(error.clone(), |io| io.stop(error.code.as_u64())) {
                rejected.insert(id);
            }
        }
        for (id, write) in remove_rejected(&mut self.writes, id) {
            if write.fail(error.clone(), |io| io.cancel(error.code.as_u64())) {
                rejected.insert(id);
            }
        }
        qpack.cancel_decode(rejected.into_iter().collect())?;
        self.try_wake();
        Ok(())
    }

    fn close(&mut self, error: Error) {
        let reads = mem::take(&mut self.reads);
        let writes = mem::take(&mut self.writes);
        for read in reads.into_values() {
            read.fail(error.clone(), |io| io.stop(error.code.as_u64()));
        }
        for write in writes.into_values() {
            write.fail(error.clone(), |io| io.cancel(error.code.as_u64()));
        }
        self.try_wake();
    }

    fn close_after_transport(&mut self, error: Error) {
        let reads = mem::take(&mut self.reads);
        let writes = mem::take(&mut self.writes);
        for read in reads.into_values() {
            read.drain_on_close(error.clone());
        }
        for write in writes.into_values() {
            write.fail(error.clone(), |io| io.cancel(error.code.as_u64()));
        }
        self.try_wake();
    }
}

pub(crate) struct ArcBiStreams<R: StopSending, W: CancelStream> {
    inner: Arc<Mutex<BiStreams<R, W>>>,
}

impl<R: StopSending, W: CancelStream> Clone for ArcBiStreams<R, W> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<R: StopSending, W: CancelStream> ArcBiStreams<R, W> {
    pub(crate) fn new(role: Role) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BiStreams::new(role))),
        }
    }

    pub(crate) fn can_open_bi(&self) -> bool {
        let streams = self.inner.lock().unwrap();
        streams.view.local_not_goaway().is_ok() && streams.view.remote_not_goway().is_ok()
    }

    pub(crate) async fn local_goaway(&self) -> StreamId {
        let notification = self.inner.lock().unwrap().view.local_goaway();
        notification.await
    }

    pub(crate) async fn peer_away(&self) {
        let notification = self.inner.lock().unwrap().view.recv_goaway();
        let _ = notification.await;
    }

    /// Freeze admission and cancel rejected requests without waiting for the write.
    pub(crate) fn goaway(&self, qpack: &ArcQpack) -> Result<StreamId> {
        let mut streams = self.inner.lock().unwrap();
        let id = streams.view.goaway();
        streams.drain.goaway();
        streams.reject_from(id.into(), qpack)?;
        Ok(id)
    }

    pub(crate) fn on_goaway(&self, id: StreamId, qpack: &ArcQpack) -> Result<()> {
        let mut streams = self.inner.lock().unwrap();
        streams.view.on_goaway(id);
        streams.reject_from(id.into(), qpack)
    }

    pub(crate) fn close(&self, error: Error) {
        self.inner.lock().unwrap().close(error);
    }

    pub(crate) fn close_after_transport(&self, error: Error) {
        self.inner.lock().unwrap().close_after_transport(error);
    }

    /// Wait for both directions to finish after admission has been frozen.
    /// Only one drain waiter may be polled at a time.
    pub(crate) fn drain(&self) -> ArcDrain {
        let guard = self.inner.lock().unwrap();
        guard.drain.clone()
    }
}

#[derive(Default, Clone)]
pub(crate) struct ArcDrain(Arc<Mutex<Drain>>);
impl ArcDrain {
    fn clean_if(&self, predicet: impl Fn() -> bool) {
        self.0.lock().unwrap().clean_if(predicet);
    }

    fn goaway(&self) {
        self.0.lock().unwrap().goaway();
    }
}

#[derive(Default)]
pub(crate) struct Drain {
    waker: AtomicWaker,
    gone: AtomicU8,
}

impl Drain {
    const GONE: u8 = 0x01;
    const CLEAN: u8 = 0x02;

    fn goaway(&self) {
        self.gone.fetch_or(Self::GONE, Ordering::AcqRel);
    }

    fn clean_if(&self, predicet: impl Fn() -> bool) {
        if self.gone.load(Ordering::Acquire) != 0 && predicet() {
            self.gone.store(Self::GONE | Self::CLEAN, Ordering::Release);
            self.waker.wake();
        }
    }

    fn poll(&self, cx: &mut Context<'_>) -> Poll<()> {
        if self.gone.load(Ordering::Acquire) == Self::GONE | Self::CLEAN {
            return Poll::Ready(());
        }
        self.waker.register(cx.waker());
        Poll::Pending
    }
}

impl Future for ArcDrain {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let guard = self.get_mut().0.lock().unwrap();
        guard.poll(cx)
    }
}

type BiStream<R, W> = (StreamId, (R, W));

impl<R, W> ArcBiStreams<R, W>
where
    R: StopSending + Send + 'static,
    W: CancelStream + Send + 'static,
{
    fn fail_connection(streams: &Mutex<BiStreams<R, W>>, qpack: &ArcQpack, error: Error) {
        let error = qpack.on_connection_error(error);
        streams.lock().unwrap().close(error);
    }

    fn on_read_event(
        streams: &Mutex<BiStreams<R, W>>,
        qpack: &ArcQpack,
        id: u64,
        event: Result<()>,
    ) {
        let write = {
            let mut guard = streams.lock().unwrap();
            let write = guard.writes.get(&id).cloned();
            guard.remove_read(id);
            write
        };
        let Err(error) = event else {
            return;
        };
        if error.is_connection() {
            Self::fail_connection(streams, qpack, error);
            return;
        }
        if error.code != ErrorCode::NoError
            && write
                .is_some_and(|write| write.fail(error.clone(), |io| io.cancel(error.code.as_u64())))
        {
            streams.lock().unwrap().remove_write(id);
        }
        let error = qpack.on_stream_error(id, error);
        if error.is_connection() {
            streams.lock().unwrap().close(error);
        }
    }

    fn on_write_event(
        streams: &Mutex<BiStreams<R, W>>,
        qpack: &ArcQpack,
        id: u64,
        event: Result<()>,
    ) {
        let read = {
            let mut guard = streams.lock().unwrap();
            let read = guard.reads.get(&id).cloned();
            guard.remove_write(id);
            read
        };
        let Err(error) = event else {
            return;
        };
        if error.is_connection() {
            Self::fail_connection(streams, qpack, error);
            return;
        }
        if error.code == ErrorCode::NoError {
            return;
        }
        if read.is_some_and(|read| read.fail(error.clone(), |io| io.stop(error.code.as_u64()))) {
            streams.lock().unwrap().remove_read(id);
        }
        let error = qpack.on_stream_error(id, error);
        if error.is_connection() {
            streams.lock().unwrap().close(error);
        }
    }

    fn read_event_handler(&self, id: u64) -> StreamEventHandler {
        let streams = Arc::downgrade(&self.inner);
        Arc::new(move |qpack, event| {
            if let Some(streams) = streams.upgrade() {
                Self::on_read_event(&streams, qpack, id, event);
            }
        })
    }

    fn write_event_handler(&self, id: u64) -> StreamEventHandler {
        let streams = Arc::downgrade(&self.inner);
        Arc::new(move |qpack, event| {
            if let Some(streams) = streams.upgrade() {
                Self::on_write_event(&streams, qpack, id, event);
            }
        })
    }

    // Each poll holds the admission lock until Pending or registration.
    pub(crate) fn poll_open_bi<F>(
        &self,
        cx: &mut Context<'_>,
        opening: Pin<&mut F>,
        qpack: &ArcQpack,
    ) -> Poll<Result<(H3WriteStream<W>, H3ReadStream<R>)>>
    where
        F: Future<Output = std::result::Result<Option<BiStream<R, W>>, qtransport::Error>>,
    {
        let mut streams = self.inner.lock().unwrap();
        streams.view.local_not_goaway()?;
        let (id, (mut recv, mut send)) = ready!(opening.poll(cx))?.ok_or_else(|| {
            ErrorCode::StreamCreationError
                .connection("transport cannot open a bidirectional stream")
        })?;
        if let Err(error) = streams.view.remote_not_goway() {
            recv.stop(ErrorCode::RequestRejected.as_u64());
            send.cancel(ErrorCode::RequestRejected.as_u64());
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(self.insert(
            &mut streams,
            id.into(),
            recv,
            send,
            qpack.clone(),
        )))
    }

    pub(crate) fn poll_accept_bi<F>(
        &self,
        cx: &mut Context<'_>,
        accepting: Pin<&mut F>,
        qpack: &ArcQpack,
    ) -> Poll<Result<(H3WriteStream<W>, H3ReadStream<R>)>>
    where
        F: Future<Output = std::result::Result<BiStream<R, W>, qtransport::Error>>,
    {
        let mut streams = self.inner.lock().unwrap();
        streams.view.local_not_goaway()?;
        let (id, (mut recv, mut send)) = ready!(accepting.poll(cx))?;
        if let Err(error) = streams.view.accept(id) {
            recv.stop(error.code.as_u64());
            send.cancel(error.code.as_u64());
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(self.insert(
            &mut streams,
            id.into(),
            recv,
            send,
            qpack.clone(),
        )))
    }

    fn insert(
        &self,
        guard: &mut BiStreams<R, W>,
        id: u64,
        recv: R,
        send: W,
        qpack: ArcQpack,
    ) -> (H3WriteStream<W>, H3ReadStream<R>) {
        let read = H3ReadStream::new(id, recv, qpack.clone(), self.read_event_handler(id));
        let write = H3WriteStream::new(id, send, qpack, self.write_event_handler(id));
        guard.reads.insert(id, read.state.clone());
        guard.writes.insert(id, write.state.clone());
        (write, read)
    }
}

fn remove_rejected<T>(streams: &mut HashMap<u64, T>, boundary: u64) -> Vec<(u64, T)> {
    let ids: Vec<_> = streams
        .keys()
        .copied()
        .filter(|id| id % 4 == boundary % 4 && *id >= boundary)
        .collect();
    ids.into_iter()
        .filter_map(|id| streams.remove(&id).map(|stream| (id, stream)))
        .collect()
}
