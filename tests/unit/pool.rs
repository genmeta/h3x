use std::{
    future::pending,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use qbase::{error::AppError, sid::Dir};
use qtransport::{CancelStream, StopSending, StreamId, VarInt};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, watch},
};

use super::Pool;
use crate::{Error, ErrorCode, H3Connection, Role, Settings, Transport, UnreusableCallback};

#[derive(Default)]
struct DummyIo;

impl AsyncRead for DummyIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for DummyIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl StopSending for DummyIo {
    fn stop(&mut self, _: u64) {}
}

impl CancelStream for DummyIo {
    fn cancel(&mut self, _: u64) {}
}

struct DummyTransport {
    failure: watch::Sender<Option<qtransport::Error>>,
}

impl DummyTransport {
    fn healthy() -> Self {
        Self {
            failure: watch::channel(None).0,
        }
    }
}

impl Transport for DummyTransport {
    type StreamReader = DummyIo;
    type StreamWriter = DummyIo;

    fn role(&self) -> Role {
        Role::Client
    }

    async fn open_bi(
        &self,
    ) -> Result<Option<(StreamId, (Self::StreamReader, Self::StreamWriter))>, qtransport::Error>
    {
        Ok(Some((
            StreamId::new(self.role(), Dir::Bi, 0),
            (DummyIo, DummyIo),
        )))
    }

    async fn accept_bi(
        &self,
    ) -> Result<(StreamId, (Self::StreamReader, Self::StreamWriter)), qtransport::Error> {
        pending().await
    }

    async fn open_uni(&self) -> Result<Option<(StreamId, Self::StreamWriter)>, qtransport::Error> {
        Ok(Some((StreamId::new(self.role(), Dir::Uni, 0), DummyIo)))
    }

    async fn accept_uni(&self) -> Result<(StreamId, Self::StreamReader), qtransport::Error> {
        let mut rx = self.failure.subscribe();
        let error = rx
            .wait_for(Option::is_some)
            .await
            .expect("transport owns the sender")
            .clone()
            .unwrap();
        Err(error)
    }

    fn close(
        &self,
        code: VarInt,
        reason: &str,
    ) -> impl Future<Output = qtransport::Error> + Send + 'static {
        std::future::ready(AppError::new(code, reason.to_owned()).into())
    }
}

fn healthy_connection(
    callback: UnreusableCallback<DummyTransport>,
) -> H3Connection<DummyTransport> {
    H3Connection::new(DummyTransport::healthy(), Settings::default(), callback).unwrap()
}

struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[tokio::test(start_paused = true)]
async fn concurrent_fast_failure_shares_single_connect_and_recovers() {
    #[derive(Debug, thiserror::Error)]
    enum NonCloneError {
        #[error(transparent)]
        Protocol(#[from] Error),
        #[error(transparent)]
        Io(#[from] io::Error),
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let pool = Pool::new({
        let calls = calls.clone();
        move |_: u8, callback| {
            let attempt = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    return Err(NonCloneError::Io(io::Error::new(
                        io::ErrorKind::NotFound,
                        "dns failed",
                    )));
                }
                Ok::<_, NonCloneError>(healthy_connection(callback))
            }
        }
    });

    let mut tasks = Vec::new();
    for _ in 0..20 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move { pool.get(&1).await }));
    }

    let mut errors = Vec::new();
    for task in tasks {
        errors.push(task.await.unwrap().err().unwrap());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(errors.iter().all(|err| Arc::ptr_eq(err, &errors[0])));
    assert!(matches!(&*errors[0], NonCloneError::Io(e) if e.kind() == io::ErrorKind::NotFound));
    assert!(pool.inner.entries.is_empty());

    pool.get(&1).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(pool.inner.entries.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn concurrent_slow_failure_shares_single_connect_for_staggered_joiners() {
    let calls = Arc::new(AtomicUsize::new(0));
    let pool = Pool::new({
        let calls = calls.clone();
        move |_: u8, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Err::<H3Connection<DummyTransport>, Error>(
                    ErrorCode::InternalError.connection("blackhole"),
                )
            }
        }
    });

    let mut tasks = Vec::new();
    for index in 0..20 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(index * 100)).await;
            pool.get(&1).await
        }));
    }

    for task in tasks {
        let error = task.await.unwrap().err().unwrap();
        assert_eq!(error.reason, "blackhole");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(pool.inner.entries.is_empty());
}

#[tokio::test]
async fn cancelling_first_waiter_keeps_connect_running_for_remaining_19() {
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(Notify::new());
    let pool = Pool::new({
        let calls = calls.clone();
        let gate = gate.clone();
        move |_: u8, callback| {
            let calls = calls.clone();
            let gate = gate.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                gate.notified().await;
                Ok::<_, Error>(healthy_connection(callback))
            }
        }
    });

    let mut first = Box::pin(pool.get(&1));
    assert!(futures::poll!(&mut first).is_pending());

    let mut followers = Vec::new();
    for _ in 0..19 {
        let mut fut = Box::pin(pool.get(&1));
        assert!(futures::poll!(&mut fut).is_pending());
        followers.push(fut);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    drop(first);
    gate.notify_one();

    let mut connections = Vec::new();
    for fut in followers {
        connections.push(fut.await.unwrap());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        connections
            .iter()
            .all(|conn| std::ptr::eq(conn.transport(), connections[0].transport()))
    );
}

#[tokio::test]
async fn cancelling_partial_followers_keeps_connect_running_for_remaining_11() {
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(Notify::new());
    let pool = Pool::new({
        let calls = calls.clone();
        let gate = gate.clone();
        move |_: u8, callback| {
            let calls = calls.clone();
            let gate = gate.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                gate.notified().await;
                Ok::<_, Error>(healthy_connection(callback))
            }
        }
    });

    let mut waiters = Vec::new();
    for _ in 0..20 {
        let mut fut = Box::pin(pool.get(&1));
        assert!(futures::poll!(&mut fut).is_pending());
        waiters.push(fut);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    waiters.truncate(11);
    gate.notify_one();

    let mut connections = Vec::new();
    for fut in waiters {
        connections.push(fut.await.unwrap());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(connections.len(), 11);
    assert!(
        connections
            .iter()
            .all(|conn| std::ptr::eq(conn.transport(), connections[0].transport()))
    );
}

#[tokio::test]
async fn cancelling_all_waiters_synchronously_drops_factory_and_prunes_entry() {
    let calls = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicBool::new(false));
    let pool = Pool::new({
        let calls = calls.clone();
        let dropped = dropped.clone();
        move |_: u8, callback| {
            let attempt = calls.fetch_add(1, Ordering::SeqCst);
            let dropped = dropped.clone();
            async move {
                if attempt == 0 {
                    let _probe = DropFlag(dropped);
                    pending::<()>().await;
                }
                Ok::<_, Error>(healthy_connection(callback))
            }
        }
    });

    let mut waiters = Vec::new();
    for _ in 0..20 {
        let mut fut = Box::pin(pool.get(&1));
        assert!(futures::poll!(&mut fut).is_pending());
        waiters.push(fut);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(pool.inner.entries.len(), 1);
    assert!(!dropped.load(Ordering::SeqCst));

    drop(waiters);
    // Both entry pruning and factory future drop happen synchronously!
    assert!(dropped.load(Ordering::SeqCst));
    assert!(pool.inner.entries.is_empty());

    pool.get(&1).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn panic_in_factory_cleans_up_without_poisoning_pool() {
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(Notify::new());
    let pool = Pool::new({
        let calls = calls.clone();
        let gate = gate.clone();
        move |_: u8, callback| {
            let attempt = calls.fetch_add(1, Ordering::SeqCst);
            let gate = gate.clone();
            async move {
                if attempt == 0 {
                    gate.notified().await;
                    panic!("factory boom");
                }
                Ok::<_, Error>(healthy_connection(callback))
            }
        }
    });

    let mut handles = Vec::new();
    for _ in 0..5 {
        let pool = pool.clone();
        handles.push(tokio::spawn(async move { pool.get(&1).await }));
    }
    tokio::task::yield_now().await;
    gate.notify_one();

    for handle in handles {
        assert!(
            handle
                .await
                .err()
                .expect("waiters must propagate factory panic")
                .is_panic()
        );
    }
    assert!(pool.inner.entries.is_empty());

    pool.get(&1).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(pool.inner.entries.len(), 1);
}
