use std::{
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker},
};

/// Clones share the same request or response parts.
#[derive(Clone, Debug)]
pub(crate) struct ArcHead<H>(Arc<Mutex<H>>);

impl<H> ArcHead<H> {
    pub(super) fn new(head: H) -> Self {
        Self(Arc::new(Mutex::new(head)))
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, H> {
        self.0.lock().unwrap()
    }

    /// Move out uniquely owned parts, or snapshot them if another handle remains.
    pub(crate) fn into_inner(self) -> H
    where
        H: Clone,
    {
        match Arc::try_unwrap(self.0) {
            Ok(head) => head.into_inner().unwrap(),
            Err(head) => head.lock().unwrap().clone(),
        }
    }
}

#[derive(Debug, Default)]
struct HeadReady {
    is_ready: bool,
    waker: Option<Waker>,
}

/// The header phase has completed, successfully or with an error.
/// One task may wait at a time. After publication all polls complete immediately.
#[derive(Clone, Debug, Default)]
pub struct ArcHeadReady(Arc<Mutex<HeadReady>>);

impl Future for ArcHeadReady {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.0.lock().unwrap();
        if state.is_ready {
            state.is_ready = false;
            return Poll::Ready(());
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl ArcHeadReady {
    pub fn submit(&self) {
        let waker = {
            let mut state = self.0.lock().unwrap();
            state.is_ready = true;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}
