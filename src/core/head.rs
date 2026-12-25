use std::{
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker},
};

use crate::{H3Error, Result};

/// Clones share the same request or response parts.
#[derive(Clone, Debug)]
pub(crate) struct ArcHead<H>(Arc<Mutex<H>>);

impl<H> ArcHead<H> {
    pub(super) fn new(head: H) -> Self {
        Self(Arc::new(Mutex::new(head)))
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, H> {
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

/// A single waiter can await the outcome of header submission repeatedly.
#[derive(Clone, Debug)]
pub struct ArcHeadReady(Arc<Mutex<Result<HeadReady>>>);

impl Default for ArcHeadReady {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Ok(HeadReady::default()))))
    }
}

impl Future for ArcHeadReady {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.0.lock().unwrap();
        let ready = state.as_mut().map_err(|error| error.clone())?;
        if ready.is_ready {
            return Poll::Ready(Ok(()));
        }
        ready.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl ArcHeadReady {
    pub(super) fn has_submitted(&self) -> Option<bool> {
        self.0
            .lock()
            .unwrap()
            .as_ref()
            .ok()
            .map(|head| head.is_ready)
    }

    pub fn submit(&self) {
        let waker = {
            let mut state = self.0.lock().unwrap();
            let Ok(ready) = &mut *state else { return };
            ready.is_ready = true;
            ready.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// A failure after the headers were published belongs to the body.
    pub fn error(&self, error: H3Error) {
        let waker = {
            let mut state = self.0.lock().unwrap();
            let Ok(ready) = &mut *state else { return };
            if ready.is_ready {
                return;
            }
            let waker = ready.waker.take();
            *state = Err(error);
            waker
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}
