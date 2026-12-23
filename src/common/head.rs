use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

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
