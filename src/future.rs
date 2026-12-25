use std::{
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll, Waker},
};

pub use qbase::Cancelled;

enum FutureValueInner<T> {
    Pending(Vec<Option<Waker>>),
    Ready(T),
    Cancelled,
}

/// Await a clone for each reader of the same asynchronous result.
/// Factory errors are `Err(Ok(error))`, cancellation is `Err(Err(Cancelled))`.
pub struct FutureValue<T, E = crate::H3Error> {
    inner: Arc<RwLock<FutureValueInner<Result<T, E>>>>,
    // Index of this clone's waker, cleared on drop even if another clone shares the task.
    slot: Option<usize>,
}

impl<T, E> Clone for FutureValue<T, E> {
    fn clone(&self) -> Self {
        Self { inner: self.inner.clone(), slot: None }
    }
}

impl<T, E> Default for FutureValue<T, E> {
    fn default() -> Self {
        Self { inner: Arc::new(RwLock::new(FutureValueInner::Pending(Vec::new()))), slot: None }
    }
}

impl<T, E> FutureValue<T, E> {
    pub(crate) fn failed(error: E) -> Self {
        Self { inner: Arc::new(RwLock::new(FutureValueInner::Ready(Err(error)))), slot: None }
    }

    pub(crate) fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// Inspect completion without cloning the value or the error.
    pub(crate) fn status(&self) -> Poll<Result<(), ()>> {
        match &*self.inner.read().unwrap() {
            FutureValueInner::Pending(_) => Poll::Pending,
            FutureValueInner::Ready(Ok(_)) => Poll::Ready(Ok(())),
            FutureValueInner::Ready(Err(_)) | FutureValueInner::Cancelled => Poll::Ready(Err(())),
        }
    }

    /// Publish a reserved value. Only the first completion or cancellation wins.
    pub fn set(&self, value: T) -> bool {
        self.finish(FutureValueInner::Ready(Ok(value)))
    }

    pub(crate) fn set_error(&self, error: E) -> bool {
        self.finish(FutureValueInner::Ready(Err(error)))
    }

    fn finish(&self, result: FutureValueInner<Result<T, E>>) -> bool {
        let wakers = {
            let mut state = self.inner.write().unwrap();
            let FutureValueInner::Pending(wakers) = &mut *state else {
                return false;
            };
            let wakers = std::mem::take(wakers);
            *state = result;
            wakers
        };
        for waker in wakers.into_iter().flatten() {
            waker.wake();
        }
        true
    }

    /// Cancel a pending operation. A completed result remains available.
    pub fn cancel(&self) {
        self.finish(FutureValueInner::Cancelled);
    }
}

impl<T: Clone, E: Clone> FutureValue<T, E> {
    pub(crate) fn try_get(&self) -> Option<Result<T, Result<E, Cancelled>>> {
        match &*self.inner.read().unwrap() {
            FutureValueInner::Pending(_) => None,
            FutureValueInner::Ready(result) => Some(result.clone().map_err(Ok)),
            FutureValueInner::Cancelled => Some(Err(Err(Cancelled))),
        }
    }
}

impl<T: Clone, E: Clone> Future for FutureValue<T, E> {
    type Output = Result<T, Result<E, Cancelled>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(result) = this.try_get() {
            // Completion has already drained the wakers.
            this.slot = None;
            return Poll::Ready(result);
        }

        // Recheck under the write lock before registering a waker.
        let mut state = this.inner.write().unwrap();
        let wakers = match &mut *state {
            FutureValueInner::Pending(wakers) => wakers,
            FutureValueInner::Ready(result) => return Poll::Ready(result.clone().map_err(Ok)),
            FutureValueInner::Cancelled => return Poll::Ready(Err(Err(Cancelled))),
        };
        let slot = *this.slot.get_or_insert_with(|| {
            wakers.iter().position(Option::is_none).unwrap_or_else(|| {
                wakers.push(None);
                wakers.len() - 1
            })
        });
        let previous = wakers[slot].replace(cx.waker().clone());
        drop(state);
        drop(previous);
        Poll::Pending
    }
}

impl<T, E> Drop for FutureValue<T, E> {
    fn drop(&mut self) {
        let Some(slot) = self.slot else { return };
        let mut state = self.inner.write().unwrap();
        if let FutureValueInner::Pending(wakers) = &mut *state {
            let waker = wakers[slot].take();
            drop(state);
            drop(waker);
        }
    }
}

impl<T, E> FutureValue<T, E>
where
    T: Clone + Send + Sync + 'static,
    E: Clone + Send + Sync + 'static,
{
    /// Start the factory on the current Tokio runtime.
    /// Call at most once across all clones. Repeated calls while pending
    /// can start multiple factories. Returns `false` if already completed or cancelled.
    pub fn with<Fut>(&self, factory: impl FnOnce() -> Fut + Send + 'static) -> bool
    where
        Fut: Future<Output = Result<T, E>> + Send,
    {
        if !matches!(*self.inner.read().unwrap(), FutureValueInner::Pending(_)) {
            return false;
        }

        // A panic or runtime shutdown must not leave readers waiting forever.
        struct Producer<T, E>(FutureValue<T, E>);
        impl<T, E> Drop for Producer<T, E> {
            fn drop(&mut self) {
                self.0.cancel();
            }
        }

        let mut producer = Producer(self.clone());
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = &mut producer.0 => {}
                result = async { factory().await } => {
                    producer.0.finish(FutureValueInner::Ready(result));
                }
            }
        });
        true
    }
}
