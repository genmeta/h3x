use std::{
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll, Waker},
};

pub use dmaterial::Cancelled;

enum FutureValueInner<T> {
    Pending(Vec<Option<Waker>>),
    Ready(T),
    Cancelled,
}

/// Await a clone for each reader of the same asynchronous result.
/// Published errors are `Err(Ok(error))`, cancellation is `Err(Err(Cancelled))`.
pub struct FutureResult<T, E = crate::H3Error> {
    inner: Arc<RwLock<FutureValueInner<Result<T, E>>>>,
    // Index of this clone's waker, cleared on drop even if another clone shares the task.
    slot: Option<usize>,
}

impl<T, E> Clone for FutureResult<T, E> {
    fn clone(&self) -> Self {
        Self { inner: self.inner.clone(), slot: None }
    }
}

impl<T, E> Default for FutureResult<T, E> {
    fn default() -> Self {
        Self { inner: Arc::new(RwLock::new(FutureValueInner::Pending(Vec::new()))), slot: None }
    }
}

impl<T, E> FutureResult<T, E> {
    /// Publish a result. Only the first completion or cancellation wins.
    ///
    /// ```
    /// # futures::executor::block_on(async {
    /// let value = h3x::FutureResult::<u32, &str>::default();
    /// assert!(value.set(Err("unavailable")));
    /// assert!(!value.set(Ok(42)));
    /// assert!(matches!(value.await, Err(Ok("unavailable"))));
    /// # });
    /// ```
    pub fn set(&self, result: Result<T, E>) -> bool {
        self.finish(FutureValueInner::Ready(result))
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

impl<T: Clone, E: Clone> FutureResult<T, E> {
    pub(crate) fn try_get(&self) -> Option<Result<T, Result<E, Cancelled>>> {
        match &*self.inner.read().unwrap() {
            FutureValueInner::Pending(_) => None,
            FutureValueInner::Ready(result) => Some(result.clone().map_err(Ok)),
            FutureValueInner::Cancelled => Some(Err(Err(Cancelled))),
        }
    }
}

impl<T: Clone, E: Clone> Future for FutureResult<T, E> {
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

impl<T, E> Drop for FutureResult<T, E> {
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

impl<T, E> FutureResult<T, E>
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
        struct Producer<T, E>(FutureResult<T, E>);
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
                    producer.0.set(result);
                }
            }
        });
        true
    }
}
