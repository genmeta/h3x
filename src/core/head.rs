use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use http::HeaderMap;

use crate::{H3Error, Result, qpack::Field};

/// Collect pseudo-headers first, preserving repeated values and QPACK sensitivity.
pub(super) fn fields<'a>(
    pseudo: impl IntoIterator<Item = (&'static [u8], Option<&'a str>)>,
    headers: &HeaderMap,
) -> Vec<Field> {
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

#[derive(Debug)]
struct Head<H> {
    parts: H,
    has_submitted: bool,
    waker: Option<Waker>,
}

/// Shared HTTP headers and their submission outcome.
/// A single waiter can await the outcome repeatedly.
#[derive(Clone, Debug)]
pub struct ArcHead<H>(Arc<Mutex<Result<Head<H>>>>);

impl<H> ArcHead<H> {
    pub(crate) fn new(parts: H) -> Self {
        Self(Arc::new(Mutex::new(Ok(Head {
            parts,
            has_submitted: false,
            waker: None,
        }))))
    }

    pub(crate) fn map<T>(&self, f: impl FnOnce(&H) -> T) -> Result<T> {
        let state = self.0.lock().unwrap();
        let head = state.as_ref().map_err(Clone::clone)?;
        Ok(f(&head.parts))
    }

    pub(crate) fn map_inplace(&self, f: impl FnOnce(&mut H)) {
        let mut state = self.0.lock().unwrap();
        let Ok(head) = &mut *state else { return };
        if head.has_submitted {
            drop(state);
            tracing::warn!("ignoring change to already submitted HTTP headers");
            return;
        }
        f(&mut head.parts);
    }

    pub(super) fn has_submitted(&self) -> Option<bool> {
        self.0.lock().unwrap().as_ref().ok().map(|head| head.has_submitted)
    }

    /// Freeze the current headers and wake the waiter.
    pub fn submit(&self) {
        let mut state = self.0.lock().unwrap();
        let Ok(head) = &mut *state else { return };
        head.has_submitted = true;
        let waker = head.waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// A failure after the headers were submitted belongs to the body.
    pub fn error(&self, error: H3Error) {
        let mut state = self.0.lock().unwrap();
        let Ok(head) = &mut *state else { return };
        if head.has_submitted {
            return;
        }
        let waker = head.waker.take();
        let previous = std::mem::replace(&mut *state, Err(error));
        drop(state);
        drop(previous);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Move out uniquely owned parts, or snapshot them if another handle remains.
    pub(crate) fn into_inner(self) -> Result<H>
    where
        H: Clone,
    {
        match Arc::try_unwrap(self.0) {
            Ok(head) => head.into_inner().unwrap().map(|head| head.parts),
            Err(head) => Self(head).map(Clone::clone),
        }
    }
}

impl<H> Future for ArcHead<H> {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.0.lock().unwrap();
        let head = state.as_mut().map_err(|error| error.clone())?;
        if head.has_submitted {
            return Poll::Ready(Ok(()));
        }
        head.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}
