//! Shared, identity-keyed connections, independent of how they were established.
use std::{
    future::Future,
    hash::Hash,
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
};

use dashmap::{DashMap, mapref::entry::Entry as MapEntry};
use futures::{FutureExt, future::Shared};

use crate::{ErrorCode, H3Connection, Transport, UnreusableCallback};

type ConnectFuture<T, E> = Pin<Box<dyn Future<Output = Result<H3Connection<T>, E>> + Send>>;
type Factory<K, T, E> = dyn Fn(K, UnreusableCallback<T>) -> ConnectFuture<T, E> + Send + Sync;
type SharedConnect<T, E> =
    Shared<Pin<Box<dyn Future<Output = Result<H3Connection<T>, Arc<E>>> + Send>>>;
const MAX_CONNECTIONS: usize = 2;

// Pool admission must check protocol state as well as the asynchronous eviction
// callback: the driver may not have delivered that callback yet.
fn connection_error<T: Transport>(connection: &H3Connection<T>) -> Option<crate::Error> {
    if let Some(error) = connection.qpack().error() {
        return Some(error);
    }
    let streams = connection.bi_streams.lock().unwrap();
    if streams.local_not_goway().is_err() || streams.remote_no_goway().is_err() {
        Some(ErrorCode::RequestRejected.connection("connection is draining"))
    } else {
        None
    }
}

pub struct Pool<K: Eq + Hash, T: Transport, E = crate::Error> {
    inner: Arc<PoolInner<K, T, E>>,
}

struct PoolInner<K: Eq + Hash, T: Transport, E> {
    factory: Box<Factory<K, T, E>>,
    entries: DashMap<K, Entry<K, T, E>>,
}

struct Entry<K: Eq + Hash, T: Transport, E> {
    ready: Vec<H3Connection<T>>,
    connecting: Option<Weak<Connecting<K, T, E>>>,
}

impl<K: Eq + Hash, T: Transport, E> Default for Entry<K, T, E> {
    fn default() -> Self {
        Self {
            ready: Vec::new(),
            connecting: None,
        }
    }
}

impl<K: Eq + Hash, T: Transport, E> Entry<K, T, E> {
    fn connecting(&self) -> Option<Arc<Connecting<K, T, E>>> {
        self.connecting.as_ref()?.upgrade()
    }

    fn reusable(&mut self) -> Option<H3Connection<T>> {
        self.ready
            .retain(|connection| connection_error(connection).is_none());
        self.ready.first().cloned()
    }

    fn insert(&mut self, connection: H3Connection<T>) -> Result<(), H3Connection<T>> {
        self.ready
            .retain(|connection| connection_error(connection).is_none());
        if connection_error(&connection).is_some()
            || self.ready.len() == MAX_CONNECTIONS
            || self
                .ready
                .iter()
                .any(|current| Arc::ptr_eq(&current.transport, &connection.transport))
        {
            return Err(connection);
        }
        self.ready.push(connection);
        Ok(())
    }
}

struct Connecting<K: Eq + Hash, T: Transport, E> {
    future: SharedConnect<T, E>,
    done: AtomicBool,
    pool: Weak<PoolInner<K, T, E>>,
    key: K,
}

impl<K: Eq + Hash, T: Transport, E> Drop for Connecting<K, T, E> {
    fn drop(&mut self) {
        if self.done.load(Ordering::Acquire) {
            return;
        }
        if let Some(inner) = self.pool.upgrade() {
            inner.entries.remove_if_mut(&self.key, |_, entry| {
                if entry
                    .connecting
                    .as_ref()
                    .is_some_and(|weak| std::ptr::eq(weak.as_ptr(), self as *const Self))
                {
                    entry.connecting = None;
                }
                entry.ready.is_empty() && entry.connecting.is_none()
            });
        }
    }
}

impl<K: Eq + Hash, T: Transport, E> Clone for Pool<K, T, E> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<K, T, E> Pool<K, T, E>
where
    K: Clone + Eq + Hash + Send + Sync + 'static,
    T: Transport,
    E: Send + Sync + 'static,
{
    pub fn new<F, Fut>(factory: F) -> Self
    where
        F: Fn(K, UnreusableCallback<T>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<H3Connection<T>, E>> + Send + 'static,
    {
        Self {
            inner: Arc::new(PoolInner {
                factory: Box::new(move |key, callback| Box::pin(factory(key, callback))),
                entries: DashMap::new(),
            }),
        }
    }

    /// Reuse the first healthy connection, regardless of its origin.
    /// Concurrent callers for the same key share a single in-flight factory result,
    /// including any factory error. Errors are returned as `Arc<E>`.
    pub async fn get(&self, key: &K) -> Result<H3Connection<T>, Arc<E>>
    where
        E: From<crate::Error>,
    {
        if let Some(mut entry) = self.inner.entries.get_mut(key)
            && let Some(connection) = entry.reusable()
        {
            return Ok(connection);
        }

        let connecting = {
            let mut entry = self.inner.entries.entry(key.clone()).or_default();
            if let Some(connection) = entry.reusable() {
                return Ok(connection);
            }
            if let Some(connecting) = entry.connecting() {
                connecting
            } else {
                let pool = self.clone();
                let key = key.clone();
                let connecting = Arc::new_cyclic(|weak| Connecting {
                    future: pool.connect(key.clone(), weak.clone()).boxed().shared(),
                    done: AtomicBool::new(false),
                    pool: Arc::downgrade(&self.inner),
                    key,
                });
                entry.connecting = Some(Arc::downgrade(&connecting));
                connecting
            }
        };

        let connection = connecting.future.clone().await?;
        drop(connecting);
        if let Some(error) = connection_error(&connection) {
            return Err(Arc::new(E::from(error)));
        }
        Ok(connection)
    }

    async fn connect(
        self,
        key: K,
        weak: Weak<Connecting<K, T, E>>,
    ) -> Result<H3Connection<T>, Arc<E>>
    where
        E: From<crate::Error>,
    {
        let mut result = (self.inner.factory)(key.clone(), self.on_unreusable(key.clone()))
            .await
            .and_then(|connection| match connection_error(&connection) {
                Some(error) => Err(E::from(error)),
                None => Ok(connection),
            });

        self.inner.entries.remove_if_mut(&key, |_, entry| {
            let same = entry
                .connecting
                .as_ref()
                .is_some_and(|current| Weak::ptr_eq(current, &weak));
            if !same {
                return false;
            }
            entry.connecting = None;
            match &result {
                Ok(connection) => {
                    let _ = entry.insert(connection.clone());
                }
                Err(_) => {
                    if let Some(accepted) = entry.reusable() {
                        result = Ok(accepted);
                    }
                }
            }
            entry.ready.is_empty()
        });

        if let Some(connecting) = weak.upgrade() {
            connecting.done.store(true, Ordering::Release);
        }
        result.map_err(Arc::new)
    }

    /// Install before constructing an accepted connection. Both origins use this callback.
    /// Only the matching connection is removed; replacements and other connections survive.
    pub fn on_unreusable(&self, key: K) -> UnreusableCallback<T> {
        let weak = Arc::downgrade(&self.inner);
        Box::new(move |connection| {
            if let Some(inner) = weak.upgrade() {
                Self { inner }.remove_connection(&key, connection);
            }
        })
    }

    /// Cache an established, authenticated connection with the pool's callback installed.
    /// Unusable, duplicate, or excess connections are returned for the caller to manage.
    pub fn insert(&self, key: K, connection: H3Connection<T>) -> Result<(), H3Connection<T>> {
        if connection_error(&connection).is_some() {
            return Err(connection);
        }
        self.inner
            .entries
            .entry(key)
            .or_default()
            .insert(connection)
    }

    /// Remove entries and return all cached connections for caller-managed shutdown.
    /// In-flight builds may still complete outside the pool; this is not a shutdown barrier.
    pub fn drain(&self) -> Vec<H3Connection<T>> {
        let keys = self
            .inner
            .entries
            .iter()
            .map(|entry| entry.key().clone())
            .collect::<Vec<_>>();
        keys.into_iter()
            .filter_map(|key| self.inner.entries.remove(&key))
            .flat_map(|(_, entry)| entry.ready)
            .collect()
    }

    /// Remove an entry from reuse. Existing handles and in-flight calls remain valid.
    pub fn remove(&self, key: &K) -> bool {
        self.inner.entries.remove(key).is_some()
    }

    /// Remove only the matching connection, preserving replacements and pending construction.
    pub fn remove_connection(&self, key: &K, connection: &H3Connection<T>) -> bool {
        let MapEntry::Occupied(mut entry) = self.inner.entries.entry(key.clone()) else {
            return false;
        };
        let state = entry.get_mut();
        let before = state.ready.len();
        state
            .ready
            .retain(|current| !Arc::ptr_eq(&current.transport, &connection.transport));
        let removed = state.ready.len() != before;
        if state.ready.is_empty() && state.connecting().is_none() {
            entry.remove();
        }
        removed
    }
}

#[cfg(test)]
#[path = "../tests/unit/pool.rs"]
mod tests;
