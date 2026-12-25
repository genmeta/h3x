//! Outbound and accepted HTTP/3 connections grouped by service name.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, Weak},
    task::Poll,
};

use futures::future::BoxFuture;

use crate::{FutureValue, H3Connection, H3ErrorCode, Result, Settings, Transport};

type FutConn<T> = FutureValue<H3Connection<T>>;
type Factory<T> = dyn Fn(String) -> BoxFuture<'static, Result<T>> + Send + Sync;

struct Entry<T: Transport> {
    next_id: u32,
    connections: HashMap<u32, FutConn<T>>,
}

impl<T: Transport> Default for Entry<T> {
    fn default() -> Self {
        Self {
            next_id: 0,
            connections: HashMap::new(),
        }
    }
}

impl<T: Transport + Clone> Entry<T> {
    fn next(&mut self) -> Result<(u32, FutConn<T>)> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or_else(|| {
            H3ErrorCode::ExcessiveLoad.connection("connection pool IDs exhausted")
        })?;
        let value = FutureValue::default();
        self.connections.insert(id, value.clone());
        Ok((id, value))
    }

    fn get<Fut>(&mut self, factory: impl FnOnce(u32) -> Fut) -> FutConn<T>
    where
        Fut: Future<Output = Result<H3Connection<T>>> + Send + 'static,
    {
        let mut ready = None;
        let mut pending = None;
        self.connections.retain(|_, value| {
            let first = match value.status() {
                Poll::Ready(Ok(())) => &mut ready,
                Poll::Pending => &mut pending,
                Poll::Ready(Err(())) => return false,
            };
            first.get_or_insert_with(|| value.clone());
            true
        });
        if let Some(value) = ready.or(pending) {
            return value;
        }

        let (id, value) = match self.next() {
            Ok(pair) => pair,
            Err(error) => return FutureValue::failed(error),
        };
        let future = factory(id);
        value.with(move || future);
        value
    }

    fn remove(&mut self, id: u32) -> Option<FutConn<T>> {
        self.connections.remove(&id)
    }
}

#[derive(Clone)]
struct ArcConnections<T: Transport>(Arc<Mutex<HashMap<String, Entry<T>>>>);

impl<T: Transport + Clone> ArcConnections<T> {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry<T>>> {
        self.0.lock().unwrap()
    }

    fn remove(&self, servname: &str, id: u32) -> bool {
        // Keep the per-service counter so a late callback cannot remove a replacement.
        let value = self
            .lock()
            .get_mut(servname)
            .and_then(|entry| entry.remove(id));
        if let Some(value) = value {
            value.cancel();
            return true;
        }
        false
    }
}

#[derive(Clone)]
pub struct Pool<T: Transport> {
    factory: Arc<Factory<T>>,
    connections: ArcConnections<T>,
}

impl<T: Transport + Clone> Pool<T> {
    /// The factory connects QUIC. The pool sets up HTTP/3 and handles eviction.
    pub fn new<Fut>(factory: impl Fn(String) -> Fut + Send + Sync + 'static) -> Self
    where
        Fut: Future<Output = Result<T>> + Send + 'static,
    {
        Self {
            factory: Arc::new(move |name| Box::pin(factory(name))),
            connections: ArcConnections(Arc::default()),
        }
    }

    fn reusable(
        connections: Weak<Mutex<HashMap<String, Entry<T>>>>,
        servname: Arc<str>,
        id: u32,
        quic_conn: T,
    ) -> Result<H3Connection<T>> {
        let evict = move || {
            if let Some(connections) = connections.upgrade() {
                ArcConnections(connections).remove(&servname, id);
            }
        };
        let on_error = evict.clone();
        H3Connection::reusable(
            quic_conn,
            Settings::default(),
            Arc::new(move |_| on_error()),
            Arc::new(move |_| evict()),
        )
    }

    /// Set up HTTP/3 on an accepted QUIC connection and return its pool ID.
    /// GOAWAY and connection errors remove it automatically.
    pub fn add(&self, servname: &str, quic_conn: T) -> Result<u32> {
        let (id, value) = self
            .connections
            .lock()
            .entry(servname.to_owned())
            .or_default()
            .next()?;

        let connections = Arc::downgrade(&self.connections.0);
        let connection =
            Self::reusable(connections, servname.into(), id, quic_conn).inspect_err(|_| {
                self.remove(servname, id);
            })?;
        if !value.set(connection) {
            return Err(H3ErrorCode::RequestCancelled.connection("connection removed from pool"));
        }
        Ok(id)
    }

    /// Stop reusing this ID without closing requests already in progress.
    pub fn remove(&self, servname: &str, id: u32) -> bool {
        self.connections.remove(servname, id)
    }

    /// Prefer any established connection, then join an in-flight factory call.
    pub async fn get(&self, servname: &str) -> Result<H3Connection<T>> {
        let mut value = {
            let mut entries = self.connections.lock();
            let entry = match entries.get_mut(servname) {
                Some(entry) => entry,
                None => entries.entry(servname.to_owned()).or_default(),
            };
            let value = entry.get(|id| {
                let factory = self.factory.clone();
                let connections = Arc::downgrade(&self.connections.0);
                let name = Arc::<str>::from(servname);
                async move {
                    let quic_conn = factory(name.to_string()).await?;
                    Self::reusable(connections, name, id, quic_conn)
                }
            });
            if let Some(Ok(connection)) = value.try_get() {
                return Ok(connection);
            }
            value
        };

        let result = (&mut value).await;
        let mut entries = self.connections.lock();
        let entry = entries.get_mut(servname).unwrap();
        // GOAWAY can remove a published connection before a waiter resumes.
        let error = match result {
            Ok(connection) if entry.connections.values().any(|v| v.ptr_eq(&value)) => {
                return Ok(connection);
            }
            Err(Ok(error)) => error,
            _ => H3ErrorCode::RequestCancelled.connection("connection removed from pool"),
        };
        entry.connections.retain(|_, v| !v.ptr_eq(&value));
        entry
            .connections
            .values()
            .find_map(|value| value.try_get()?.ok())
            .ok_or(error)
    }
}
