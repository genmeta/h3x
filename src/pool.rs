//! Outbound and accepted HTTP/3 connections grouped by HTTPS authority.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, Weak},
};

use futures::future::BoxFuture;

use crate::{FutureResult, H3Connection, H3ErrorCode, Result, Settings, Transport};

type FutConn<T> = FutureResult<H3Connection<T>>;
type Factory<T> = dyn Fn(String) -> BoxFuture<'static, Result<T>> + Send + Sync;

struct Entry<T: Transport> {
    next_id: u32,
    connections: HashMap<u32, FutConn<T>>,
}

impl<T: Transport> Default for Entry<T> {
    fn default() -> Self {
        Self { next_id: 0, connections: HashMap::new() }
    }
}

impl<T: Transport> Entry<T> {
    fn next(&mut self) -> Result<(u32, FutConn<T>)> {
        let id = self.next_id;
        self.next_id =
            id.checked_add(1).ok_or_else(|| H3ErrorCode::ExcessiveLoad.connection("connection pool IDs exhausted"))?;
        let value = FutureResult::default();
        self.connections.insert(id, value.clone());
        Ok((id, value))
    }

    fn remove(&mut self, id: u32) -> Option<FutConn<T>> {
        self.connections.remove(&id)
    }
}

#[derive(Clone)]
struct ArcConnections<T: Transport>(Arc<Mutex<HashMap<String, Entry<T>>>>);

impl<T: Transport> ArcConnections<T> {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry<T>>> {
        self.0.lock().unwrap()
    }

    fn remove(&self, servname: &str, id: u32) -> bool {
        // Keep the per-service counter so a late callback cannot remove a replacement.
        let value = self.lock().get_mut(servname).and_then(|entry| entry.remove(id));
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
    /// The service name is the HTTPS authority, including any non-default port.
    /// The factory connects QUIC. The pool sets up HTTP/3 and handles eviction.
    pub fn new<Fut>(factory: impl Fn(String) -> Fut + Send + Sync + 'static) -> Self
    where
        Fut: Future<Output = Result<T>> + Send + 'static,
    {
        Self { factory: Arc::new(move |name| Box::pin(factory(name))), connections: ArcConnections(Arc::default()) }
    }

    fn reusable(
        connections: Weak<Mutex<HashMap<String, Entry<T>>>>,
        servname: Arc<str>,
        id: u32,
        quic_conn: T,
    ) -> Result<H3Connection<T>> {
        let authority = servname.clone();
        let evict = move || {
            if let Some(connections) = connections.upgrade() {
                ArcConnections(connections).remove(&servname, id);
            }
        };
        let on_error = evict.clone();
        H3Connection::reusable(
            quic_conn,
            authority.as_ref(),
            Settings::default(),
            Arc::new(move |_| on_error()),
            Arc::new(move |_| evict()),
        )
    }

    /// Set up HTTP/3 on an accepted QUIC connection and return its pool ID.
    /// GOAWAY and connection errors remove it automatically.
    pub fn add(&self, servname: &str, quic_conn: T) -> Result<u32> {
        let (id, value) = self.connections.lock().entry(servname.to_owned()).or_default().next()?;

        let connections = Arc::downgrade(&self.connections.0);
        let connection = Self::reusable(connections, servname.into(), id, quic_conn).inspect_err(|_| {
            self.remove(servname, id);
        })?;
        if !value.with_result(Ok(connection)) {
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
        let (id, value) = {
            let mut entries = self.connections.lock();
            let entry = match entries.get_mut(servname) {
                Some(entry) => entry,
                None => entries.entry(servname.to_owned()).or_default(),
            };
            let mut pending = None;
            for (&id, value) in &entry.connections {
                match value.try_get() {
                    Some(Ok(connection)) => return Ok(connection),
                    None if pending.is_none() => pending = Some((id, value)),
                    _ => {}
                }
            }
            if let Some((id, value)) = pending {
                (id, value.clone())
            } else {
                // Every remaining attempt has failed or been cancelled.
                entry.connections.clear();
                let (id, value) = entry.next()?;
                let factory = self.factory.clone();
                let connections = Arc::downgrade(&self.connections.0);
                let name = Arc::<str>::from(servname);
                tokio::spawn(value.with_async(async move || {
                    let quic_conn = factory(name.to_string()).await?;
                    Self::reusable(connections, name, id, quic_conn)
                }));
                (id, value)
            }
        };

        let result = value.await;
        let mut entries = self.connections.lock();
        let entry = entries.get_mut(servname).unwrap();
        // GOAWAY can remove a published connection before a waiter resumes.
        let error = match result {
            Ok(connection) if entry.connections.contains_key(&id) => return Ok(connection),
            Err(Ok(error)) => error,
            _ => H3ErrorCode::RequestCancelled.connection("connection removed from pool"),
        };
        entry.remove(id);
        entry.connections.values().find_map(|value| value.try_get()?.ok()).ok_or(error)
    }
}
