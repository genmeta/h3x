//! Bidirectional requests, grouped by the HTTP role of the local endpoint.
pub(crate) mod reader;
pub(crate) mod writer;

use std::{
    collections::HashMap,
    marker::PhantomData,
    sync::{Arc, Mutex},
};

use qbase::{
    role::{Client, Server},
    sid::{Dir, StreamId},
    varint::VarInt,
};
#[cfg(not(test))]
use qtransport::GetStreamId;
use qtransport::{CancelStream, StopSending};
pub(crate) use reader::ArcH3ReadStream;
pub(crate) use writer::ArcH3WriteStream;

#[cfg(test)]
use super::GetStreamId;
use crate::{ArcQpack, Error, ErrorCode, Goaway, Result, Transport};

pub(crate) type BiStream<T> = (StreamId, (ArcH3WriteStream<T>, ArcH3ReadStream<T>));

struct H3Streams<T: Transport, Role> {
    quic_conn: T,
    qpack: ArcQpack,
    reads: HashMap<StreamId, ArcH3ReadStream<T>>,
    writes: HashMap<StreamId, ArcH3WriteStream<T>>,
    // First rejected stream, inclusive.
    goaway: Option<StreamId>,
    _role: PhantomData<Role>,
}

pub(crate) struct ArcH3Streams<T: Transport, Role>(Arc<Mutex<Result<H3Streams<T, Role>>>>);

impl<T: Transport, Role> Clone for ArcH3Streams<T, Role> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: Transport, Role> ArcH3Streams<T, Role> {
    pub(crate) fn new(quic_conn: T, qpack: ArcQpack) -> Self {
        Self(Arc::new(Mutex::new(Ok(H3Streams {
            quic_conn,
            qpack,
            reads: HashMap::new(),
            writes: HashMap::new(),
            goaway: None,
            _role: PhantomData,
        }))))
    }

    pub(crate) fn remove_read(&self, sid: StreamId) -> Option<ArcH3ReadStream<T>> {
        self.0.lock().unwrap().as_mut().ok()?.reads.remove(&sid)
    }

    pub(crate) fn remove_write(&self, sid: StreamId) -> Option<ArcH3WriteStream<T>> {
        self.0.lock().unwrap().as_mut().ok()?.writes.remove(&sid)
    }

    /// Transport termination wakes pending I/O and may leave readable bytes before EOF.
    pub(crate) fn close(&self, error: Error) {
        let mut state = self.0.lock().unwrap();
        if state.is_ok() {
            let streams = std::mem::replace(&mut *state, Err(error.connection()));
            drop(state);
            drop(streams);
        }
    }
}

impl<T: Transport, Role> H3Streams<T, Role> {
    // Called with the same lock that protects the GOAWAY boundary.
    fn register(
        &mut self,
        id: StreamId,
        reader: T::StreamReader,
        writer: T::StreamWriter,
    ) -> BiStream<T> {
        let read = ArcH3ReadStream::new(reader);
        let write = ArcH3WriteStream::new(writer);
        self.reads.insert(id, read.clone());
        self.writes.insert(id, write.clone());
        (id, (write, read))
    }
}

impl<T: Transport> ArcH3Streams<T, Client> {
    pub(crate) async fn open_bi(&self) -> Result<BiStream<T>>
    where
        T: Clone,
    {
        let transport = {
            let state = self.0.lock().unwrap();
            let streams = state.as_ref().map_err(Clone::clone)?;
            if let Some(boundary) = streams.goaway {
                return Err(rejected(boundary));
            }
            streams.quic_conn.clone()
        };

        let (id, (mut reader, mut writer)) = transport.open_bi().await?.ok_or_else(|| {
            ErrorCode::StreamCreationError.connection("bidirectional stream IDs exhausted")
        })?;
        if id.role() != transport.role() || id.dir() != Dir::Bi {
            return Err(
                ErrorCode::InternalError.connection("expected a local bidirectional stream")
            );
        }
        let boundary = {
            let mut state = self.0.lock().unwrap();
            let streams = state.as_mut().map_err(|e| e.clone())?;
            let Some(boundary) = streams.goaway else {
                return Ok(streams.register(id, reader, writer));
            };
            boundary
        };
        // Even an ID below the boundary cannot start a new request after GOAWAY.
        let code = VarInt::from(ErrorCode::RequestRejected);
        reader.stop(code.into());
        writer.cancel(code.into());
        Err(rejected(boundary))
    }

    /// Control has checked the stream type, initiator and non-increasing boundary.
    pub(crate) fn on_goaway(&self, max_sid: StreamId) -> Result<()> {
        let (reads, writes, qpack) = {
            let mut state = self.0.lock().unwrap();
            let streams = state.as_mut().map_err(|e| e.clone())?;
            streams.goaway = Some(max_sid);
            let reads: Vec<_> = streams.reads.extract_if(|id, _| *id >= max_sid).collect();
            let writes: Vec<_> = streams.writes.extract_if(|id, _| *id >= max_sid).collect();
            (reads, writes, streams.qpack.clone())
        };
        // TODO: When both tasks wait on the application, neither has a QUIC
        // waker. Decide how to notify them without coupling the two roles.
        let goaway = Goaway { id: max_sid.into() };
        let mut ids = Vec::with_capacity(reads.len());
        for (id, read) in reads {
            read.goaway(goaway.clone());
            ids.push(id.into());
        }
        for (_, write) in writes {
            write.goaway(goaway.clone());
        }
        if !ids.is_empty() {
            qpack.cancel_decode(ids)?;
        }
        Ok(())
    }
}

impl<T: Transport> ArcH3Streams<T, Server> {
    pub(crate) async fn accept_bi(&self) -> Result<BiStream<T>>
    where
        T: Clone,
    {
        loop {
            let transport = {
                let state = self.0.lock().unwrap();
                state.as_ref().map_err(Clone::clone)?.quic_conn.clone()
            };
            let (id, (mut reader, mut writer)) = transport.accept_bi().await?;
            if id.role() != !transport.role() || id.dir() != Dir::Bi {
                return Err(
                    ErrorCode::InternalError.connection("expected a peer bidirectional stream")
                );
            }

            // Admitting the last possible ID would leave no representable GOAWAY.
            let has_successor = VarInt::try_from(u64::from(id) + 4).is_ok();
            let qpack = {
                let mut state = self.0.lock().unwrap();
                let streams = state.as_mut().map_err(|e| e.clone())?;
                if has_successor && streams.goaway.is_none_or(|boundary| id < boundary) {
                    return Ok(streams.register(id, reader, writer));
                }
                streams.qpack.clone()
            };
            let code = VarInt::from(ErrorCode::RequestRejected);
            reader.stop(code.into());
            writer.cancel(code.into());
            qpack.cancel_decode(vec![id.into()])?;
        }
    }

    /// The caller accounts for completed requests. Include any concurrent admissions.
    pub(crate) fn goaway(&self, max_sid: StreamId) -> Result<StreamId> {
        let mut state = self.0.lock().unwrap();
        let streams = state.as_mut().map_err(|e| e.clone())?;
        if let Some(boundary) = streams.goaway {
            return Ok(boundary);
        }
        let highest = streams
            .reads
            .keys()
            .chain(streams.writes.keys())
            .copied()
            .max();
        let boundary = match highest {
            Some(id) if id >= max_sid => {
                let next = VarInt::try_from(u64::from(id) + 4)
                    .map_err(|_| ErrorCode::IdError.connection("GOAWAY exceeds stream ID space"))?;
                StreamId::from(next)
            }
            _ => max_sid,
        };
        streams.goaway = Some(boundary);
        Ok(boundary)
    }
}

fn rejected(sid_ge: StreamId) -> Error {
    ErrorCode::RequestRejected.stream(format!(
        "request rejected by GOAWAY({})",
        sid_ge
    ))
}
