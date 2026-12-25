#![doc = include_str!("../README.md")]

pub(crate) mod conn;
pub(crate) mod control;
pub(crate) mod core;
mod error;
mod exec;
pub(crate) mod frame;
pub mod future;
pub mod polyfill;
pub mod pool;
pub(crate) mod qpack;
pub(crate) mod stream;

pub use core::{ArcRequest, ArcResponse, Read, Write, head::ArcHeadReady};
pub use core::{ArcRequest as Request, ArcResponse as Response};

pub use conn::H3Connection;
pub use error::{Error, H3Error, H3ErrorCode, Result};
pub use frame::{Goaway, Settings};
pub use future::{Cancelled, FutureValue};
pub use polyfill::{Body, BoxError, ReadRequest, ReadResponse, WriteRequest, WriteResponse};
pub use pool::Pool;
pub(crate) use qpack::ArcQpack;
pub use qtransport::{CancelStream, Role, StopSending, Transport};

/// SETTINGS identifier for the peer's QPACK dynamic-table capacity, in bytes.
pub const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = frame::SETTINGS_QPACK_MAX_TABLE_CAPACITY as u64;
/// SETTINGS identifier for the peer's maximum uncompressed field-section size.
pub const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = frame::SETTINGS_MAX_FIELD_SECTION_SIZE as u64;
/// SETTINGS identifier for the peer's limit on QPACK-blocked streams.
pub const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = frame::SETTINGS_QPACK_BLOCKED_STREAMS as u64;
/// SETTINGS identifier advertising Extended CONNECT support when its value is 1.
pub const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = frame::SETTINGS_ENABLE_CONNECT_PROTOCOL as u64;

/// ALPN token used by HTTP/3.
pub const ALPN: &[u8] = b"h3";

/// Shared body storage, also available under its original ArcWndBuf name.
pub use core::body::ArcWndBuf;
pub use core::{trailers::Trailers, body::ArcWndBuf as WndBuf};
