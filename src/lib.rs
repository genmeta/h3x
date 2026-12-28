#![doc = include_str!("../README.md")]

pub(crate) mod conn;
pub(crate) mod control;
pub(crate) mod core;
mod error;
mod exec;
pub(crate) mod frame;
pub mod polyfill;
pub mod pool;
pub(crate) mod qpack;
pub(crate) mod stream;

pub use core::{ArcRequest, ArcRequest as Request, ArcResponse, ArcResponse as Response, Read, Write, head::ArcHead};

pub use conn::H3Connection;
pub use dmaterial::{CancelStream, Cancelled, Role, StopSending, Transport};
pub use error::{Error, H3Error, H3ErrorCode, Result};
pub use frame::{Goaway, Settings};
pub use polyfill::{Body, BoxError, ReadRequest, ReadResponse, WriteRequest, WriteResponse};
pub use pool::Pool;
pub(crate) use qpack::ArcQpack;

/// A shared [`dmaterial::FutureResult`] whose error defaults to [`H3Error`].
///
/// ```
/// # futures::executor::block_on(async {
/// let value = h3x::FutureResult::<u32, &str>::default();
/// assert!(value.with_result(Err("unavailable")));
/// assert!(!value.with_result(Ok(42)));
/// assert!(matches!(value.await, Err(Ok("unavailable"))));
/// # });
/// ```
pub type FutureResult<T, E = H3Error> = dmaterial::FutureResult<T, E>;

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
pub use core::{body::ArcWndBuf as WndBuf, trailers::Trailers};
