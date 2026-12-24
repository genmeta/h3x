use std::{
    fmt,
    hash::Hash,
    io,
    ops::{Deref, DerefMut},
    sync::Arc,
};

use qtransport::{StreamError, VarInt};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum H3ErrorCode {
    NoError = 0x0100,
    GeneralProtocolError = 0x0101,
    InternalError = 0x0102,
    StreamCreationError = 0x0103,
    ClosedCriticalStream = 0x0104,
    FrameUnexpected = 0x0105,
    FrameError = 0x0106,
    ExcessiveLoad = 0x0107,
    IdError = 0x0108,
    SettingsError = 0x0109,
    MissingSettings = 0x010a,
    RequestRejected = 0x010b,
    RequestCancelled = 0x010c,
    RequestIncomplete = 0x010d,
    MessageError = 0x010e,
    ConnectError = 0x010f,
    VersionFallback = 0x0110,
    QpackDecompressionFailed = 0x0200,
    QpackEncoderStreamError = 0x0201,
    QpackDecoderStreamError = 0x0202,
}

impl H3ErrorCode {
    /// Create an error that aborts only the affected request stream.
    pub fn stream(self, reason: impl Into<String>) -> H3Error {
        H3Error::Stream(Error {
            code: self,
            reason: reason.into(),
            source: None,
        })
    }

    /// Create an error that terminates the HTTP/3 connection.
    pub fn connection(self, reason: impl Into<String>) -> H3Error {
        H3Error::Connection(Error {
            code: self,
            reason: reason.into(),
            source: None,
        })
    }

    pub const fn as_u64(self) -> u64 {
        self as u64
    }
}

impl fmt::Display for H3ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?} (0x{:x})", self.as_u64())
    }
}

impl From<io::Error> for H3ErrorCode {
    fn from(error: io::Error) -> Self {
        H3Error::from(error).code
    }
}

pub type Result<T> = std::result::Result<T, H3Error>;

impl TryFrom<u64> for H3ErrorCode {
    /// The unrecognized application error code.
    type Error = u64;

    fn try_from(code: u64) -> std::result::Result<Self, Self::Error> {
        Ok(match code {
            0x0100 => Self::NoError,
            0x0101 => Self::GeneralProtocolError,
            0x0102 => Self::InternalError,
            0x0103 => Self::StreamCreationError,
            0x0104 => Self::ClosedCriticalStream,
            0x0105 => Self::FrameUnexpected,
            0x0106 => Self::FrameError,
            0x0107 => Self::ExcessiveLoad,
            0x0108 => Self::IdError,
            0x0109 => Self::SettingsError,
            0x010a => Self::MissingSettings,
            0x010b => Self::RequestRejected,
            0x010c => Self::RequestCancelled,
            0x010d => Self::RequestIncomplete,
            0x010e => Self::MessageError,
            0x010f => Self::ConnectError,
            0x0110 => Self::VersionFallback,
            0x0200 => Self::QpackDecompressionFailed,
            0x0201 => Self::QpackEncoderStreamError,
            0x0202 => Self::QpackDecoderStreamError,
            code => return Err(code),
        })
    }
}

/// The protocol code and diagnostic text carried by [`H3Error`].
#[doc(hidden)]
#[derive(Clone, Debug, thiserror::Error)]
#[error("{code}: {reason}")]
pub struct Error {
    pub code: H3ErrorCode,
    pub reason: String,
    #[source]
    source: Option<Arc<dyn std::error::Error + Send + Sync>>,
}

/// An HTTP/3 error with the transport action required by its context.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum H3Error {
    #[error(transparent)]
    Stream(Error),
    #[error(transparent)]
    Connection(Error),
}

impl H3Error {
    pub(crate) fn with_source(mut self, source: crate::BoxError) -> Self {
        self.source = Some(Arc::from(source));
        self
    }

    pub fn stream(self) -> Self {
        let detail = match self {
            Self::Stream(detail) | Self::Connection(detail) => detail,
        };
        Self::Stream(detail)
    }

    pub fn connection(self) -> Self {
        let detail = match self {
            Self::Stream(detail) | Self::Connection(detail) => detail,
        };
        Self::Connection(detail)
    }

    pub(crate) fn is_connection(&self) -> bool {
        matches!(self, Self::Connection(_))
    }

    pub(crate) fn is_transport(&self) -> bool {
        self.source
            .as_deref()
            .is_some_and(|source| source.is::<qtransport::Error>())
    }
}

// Equality identifies the protocol failure; local diagnostic sources are not compared.
impl PartialEq for Error {
    fn eq(&self, other: &Self) -> bool {
        self.code == other.code && self.reason == other.reason
    }
}
impl Eq for Error {}

impl Hash for Error {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.code.hash(state);
        self.reason.hash(state);
    }
}

impl Deref for H3Error {
    type Target = Error;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Stream(detail) | Self::Connection(detail) => detail,
        }
    }
}

impl DerefMut for H3Error {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Stream(detail) | Self::Connection(detail) => detail,
        }
    }
}

impl From<qtransport::Error> for H3Error {
    fn from(error: qtransport::Error) -> Self {
        match &error {
            qtransport::Error::App(error) => H3ErrorCode::try_from(error.error_code())
                .unwrap_or(H3ErrorCode::InternalError)
                .connection(error.reason()),
            qtransport::Error::Quic(error) => {
                H3ErrorCode::InternalError.connection(error.to_string())
            }
        }
        .with_source(Box::new(error))
    }
}

impl H3Error {
    /// Preserve protocol and connection errors on critical streams.
    pub(crate) fn from_io(error: io::Error, code: H3ErrorCode) -> Self {
        Self::from_io_with(error, |error| code.connection(error.to_string()))
    }

    /// A peer reset affects only this stream. Preserve the scope of embedded
    /// HTTP/3 errors and QUIC connection failures.
    pub fn from_stream_io(error: io::Error) -> Self {
        Self::from_io_with(error, |error| {
            match error
                .get_ref()
                .and_then(|e| e.downcast_ref::<StreamError>())
            {
                Some(StreamError::Reset(reset)) => {
                    H3ErrorCode::try_from(reset.error_code().inner())
                        .unwrap_or(H3ErrorCode::InternalError)
                        .stream(reset.to_string())
                }
                _ => H3ErrorCode::InternalError.stream(error.to_string()),
            }
        })
    }

    fn from_io_with(error: io::Error, fallback: impl FnOnce(&io::Error) -> Self) -> Self {
        let error = error
            .get_ref()
            .and_then(|error| error.downcast_ref::<Arc<io::Error>>())
            .map_or(&error, Arc::as_ref);
        if let Some(source) = error.get_ref() {
            if let Some(error) = source.downcast_ref::<Self>() {
                return error.clone();
            }
            if let Some(StreamError::Connection(error)) = source.downcast_ref::<StreamError>() {
                return error.clone().into();
            }
        }
        fallback(error)
    }
}

impl From<H3ErrorCode> for VarInt {
    fn from(code: H3ErrorCode) -> Self {
        Self::from_u32(code as u32)
    }
}

impl From<H3Error> for H3ErrorCode {
    fn from(error: H3Error) -> Self {
        error.code
    }
}

impl From<io::Error> for H3Error {
    fn from(error: io::Error) -> Self {
        Self::from_io(error, H3ErrorCode::InternalError)
    }
}

impl From<H3Error> for io::Error {
    fn from(error: H3Error) -> Self {
        Self::other(error)
    }
}
