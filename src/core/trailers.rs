use std::sync::{Arc, Mutex};

use http::{HeaderMap, HeaderName, HeaderValue};

use super::head::Safe;
use crate::{H3ErrorCode, Result, qpack::Field};

/// Shared HTTP trailer fields.
///
/// Clones refer to the same fields. Outgoing trailers must be set before the
/// message body is shut down; incoming trailers are complete after body EOF.
#[derive(Clone, Debug, Default)]
pub struct Trailers {
    fields: Arc<Mutex<HeaderMap>>,
}

impl Trailers {
    pub fn headers(&self) -> HeaderMap {
        self.lock().clone()
    }

    /// Replace a trailer field. Set outgoing fields before body shutdown.
    pub fn set(&self, name: HeaderName, value: HeaderValue) {
        self.lock().insert(name, value);
    }

    /// Append a trailer value. Set outgoing fields before body shutdown.
    pub fn append(&self, name: HeaderName, value: HeaderValue) {
        self.lock().append(name, value);
    }

    pub(crate) fn parse_fields(fields: &mut dyn Iterator<Item = Field>) -> Result<HeaderMap> {
        let mut trailers = HeaderMap::new();
        for field in fields {
            if field.name.starts_with(b":") {
                return Err(H3ErrorCode::MessageError.stream("pseudo-header is not allowed in trailers"));
            }
            Safe::Trailers.append(&mut trailers, field)?;
        }
        Ok(trailers)
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, HeaderMap> {
        self.fields.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
