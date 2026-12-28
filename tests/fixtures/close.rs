use std::borrow::Cow;

use dmaterial::{MaybeAppError, VarInt};

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{reason}")]
pub struct Close {
    pub code: VarInt,
    pub reason: String,
}

impl Close {
    pub fn new(code: VarInt, reason: impl Into<String>) -> Self {
        Self { code, reason: reason.into() }
    }
}

impl MaybeAppError for Close {
    fn try_get_app_error(&self) -> Option<(VarInt, Cow<'_, str>)> {
        Some((self.code, Cow::Borrowed(&self.reason)))
    }
}
