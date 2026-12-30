use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use http::{HeaderMap, HeaderName, HeaderValue};

use crate::{H3Error, H3ErrorCode, Result, qpack::Field};

pub(crate) enum Safe {
    Request,
    Response,
    Trailers,
}

impl Safe {
    fn validate_field(&self, name: &HeaderName, value: &HeaderValue) -> Result<()> {
        let value = value.as_bytes();
        if matches!(value, [b' ' | b'\t', ..] | [.., b' ' | b'\t']) {
            return Err(H3ErrorCode::MessageError.stream("field value starts or ends with whitespace"));
        }

        // RFC 9114 §4.2 only permits TE in request headers, with the value "trailers".
        match name.as_str() {
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" | "http2-settings" => {
                return Err(H3ErrorCode::MessageError.stream("connection-specific field in HTTP/3"));
            }
            "te" if !matches!(self, Self::Request) || !value.eq_ignore_ascii_case(b"trailers") => {
                return Err(H3ErrorCode::MessageError.stream("invalid TE field in HTTP/3"));
            }
            _ => {}
        }

        // RFC 9110 §6.5.1: these fields must be processed before the content.
        if matches!(self, Self::Trailers)
            && matches!(
                name.as_str(),
                "host"
                    | "content-length"
                    | "trailer"
                    | "content-encoding"
                    | "content-range"
                    | "content-type"
                    | "authorization"
                    | "proxy-authorization"
                    | "proxy-authenticate"
                    | "www-authenticate"
                    | "cookie"
                    | "set-cookie"
                    | "cache-control"
                    | "expect"
                    | "max-forwards"
                    | "range"
                    | "if-match"
                    | "if-none-match"
                    | "if-modified-since"
                    | "if-unmodified-since"
                    | "if-range"
            )
        {
            return Err(H3ErrorCode::MessageError.stream("header field is not allowed in trailers"));
        }
        Ok(())
    }

    pub(crate) fn validate(&self, headers: &HeaderMap) -> Result<()> {
        headers.iter().try_for_each(|(name, value)| self.validate_field(name, value))
    }

    pub(super) fn append(&self, headers: &mut HeaderMap, field: Field) -> Result<()> {
        let name = HeaderName::from_lowercase(&field.name)
            .map_err(|_| H3ErrorCode::MessageError.stream("invalid field name"))?;
        let mut value = HeaderValue::from_maybe_shared(field.value)
            .map_err(|_| H3ErrorCode::MessageError.stream("invalid field value"))?;
        self.validate_field(&name, &value)?;
        value.set_sensitive(field.never_index);
        headers.try_append(name, value).map_err(|_| H3ErrorCode::ExcessiveLoad.stream("too many fields"))?;
        Ok(())
    }
}

/// Pseudo-headers precede regular fields, including repeated values.
pub(crate) fn fields<'a>(
    pseudo: impl IntoIterator<Item = (&'static [u8], Option<&'a str>)>,
    headers: &'a HeaderMap,
) -> impl Iterator<Item = Field<&'a [u8]>> {
    let pseudo = pseudo
        .into_iter()
        .filter_map(|(name, value)| Some(Field { name, value: value?.as_bytes(), never_index: false }));
    pseudo.chain(headers.iter().map(|(name, value)| Field {
        name: name.as_str().as_bytes(),
        value: value.as_bytes(),
        never_index: value.is_sensitive(),
    }))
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
        Self(Arc::new(Mutex::new(Ok(Head { parts, has_submitted: false, waker: None }))))
    }

    pub(crate) fn map<T>(&self, f: impl FnOnce(&H) -> T) -> Result<T> {
        let state = self.0.lock().unwrap();
        let head = state.as_ref().map_err(Clone::clone)?;
        Ok(f(&head.parts))
    }

    // Local extension metadata remains writable after the HTTP fields are frozen.
    pub(crate) fn map_metadata<T>(&self, f: impl FnOnce(&mut H) -> T) -> Result<T> {
        let mut state = self.0.lock().unwrap();
        let head = state.as_mut().map_err(|e| e.clone())?;
        Ok(f(&mut head.parts))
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
