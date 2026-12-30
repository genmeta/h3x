<p align="center">
  <img src="https://media.dhttp.net/img/h3x/h3x-logo.svg" alt="h3x" width="100%" />
</p>

<p align="center">
  <a href="https://www.apache.org/licenses/LICENSE-2.0"><img src="https://img.shields.io/github/license/genmeta/h3x" alt="License: Apache-2.0" /></a>
  <a href="https://github.com/genmeta/h3x/actions/workflows/rust.yml"><img src="https://img.shields.io/github/actions/workflow/status/genmeta/h3x/rust.yml" alt="Build Status" /></a>
  <a href="https://codecov.io/gh/genmeta/h3x"><img src="https://codecov.io/gh/genmeta/h3x/graph/badge.svg" alt="codecov" /></a>
  <a href="https://crates.io/crates/h3x"><img src="https://img.shields.io/crates/v/h3x.svg" alt="crates.io" /></a>
  <a href="https://docs.rs/h3x/"><img src="https://docs.rs/h3x/badge.svg" alt="Documentation" /></a>
  <a href="https://github.com/genmeta/h3x/network/dependencies"><img src="https://img.shields.io/deps-rs/repo/github/genmeta/h3x" alt="Dependencies" /></a>
  <a href="https://github.com/genmeta/h3x/blob/main/.github/workflows/rust.yml"><img src="https://img.shields.io/badge/MSRV-1.100.0-blue" alt="MSRV" /></a>
</p>

h3x is an HTTP/3 library for transports that implement `dbasis::Transport`. It provides familiar APIs for `Request` and `Response`. It is not recommended for direct use; use [dhttp](https://github.com/genmeta/dhttp) instead.

## Connection Lifecycle

h3x 0.12 requires Rust 1.100.0 and [dbasis 2.0](https://crates.io/crates/dbasis/2.0.0).
Your QUIC transport must implement the same `dbasis::Transport` trait that h3x
re-exports. Pair h3x 0.12 with dquic 0.14. For dquic 0.13, keep `h3x = "0.11"`.

After negotiating ALPN `h3`, pass the established connection and the
HTTPS authority to `H3Connection::new` inside a Tokio runtime. Include the
port for a non-default origin, for example `example.org:8443`. The caller
must authenticate the peer for that origin. The QUIC handshake sets the role.

```rust,no_run
# fn open(native: impl h3x::Transport + Clone) -> h3x::Result<()> {
let connection = h3x::H3Connection::new(native, "example.org", h3x::Settings::default())?;
# Ok(())
# }
```

The connection drives the control and QPACK streams in the background.
Each endpoint can initiate requests and listen for peer requests concurrently.
Clone the connection to run `listen` in a spawned task. Calling `close(&self, ...)`
on any handle starts closing the shared QUIC connection for every clone.
Custom transports implement `Clone` and provide readers and writers implementing
`dbasis::GetStreamId` in addition to their usual transport traits.
`StopSending::stop` and `CancelStream::cancel` take a `dbasis::VarInt`.
`Transport::Error` is the native connection error. It implements
`dbasis::MaybeAppError` to expose the code and reason of an application close.
Shutdown must wake pending opens, accepts and I/O.

Use `reusable` to observe connection termination and the first GOAWAY in either
direction. The callbacks are installed before the background tasks start.

```rust,no_run
# fn observe(native: impl h3x::Transport + Clone) -> h3x::Result<()> {
use std::sync::Arc;

let connection = h3x::H3Connection::reusable(
    native,
    "example.org",
    h3x::Settings::default(),
    Arc::new(|error| eprintln!("Connection closing: {error}")),
    Arc::new(|goaway| eprintln!("First rejected stream ID: {}", goaway.id.inner())),
)?;
# Ok(())
# }
```

The unidirectional accept loop invokes the error callback once when it observes
QUIC termination, including a local close with `NoError`. A connection-level
HTTP/3 protocol error starts QUIC close with its code and reason, waking pending
opens and accepts. Calls to `get`, `post` and `listen` return HTTP/3 errors.
Custom transports should preserve the first close reason and return a future
for the same termination on repeated calls.

Stream-local failures stay with the request. The first local or peer GOAWAY
invokes the callback once across all clones. Later peer GOAWAY frames can
still lower the admission boundary. Callbacks run outside internal locks.

Use paths or same-origin HTTPS URIs with `get`, `post`, `head`, `put`, `delete`,
`patch`, `options`, `trace` and `query`. Use `options("*")` for server-wide OPTIONS
and `execute(method, uri)` for custom methods. Each call awaits QUIC
stream credit, then returns an `ArcRequest<Write>` and an `ArcResponse<Read>`
with the same stream ID. The names `Request` and `Response` remain available
as aliases for these handles.

```rust,no_run
# async fn fetch<T>(connection: &h3x::H3Connection<T>) -> h3x::Result<()>
# where T: h3x::Transport<StreamReader: dbasis::GetStreamId, StreamWriter: dbasis::GetStreamId> + Clone {
use tokio::io::{AsyncReadExt, AsyncWriteExt};

let (mut request, mut response) = connection.get("/items?page=1").await?;
request.set_header(http::header::ACCEPT, "text/plain".parse().unwrap());
request.shutdown().await?;
response.head_ready().await?;
let mut bytes = Vec::new();
response.read_to_end(&mut bytes).await?;
# Ok(())
# }
```

`connection.authority()` returns the authority used for locally initiated
requests. `Pool::get` and `Pool::add` use the service name as this authority.
Paths passed to `set_uri` or `write_request` resolve against the same origin.
An explicit URI must match the host and HTTPS port, with 443 as the default.
The background writer checks the submitted target before QPACK encoding.
A mismatch can surface as `H3_MESSAGE_ERROR` on `response.head_ready()` after
local shutdown succeeds. Incoming requests retain their own authority for
routing by the handler.

Submit outgoing headers with the first nonempty write, flush or shutdown.
Flush can start an upload before body bytes are available. Shutdown signals EOF.
Wait for `head_ready().await?` before inspecting an incoming response. Header
getters such as `method()`, `status()` and `headers()` return the same error as
the waiter if submission fails. Once submitted, headers are frozen. Later
changes emit a warning and are ignored. Body I/O reports subsequent errors.

Clone either handle to move it into a task or keep a way to cancel an operation.
Clones share the same headers and body. Only one read, one write and one
header waiter can be pending per message.

Use `insert_extension(value)` and `extension::<T>()` to share local metadata
across clones, even after headers are frozen. These values stay off the wire.
When writing an HTTP message, values already on the handle take precedence
over extensions of the same type. Requests reserve `Arc<str>` for Extended CONNECT.

- Dropping the last writer before submitting headers cancels the stream with
  `RequestCancelled`. After submission, dropping the last writer signals EOF
  and lets the background task send the remaining bytes and trailers.
- Dropping the last reader before FIN stops that direction with `NoError`.
  The other direction can continue.
- Use `shutdown().await?` to finish writing while other handles exist or to
  send an empty message. Use `CancelStream::cancel` or `StopSending::stop` to
  abort with a specific code. Local body I/O sees the error immediately.
  A background task waiting on QUIC observes cancellation the next time it
  accesses the body window.

```rust,no_run
# async fn serve<T>(connection: &h3x::H3Connection<T>) -> h3x::Result<()>
# where T: h3x::Transport<StreamReader: dbasis::GetStreamId, StreamWriter: dbasis::GetStreamId> + Clone {
use h3x::{H3ErrorCode, StopSending};
use tokio::io::AsyncWriteExt;

connection.listen(|mut request, mut response| async move {
    // This handler needs only the request headers.
    request.stop(H3ErrorCode::NoError.into());
    if request.path()? == "/health" {
        response.set_status(http::StatusCode::NO_CONTENT);
    } else {
        response.set_status(http::StatusCode::NOT_FOUND);
    }
    response.shutdown().await?;
    Ok(())
}).await
# }
```

The listener drives handlers concurrently. Each handler receives a
`ArcRequest<Read>` with validated headers and an `ArcResponse<Write>`. It can
respond before the upload ends or move the handles into another task.
The listener keeps one response handle until the handler returns so a handler
error takes precedence over automatic cleanup. Dropping the listener cancels
the pending handlers.
The read and write tasks release their registrations independently. A stream
failure interrupts the paired task, including waits for headers and window space.
A normal FIN or an explicit H3_NO_ERROR stop leaves the other direction usable.

Decoder feedback owns bounded instruction storage. Insert-count progress is
coalesced before queueing and stays ordered before dependent acknowledgments.
When ACK storage fills, field decoding waits for the writer outside the QPACK
lock; reserved space handles synchronous resets, Drop, and GOAWAY cancellation.
New feedback wakes only the decoder writer. Encoder queue pressure continues
to fall back to literal fields.

`connection.goaway()` sets the incoming request boundary immediately.
Awaiting the future only queues GOAWAY. Closing the connection immediately
afterward can prevent delivery. Accepted requests can finish and the connection can still
initiate requests. Receiving GOAWAY stops new local requests and rejects active
ones at or above the peer's boundary.
Call `connection.close(code, reason)` to start closing QUIC. Await the returned
future to observe the terminal transport error.
The accept loop closes both stream tables with the error reported by the transport.
A GOAWAY can still enter the queue before the loop observes termination.

## Standard HTTP message adapters

The `polyfill` module defines `ReadRequest`, `ReadResponse`, `WriteRequest` and
`WriteResponse` for use with Axum, Wasmtime and other HTTP consumers. These
traits and the boxed `Body` are also available at the crate root.

```rust,no_run
# async fn upload<T>(connection: &h3x::H3Connection<T>) -> Result<(), h3x::BoxError>
# where T: h3x::Transport<StreamReader: dbasis::GetStreamId, StreamWriter: dbasis::GetStreamId> + Clone {
use bytes::Bytes;
use h3x::polyfill::{ReadResponse, WriteRequest};
use http_body_util::{BodyExt, Full};

let upload = http::Request::post("/upload")
    .body(Full::new(Bytes::from_static(b"hello"))).unwrap();
let (request, response) = connection.post(upload.uri().clone()).await?;
let ((), response) = tokio::try_join!(
    request.write_request(upload),
    response.read_response(http::Method::POST),
)?;
let bytes = response.into_body().collect().await?.to_bytes();
# Ok(())
# }
```

A handler can convert an incoming request with `request.read_request().await?`
and pass an `http::Response<h3x::Body>` to
`response.write_response(reply, method).await?`. Use the same method as the
request. Drive upload and response reception concurrently for early responses.

Standard body frames use the same bounded windows as native I/O. A full window
pauses its producer. A final trailer frame preserves repeated and sensitive
fields. A successful write submits EOF to the local window. The background
task may still be sending data on QUIC. Native messages expose their window
by reference through `body()`. Incoming HTTP bodies retain the reader until
EOF or drop. Keep a native clone to stop or cancel with a specific code. The sender
omits data and trailers for GET requests and for responses to HEAD or OPTIONS,
as well as 304 responses and 204 responses outside CONNECT. Both response writers accept one final status
in the range 200–599. Readers skip informational responses before the final
response and reject 101 (Switching Protocols).

## Errors

`h3x::Result<T>` returns `h3x::H3Error`, which contains a protocol `code` and a
descriptive `reason`. Use `error.code` for protocol decisions and `error.reason`
for diagnostics. Its `Stream` and `Connection` variants specify whether handling
the error aborts one request or the entire HTTP/3 connection. Error construction
requires this scope to be selected explicitly. Outgoing Body failures include the producer's message in `reason`.
The original error object is released after classification. Streams retain raw I/O errors until a protocol
boundary classifies them. Wrapping an `H3Error` in `io::Error` preserves its scope,
protocol code, and reason.

```rust
use h3x::{H3Error, H3ErrorCode};

let error = H3ErrorCode::MessageError.stream("missing pseudo-header :status");
assert_eq!(error.code, H3ErrorCode::MessageError);
assert_eq!(H3Error::from(std::io::Error::from(error.clone())), error);
```

Awaiting `close` returns `T::Error` unchanged. When opening or accepting a stream
fails, h3x calls `is_app_error()` on the transport error. For local and peer
application closes, it preserves the reason and maps known codes to `H3ErrorCode`.
Unknown codes map to `InternalError`. If the transport reports no application
code, h3x uses `InternalError` with the transport error's display text.
Request stream I/O uses `io::ErrorKind::ConnectionAborted` for connection loss.
To preserve application closes during I/O, supply `T::Error` as the inner
I/O error or as the inner error's `source()`.
A reset on a request stream affects only that stream. Opaque I/O failures
have no HTTP/3 code and use `InternalError`.
Construct failures with `code.stream(reason)` or
`code.connection(reason)`, supplying both the context and scope at the point of failure.

## Server-Initiated Requests

Beneath the hood of a standard QUIC connection, both endpoints have equal ability to concurrently open bidirectional or unidirectional streams. However, the baseline HTTP/3 specification deliberately leaves server-initiated bidirectional streams unexploited. As explicitly stipulated in [**RFC 9114 - HTTP/3 Section 6.1**](https://datatracker.ietf.org/doc/html/rfc9114#section-6.1):

> HTTP/3 does not use server-initiated bidirectional streams, though an extension could define a use for these streams. Clients MUST treat receipt of a server-initiated bidirectional stream as a connection error of type H3_STREAM_CREATION_ERROR unless such an extension has been negotiated.

h3x uses exactly these server-initiated bidirectional streams so that the "server" can initiate requests to the "client."

## CONNECT and WebSocket tunnels

For ordinary CONNECT, pass the tunnel destination, for example
`connection.connect("other.org:443")`. The destination can differ from the
proxy's authority. Extended CONNECT uses the connection's HTTPS origin.

Extended CONNECT support is enabled and advertised automatically by both
`Settings::default()` and `Settings::new(...)`; no opt-in is required.
For CONNECT, drive `write_request` concurrently with response reception and use
a streaming Body whose data producer can wait for the successful response.
Ordinary requests, including ordinary CONNECT, can start before peer SETTINGS
arrive. The background writer waits for peer SETTINGS before encoding an
Extended CONNECT request. If the peer omits or disables the setting, only
that stream fails with `H3_REQUEST_CANCELLED`. Check `response.head_ready()`
or `read_response` even if the local flush succeeded. Cancel the request if
the peer does not send SETTINGS before your deadline. With the native API, use
`connection.connect("/chat").await?` and call
`request.set_protocol("websocket")` before flushing the request headers.
The peer can still reject a specific protocol.
The caller controls acceptance, rejection and
cancellation. Read response headers with `read_response`, then retain the body
without polling it until the application accepts the tunnel. h3x may buffer
received DATA in its bounded window during this wait; a full window backpressures
the receive task. Only after acceptance should the caller consume the response
body and produce WebSocket data on the request body. When abandoning the
exchange, explicitly cancel the upload and stop the download before dropping
their handles.

The server branches on `request.method()` and sends a 2xx response to accept a
tunnel, passing `Method::CONNECT`. Both directions carry ordinary Body DATA frames.
An application can bridge AsyncRead/AsyncWrite with a streaming producer and
consumer at its own boundary. There is no separate Tunnel type.

CONNECT preserves all DATA payload bytes, including WebSocket masks,
fragmentation, and negotiated compression. After a successful CONNECT, both
directions carry DATA, including for a 204 response. Unknown frames are skipped.
A FIN ends only its own direction.

h3x forbids trailers on CONNECT requests from the start, even before a reply,
and on successful CONNECT responses. Receiving trailing HEADERS or another
prohibited frame closes the connection with `H3_FRAME_UNEXPECTED`. Trying to
send trailers locally fails the stream with `H3_MESSAGE_ERROR`. A failed
CONNECT response follows the usual HTTP rules for content and trailers.
Ordinary cancellation stays stream-local. GOAWAY leaves admitted
requests below the boundary active.

This library provides the HTTP/3 capability only. Trusted backend routing,
HTTP/1.1 Upgrade conversion, TLS dialing, subprotocol/extension validation, and
relay timeouts belong to the proxy/application. No WebSocket message codec is
included. See [RFC 9220](https://www.rfc-editor.org/rfc/rfc9220.html) and
[RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4).

Extended CONNECT stores `:protocol` as an `Arc<str>` in request extensions
(`http::Request::builder().extension(Arc::<str>::from("websocket"))`).
That extension type is reserved for `:protocol`; read it through
`request.extensions().get::<Arc<str>>()`.
A same-origin `wss://` URI is normalized to `https://` for WebSocket CONNECT.
A `ws://` URI maps to `http://` and fails the HTTPS origin check.
