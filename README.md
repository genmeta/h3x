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
  <a href="https://github.com/genmeta/h3x/blob/main/.github/workflows/rust.yml"><img src="https://img.shields.io/badge/MSRV-1.89.0-blue" alt="MSRV" /></a>
</p>

h3x is an HTTP/3 library implemented for [dquic](https://github.com/genmeta/dquic). It provides familiar APIs for `Request` and `Response`. It is not recommended for direct use; use [dhttp](https://github.com/genmeta/dhttp) instead.

## Connection Lifecycle

Check out dquic alongside h3x at `../dquic`. The library and ESP-IDF example
use the same local checkout for their QUIC dependencies.

After negotiating ALPN `h3`, pass the `qtransport::ArcConnection` directly to
`H3Connection::new` inside a Tokio runtime. Its role comes from the QUIC handshake.

```rust,ignore
let connection = h3x::H3Connection::new(native, h3x::Settings::default(), |_| {})?;
```

The connection drives the control and QPACK streams in the background.
Each endpoint can initiate requests and listen for peer requests concurrently.
Custom transports implement `Clone` and provide readers and writers implementing
`qtransport::GetStreamId` in addition to their usual transport traits.

`get`, `post`, `head`, `put`, `delete`, `patch`, `options`, `trace` and `query` take
a path or a full URI. Use a full URI when the peer needs the scheme and authority.
`options("*")` targets the whole server. Use `connect("example.org:443")` for
CONNECT and `request(method, uri)` for custom methods. Each call awaits QUIC
stream credit, then returns a `Request<Write>` and a `Response<Read>` with the
same stream ID.

```rust,no_run
# async fn fetch(connection: &h3x::H3Connection<qtransport::ArcConnection>) -> h3x::Result<()> {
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

Submit outgoing headers with the first nonempty write, flush or shutdown.
Flush can start an upload before body bytes are available. Shutdown signals EOF.
Wait for `head_ready().await?` before inspecting an incoming response. A header
failure wakes that waiter with the error. Later errors are reported by body I/O.

**You must finish each direction explicitly.** Dropping a message leaves its
background task running. An unfinished write can leave the peer waiting for
headers or EOF. An unread body can fill its window and stall the sender.

- Read to EOF. To abandon a read early, call `stop(code)` with
  `h3x::StopSending` in scope.
- Finish writing with `shutdown().await?`, even for an empty message. To abort
  a write, import `h3x::CancelStream` and call
  `request.cancel(h3x::ErrorCode::RequestCancelled.into())` or the equivalent
  on a response.

```rust,no_run
# async fn serve(connection: &h3x::H3Connection<qtransport::ArcConnection>) -> h3x::Result<()> {
use h3x::{ErrorCode, StopSending};
use tokio::io::AsyncWriteExt;

connection.listen(|mut request, mut response| async move {
    // This handler needs only the request headers.
    request.stop(ErrorCode::NoError.into());
    if request.path() == "/health" {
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
`Request<Read>` with validated headers and a `Response<Write>`. It can respond
before the upload ends. Dropping the listener cancels the pending handlers.
The read and write tasks release their registrations independently. A stream
failure interrupts the paired task, including waits for headers and window space.
A normal FIN or an explicit H3_NO_ERROR stop leaves the other direction usable.

Decoder feedback owns bounded instruction storage. Insert-count progress is
coalesced before queueing and stays ordered before dependent acknowledgments.
When ACK storage fills, field decoding waits for the writer outside the QPACK
lock; reserved space handles synchronous resets, Drop, and GOAWAY cancellation.
The existing QPACK change signal wakes both feedback writes and connection
failure waiters. Encoder queue pressure continues to fall back to literal fields.

`connection.goaway().await?` sets the incoming request boundary and flushes
GOAWAY. Requests already accepted can finish and the same connection can still
initiate requests. Receiving GOAWAY stops new local requests and rejects active
ones at or above the peer's boundary. Either GOAWAY removes the connection
from pool reuse. Call `connection.close(code, reason)` to start closing QUIC.
Await its future to observe the terminal transport error.

## Connection Pool

`Pool<K, T, E>` shares connections by a caller-defined key implementing
`Clone + Eq + Hash + Send + Sync + 'static`. Equal keys must permit reuse of the
same authenticated connection; keep credentials and connection configuration in
the factory, and use a different key or `remove(&key)` when identity policy changes.
Each key caches up to two established connections in one collection, regardless
of whether they were accepted or dialed. Reuse follows insertion order, skipping
unusable connections. A short synchronous lock protects each entry, which records
at most one weak reference to an active shared factory call. No lock is held while
connecting or waiting for that call.

`H3Connection::new(transport, settings, on_unreusable)` installs a callback before
starting its background driver. The connection calls it once when local or peer
GOAWAY occurs, or when the driver terminates, including transport idle timeout
and no-viable-path errors. It receives the connection and must not block or
panic. Pass `|_| {}` when no callback is needed.

`Pool::new(factory)` accepts an asynchronous `Fn(K, UnreusableCallback<T>)` returning
`Result<H3Connection<T>, E>`. The factory must complete the QUIC handshake,
authentication and ALPN `h3` verification before returning an initialized H3
connection, and reclaim unreturned resources when cancelled. Do not return a
connection already managed by another pool. Pass the supplied callback to
`H3Connection::new` during construction; the pool uses weak references and
connection identity to remove only the matching connection. A driver that exits
before construction returns prevents that connection from entering the cache.

For an inbound connection, pass `pool.on_unreusable(key.clone())` to
`H3Connection::new`, then call `pool.insert(key, connection)` after handshake,
authentication and ALPN verification. Insertion rejects unusable connections,
duplicate instances and connections beyond the two-connection limit, returning
them to their caller to manage. Accepted connections may enter while a factory
is running and are immediately available to new `get` calls. The factory result
joins the same collection if there is room; otherwise it is returned uncached to
the original caller. Connections outside the cache still need a receive loop
and caller-managed shutdown; rejection does not close a transport.

- `get(&key).await` reuses a healthy connection or joins a single shared factory
  call for the key. Waiters in the same flight share its result (success or
  error) without looping to retry on failure. Different keys connect
  independently. Cancelling the first or partial waiters leaves the shared
  factory call running for remaining waiters; dropping the last waiter
  synchronously drops the factory future and prunes any empty entry. A new
  request after failure or cancellation starts a fresh factory call.
  `get` returns `Result<H3Connection<T>, Arc<E>>`, where `E` implements
  `From<h3x::Error> + Send + Sync + 'static` and defaults to `h3x::Error`.
  A connection already unusable when construction returns is reported as an
  error instead of being cached or returned, unless another cached connection
  can be reused. `get` rechecks the result before returning it; a connection can
  still fail after it has been returned.
- `remove(&key)` removes the entry from reuse without sending GOAWAY or closing
  the transport. Calls already holding the removed entry may still finish and
  return its connection; they do not reinsert it or modify a replacement entry.
  Old and replacement entries may therefore temporarily have concurrent builds.
- Local/peer GOAWAY and connection termination automatically remove the matching
  connection through the constructor callback. Applications drive `listen` for
  peer requests. `get` also checks known failure and
  GOAWAY state, but a connection can still fail after it has been returned.
  Existing handles and admitted requests remain owned by the application.
- The pool has no shutdown or draining state. Dropping it releases cached handles
  without forcibly closing transports; applications manage connection shutdown.
- `drain()` removes entries and returns all their cached connections. It does not
  cancel pending construction or prevent concurrent insertion, and is not a
  shutdown barrier.

The factory controls connection timeouts. `get` returns factory errors when no
healthy connection is available in its entry.
After `pool.get(&key).await`, call a request method on the returned connection.
The pool leaves retries to the caller.

## Standard HTTP message adapters

The `polyfill` module defines `ReadRequest`, `ReadResponse`, `WriteRequest` and
`WriteResponse` for use with Axum, Wasmtime and other HTTP consumers. These
traits and the boxed `Body` are also available at the crate root.

```rust,no_run
# async fn upload(connection: &h3x::H3Connection<qtransport::ArcConnection>) -> Result<(), h3x::BoxError> {
use bytes::Bytes;
use h3x::polyfill::{ReadResponse, WriteRequest};
use http_body_util::{BodyExt, Full};

let upload = http::Request::post("https://example.com/upload")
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
task may still be sending data on QUIC. If an operation might end early, keep
a clone of the native message before converting it. You must use that handle
to stop an unread body or cancel an unfinished write. The sender
omits data and trailers for GET requests and for responses to HEAD or OPTIONS,
as well as 1xx, 204 and 304 responses.

## Errors

`h3x::Result<T>` returns `h3x::Error`, which contains a protocol `code` and a
descriptive `reason`. Use `error.code` for protocol decisions and `error.reason`
for diagnostics. Its `Stream` and `Connection` variants specify whether handling
the error aborts one request or the entire HTTP/3 connection. Error construction
requires this scope to be selected explicitly. Outgoing Body failures retain their original error through `Error::source`;
protocol failures keep their descriptive `reason`. Streams retain raw I/O errors until a protocol
boundary classifies them. Wrapping an `Error` in `io::Error` preserves its scope,
protocol code, and reason.

```rust
use h3x::{Error, ErrorCode};

let error = ErrorCode::MessageError.stream("missing pseudo-header :status");
assert_eq!(error.code, ErrorCode::MessageError);
assert_eq!(Error::from(std::io::Error::from(error.clone())), error);
```

h3x maps QUIC errors from open, accept and stream I/O. It preserves application
close reasons and treats a request stream reset as a stream failure.
Construct failures with `code.stream(reason)` or
`code.connection(reason)`, supplying both the context and scope at the point of failure.

## Server-Initiated Requests

Beneath the hood of a standard QUIC connection, both endpoints have equal ability to concurrently open bidirectional or unidirectional streams. However, the baseline HTTP/3 specification deliberately leaves server-initiated bidirectional streams unexploited. As explicitly stipulated in [**RFC 9114 - HTTP/3 Section 6.1**](https://datatracker.ietf.org/doc/html/rfc9114#section-6.1):

> HTTP/3 does not use server-initiated bidirectional streams, though an extension could define a use for these streams. Clients MUST treat receipt of a server-initiated bidirectional stream as a connection error of type H3_STREAM_CREATION_ERROR unless such an extension has been negotiated.

h3x uses exactly these server-initiated bidirectional streams so that the "server" can initiate requests to the "client."

## CONNECT and WebSocket tunnels

Extended CONNECT support is enabled and advertised automatically by both
`Settings::default()` and `Settings::new(...)`; no opt-in is required.
For CONNECT, drive `write_request` concurrently with response reception and use
a streaming Body whose data producer can wait for the successful response.
Before sending Extended CONNECT, check `connection.supports_extended_connect().await?`.
It waits for validated peer SETTINGS and returns `false` when the peer omits
or disables the setting. With the native API, use
`connection.connect("https://example.com/chat").await?` and call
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
fragmentation, and negotiated compression. Unknown frames are skipped; trailing
HEADERS and other prohibited frames produce a connection-level protocol error.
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
For WebSocket CONNECT requests, outgoing `ws://` and `wss://` URIs are normalized
to the required `http://` and `https://` target schemes respectively.
