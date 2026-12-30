# Changelog

## [0.12.0] - 2026-12-30

### Breaking changes

- Upgrade to Rust 1.100.0 or newer and `dbasis = "2.0.*"`. Update custom
  transports and stream implementations together with h3x. Remove local
  Cargo patches pointing to the former dquic workspace member.
- Pair h3x 0.12 with dquic 0.14. Applications using dquic 0.13 should
  keep `h3x = "0.11"` and dbasis 1.1.

### Added

- Share local metadata across request and response handles with
  `insert_extension` and `extension`. Values survive header replacement and
  stay local to each peer. Requests reserve `Arc<str>` for Extended CONNECT.

### Changed

- Build the ESP-IDF example with dquic 0.14.0 and qtls 0.5.1 from crates.io.
  The example now shares dbasis 2.0 with h3x without a local dquic checkout.

### Fixed

- Wait for SNTP synchronization before publishing DDNS records in the
  ESP-IDF Wi-Fi example.

### Release versions

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `h3x` | 0.11.0 | 0.12.0 |

## [0.11.0] - 2026-12-28

### Breaking changes

- Use `dbasis 1.0.0` for QUIC transport and stream types. h3x re-exports
  `Transport`, `Role`, `StopSending` and `CancelStream` from dbasis. Applications
  using the published dquic 0.12.0 should keep `h3x = "0.10"`.
- Implement `dbasis::MaybeAppError` for `Transport::Error`. Awaiting
  `H3Connection::close` returns this native error. Use `H3Error::from(&error)`
  to convert it. h3x retains the code and reason without storing the original
  error as a source.
- Import `FutureResult` and `Cancelled` from the crate root. The `h3x::future`
  module has been removed. Replace `set(result)` with `with_result(result)`
  and `with(factory)` with `with_async(factory)`. Await or spawn the returned
  future to run the factory.

### Added

- Register `H3Connection::on_header_responsed` before cloning the listener
  connection to edit outgoing response headers before validation and encoding.

### Release versions

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `h3x` | 0.10.0 | 0.11.0 |

## [0.10.0] - 2026-12-25

### Breaking changes

- Pair h3x 0.10 with dquic 0.12, qbase 0.11 and qtransport 0.6. Custom
  transports must implement `Clone` and both stream halves must implement
  `GetStreamId`. Pass a `VarInt` to `stop`, `cancel` and `Settings::new`.
  Applications using dquic 0.10 can keep `h3x = "0.9"`.
- Construct connections with `H3Connection::new(native, authority, settings)`.
  Use `reusable` for separate termination and GOAWAY callbacks. Call
  `close(code, reason)` to start closing and await it to observe termination.
- Replace `open_bi` with a method helper such as `get` or `post`, or use
  `execute(method, uri)`. Replace `accept_bi` with `listen(handler)`.
  Request and response handles share headers and body data across clones.
  The first nonempty write, flush or shutdown freezes outgoing headers.
- Migrate `Error` and `ErrorCode` to `H3Error` and `H3ErrorCode`. Header
  accessors now return a result. Await `head_ready()` before reading a reply.
- `Pool<T>` now takes a QUIC factory keyed by HTTPS authority. Use `get` to
  share a dial, `add` for accepted connections and `remove` with the returned
  ID to evict one connection.

### Changed

- Encode and decode HTTP fields directly in QPACK. Use the standard HTTP
  message adapters to stream bodies and trailers through bounded windows.
- Update the ESP-IDF example to dquic 0.12.0 and qtls 0.4.0.

### Fixed

- Validate request authority, pseudo-headers, headers, trailers and streamed
  Content-Length. Wait for peer permission before encoding Extended CONNECT
  and enforce DATA-only framing for successful tunnels.

### Release versions

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `h3x` | 0.9.0 | 0.10.0 |

## [0.9.0] - 2026-12-16

### Breaking changes

- Upgrade to dquic 0.10 alongside h3x 0.9. After negotiating ALPN `h3`, pass
  `dquic::ArcConnection` directly to `H3Connection::new` and remove the adapter.
  Applications using dquic 0.9 should keep `h3x = "0.8"`.
- `h3x::Transport` and `h3x::Role` now come from qtransport 0.4. Custom
  transports must use `StreamId` and `qtransport::Error` for open and accept
  operations. `Transport::close(code, reason)` starts closing immediately and
  returns a future for the terminal error.
- Remove `h3x::TransportError`. Carry `qtransport::StreamError` in I/O errors
  so h3x can distinguish a request stream reset from a connection failure.

### Changed

- Use qbase 0.9 and qtransport 0.4, including its `StopSending` and
  `CancelStream` re-exports, in place of a direct qrecovery dependency.
- Update the ESP-IDF example to use native dquic connections and support
  ESP32-S3 Wi-Fi, mDNS discovery and concurrent HTTP/3 clients.

### Release versions

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `h3x` | 0.8.2 | 0.9.0 |

## [0.8.2] - 2026-12-11

### Fixed

- Merge contiguous partial writes in the body window.
- Drain locally buffered response data after transport termination, including
  when the reader is backpressured.

### Release versions

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `h3x` | 0.8.1 | 0.8.2 |

## [0.8.1] - 2026-12-08

### Fixed

- Share in-flight `Pool::get` factory results (both successes and errors) across
  concurrent callers for the same key so dial failures do not trigger serial
  retry storms.
- Preserve an active shared dial when the first or partial callers are
  cancelled, and synchronously drop the factory future and prune empty entries
  when the last waiter leaves.

### Changed

- `Pool::get` now returns `Result<H3Connection<T>, Arc<E>>`. The error type
  `E` can be non-`Clone` and must implement `Send + Sync + 'static` on `Pool`
  methods and `From<h3x::Error>` on `Pool::get`.

### Release versions

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `h3x` | 0.8.0 | 0.8.1 |

## [0.8.0] - 2026-12-05

### Changed

- Use qbase and qrecovery 0.8.0 from the dquic 0.9.0 release.
- Require transport adapters to use qbase and qrecovery 0.8. The shared `Role`
  type and cancellation traits now come from that release series; update dquic
  adapters together with h3x.

### Release versions

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `h3x` | 0.7.0 | 0.8.0 |

## [0.7.0] - 2026-10-12

### Changed

- Rework native HTTP/3 streams, QPACK feedback and cancellation.
- Coordinate connection pooling and expose validated peer SETTINGS.
- Use qbase and qrecovery 0.7.0 from the dquic 0.8.0 release.

### Release versions

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `h3x` | 0.6.2 | 0.7.0 |


## [0.6.2] - 2026-08-24

### Changed

- Adapt QUIC client and server configuration to dquic's consolidated
  `keep_alive(duration, heartbeat_interval)` interface and pass both values to
  every connection.

### Dependencies

- Align the direct `netdev` dependency with dquic's public interface types by
  upgrading to v0.46 and requiring dquic v0.7.2.

## [0.6.1] - 2026-08-11

### Changed

- Add wildcard interface binding policies to DQuic endpoint construction.
- Adapt the DQuic network and endpoint layers to the latest resolver and
  endpoint APIs.

### Dependencies

- Release manifests target `dquic` v0.7.1.
