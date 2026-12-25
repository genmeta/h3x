use std::sync::Arc;

use bytes::Bytes;
use futures::FutureExt;
use http::{HeaderValue, Method, StatusCode, header};
use qtransport::{CancelStream, GetStreamId, StopSending, StreamId, VarInt};
use tokio::io::AsyncWriteExt;

use crate::{
    ArcWndBuf, H3ErrorCode, Result, Trailers,
    core::{Read, Write, request::Request, response::Response},
    qpack::Field,
    unit::borrow_field,
};

fn field((name, value): (&'static str, &'static str)) -> Field {
    Field { name: Bytes::from_static(name.as_bytes()), value: Bytes::from_static(value.as_bytes()), never_index: false }
}

fn stream_id() -> StreamId {
    StreamId::from(VarInt::from_u32(5))
}

fn parse(values: &[(&'static str, &'static str)]) -> Result<Request<Read>> {
    Ok(Request::from_parts(
        stream_id(),
        Request::parse_head(&mut values.iter().copied().map(field))?,
        ArcWndBuf::with_capacity(1),
    ))
}

#[test]
fn rejects_malformed_request_pseudo_headers() {
    for values in [
        &[(":method", "GET"), (":scheme", "https"), (":authority", "example.com"), (":path", "/"), (":status", "200")]
            [..],
        &[(":method", "GET"), (":method", "POST"), (":scheme", "https"), (":authority", "example.com"), (":path", "/")],
        &[(":method", "GET"), (":scheme", "https"), (":authority", "example.com"), ("x-tag", "a"), (":path", "/")],
        &[(":method", "GET"), (":scheme", "https"), (":authority", "example.com"), (":path", "/"), ("X-Tag", "a")],
    ] {
        assert!(matches!(
            parse(values),
            Err(error) if error.code == H3ErrorCode::MessageError
        ));
    }
}

#[test]
fn invalid_regular_fields_fail_only_the_message_stream() {
    for invalid in [
        ("connection", "close"),
        ("proxy-connection", "keep-alive"),
        ("keep-alive", "timeout=5"),
        ("transfer-encoding", "chunked"),
        ("upgrade", "websocket"),
        ("http2-settings", "AAEAABAA"),
        ("te", "trailers, gzip"),
        ("te", ""),
        ("X-Test", "value"),
        ("bad name", "value"),
        ("x-test", "a\rb"),
        ("x-test", "a\nb"),
        ("x-test", "a\0b"),
        ("x-test", " leading"),
        ("x-test", "trailing "),
        ("x-test", "\tleading"),
        ("x-test", "trailing\t"),
    ] {
        let request =
            [(":method", "GET"), (":scheme", "https"), (":authority", "example.org"), (":path", "/"), invalid];
        let response = [(":status", "200"), invalid];
        for error in [
            parse(&request).unwrap_err(),
            Response::parse_head(&mut response.into_iter().map(field)).unwrap_err(),
            Trailers::parse_fields(&mut std::iter::once(field(invalid))).unwrap_err(),
        ] {
            assert_eq!(error.code, H3ErrorCode::MessageError, "{invalid:?}");
            assert!(!error.is_connection());
        }
    }
}

#[test]
fn te_is_only_allowed_for_trailers_in_request_headers() {
    let request =
        [(":method", "GET"), (":scheme", "https"), (":authority", "example.org"), (":path", "/"), ("te", "Trailers")];
    assert_eq!(parse(&request).unwrap().headers().unwrap()[header::TE], "Trailers");
    let response = [(":status", "200"), ("te", "trailers")];
    let error = Response::parse_head(&mut response.into_iter().map(field)).unwrap_err();
    assert_eq!(error.code, H3ErrorCode::MessageError);
}

#[test]
fn trailers_reject_header_only_fields_and_preserve_extension_values() {
    for (name, value) in [
        (":status", "200"),
        ("te", "trailers"),
        ("host", "example.org"),
        ("content-length", "0"),
        ("content-type", "text/plain"),
        ("content-encoding", "gzip"),
        ("trailer", "x-test"),
        ("authorization", "Bearer token"),
        ("cache-control", "no-cache"),
    ] {
        let error = Trailers::parse_fields(&mut std::iter::once(field((name, value)))).unwrap_err();
        assert_eq!(error.code, H3ErrorCode::MessageError, "{name}");
        assert!(!error.is_connection());
    }
    let mut fields = [("x-test", ""), ("x-test", "a\tb")].map(field);
    fields[1].never_index = true;
    let trailers = Trailers::parse_fields(&mut fields.into_iter()).unwrap();
    let mut values = trailers.get_all("x-test").iter();
    assert_eq!(values.next().unwrap(), "");
    let second = values.next().unwrap();
    assert_eq!(second, "a\tb");
    assert!(second.is_sensitive());
}

#[test]
fn request_target_requires_an_unambiguous_authority_and_absolute_path() {
    let get = (":method", "GET");
    let scheme = (":scheme", "https");
    let authority = (":authority", "example.com");
    let path = (":path", "/");
    let host = ("host", "EXAMPLE.com");
    for fields in [
        &[scheme, authority, path][..],
        &[get, path],
        &[get, authority, path],
        &[get, scheme, authority],
        &[get, scheme, path],
        &[get, (":scheme", "1http"), authority, path],
        &[get, scheme, (":authority", ""), path, host],
        &[get, scheme, (":authority", "user@example.com"), path],
        &[get, scheme, (":authority", "example.com:bad"), path],
        &[get, scheme, (":authority", "example.com:+80"), path],
        &[get, scheme, (":authority", "[invalid]"), path],
        &[get, scheme, (":authority", "[::1]extra:80"), path],
        &[get, scheme, path, ("host", "")],
        &[get, scheme, path, ("host", "user@example.com")],
        &[get, scheme, path, host, host],
        &[get, scheme, authority, path, ("host", "other.example")],
        &[get, scheme, authority, path, ("host", "example.com:8443")],
        &[get, scheme, authority, path, (":protocol", "websocket")],
        &[(":method", "OPTIONS"), (":path", "*")],
    ] {
        assert_eq!(parse(fields).unwrap_err().code, H3ErrorCode::MessageError, "{fields:?}");
    }
    for value in ["", "*", "?q=1", "relative", "//host", "/a#fragment", "/%xx", "/%2", "/a b"] {
        let error = parse(&[get, scheme, authority, (":path", value)]).unwrap_err();
        assert_eq!(error.code, H3ErrorCode::MessageError, "{value:?}");
    }

    let request = parse(&[get, scheme, (":path", "/a%20b?q=1"), host]).unwrap();
    assert_eq!(request.uri().unwrap(), "https://example.com/a%20b?q=1");
    assert_eq!(request.headers().unwrap()[header::HOST], "EXAMPLE.com");
    parse(&[get, scheme, authority, path, host]).unwrap();
    let options = parse(&[(":method", "OPTIONS"), scheme, authority, (":path", "*")]).unwrap();
    assert_eq!(options.path().unwrap(), "*");
}

#[test]
fn connect_requires_host_and_port_or_a_complete_extended_target() {
    let method = (":method", "CONNECT");
    let scheme = (":scheme", "https");
    let authority = (":authority", "example.com:443");
    let path = (":path", "/chat");
    let protocol = (":protocol", "websocket");
    for fields in [
        &[method][..],
        &[method, ("host", "example.com:443")],
        &[method, (":authority", "example.com")],
        &[method, (":authority", ":443")],
        &[method, (":authority", "example.com:")],
        &[method, (":authority", "example.com:abc")],
        &[method, (":authority", "example.com:65536")],
        &[method, (":authority", "user@example.com:443")],
        &[method, scheme, authority, path],
        &[method, authority, protocol],
        &[method, scheme, path, protocol, ("host", "example.com")],
        &[method, scheme, authority, path, (":protocol", "")],
        &[method, scheme, authority, path, (":protocol", "a/b")],
        &[method, scheme, authority, path, protocol, protocol],
        &[method, (":scheme", "wss"), authority, path, protocol],
    ] {
        assert_eq!(parse(fields).unwrap_err().code, H3ErrorCode::MessageError, "{fields:?}");
    }

    let connect = parse(&[method, authority]).unwrap();
    assert_eq!(connect.authority().unwrap(), "example.com:443");
    assert_eq!(connect.scheme().unwrap(), "");
    assert_eq!(connect.path().unwrap(), "");

    let extended = parse(&[
        (":method", "CONNECT"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/chat"),
        (":protocol", "websocket"),
    ])
    .unwrap();
    assert_eq!(extended.protocol().unwrap().as_deref(), Some("websocket"));

    parse(&[method, (":authority", "[::1]:443")]).unwrap();
    parse(&[method, scheme, authority, path, (":protocol", "connect-udp")]).unwrap();
}

#[test]
fn websocket_uri_schemes_are_normalized() {
    fn request(uri: &str, protocol: &str) -> Request<Write> {
        let request = http::Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .extension(Arc::<str>::from(protocol))
            .body(ArcWndBuf::with_capacity(1))
            .unwrap();
        Request::from_http(stream_id(), request, http::uri::Authority::from_static("example.com"))
    }

    assert_eq!(request("ws://example.com/chat", "websocket").scheme().unwrap(), "http");
    assert_eq!(request("wss://example.com/chat", "websocket").scheme().unwrap(), "https");
    assert_eq!(request("http://example.com/chat", "websocket").scheme().unwrap(), "http");
    assert_eq!(request("https://example.com/chat", "websocket").scheme().unwrap(), "https");

    // Other Extended CONNECT protocols keep their original scheme.
    assert_eq!(request("wss://example.com/chat", "connect-udp").scheme().unwrap(), "wss");

    // Metadata setters apply the same normalization as initial construction.
    let request = request("https://example.com/chat", "websocket");
    request.set_uri("ws://example.com/other".parse().unwrap());
    assert_eq!(request.scheme().unwrap(), "http");

    let request = http::Request::builder()
        .method(Method::GET)
        .uri("wss://example.com/chat")
        .extension(Arc::<str>::from("websocket"))
        .body(ArcWndBuf::with_capacity(1))
        .unwrap();
    let request = Request::from_http(stream_id(), request, http::uri::Authority::from_static("example.com"));
    assert_eq!(request.scheme().unwrap(), "wss");
    request.set_method(Method::CONNECT);
    assert_eq!(request.scheme().unwrap(), "https");

    let request = http::Request::builder()
        .method(Method::CONNECT)
        .uri("wss://example.com/chat")
        .body(ArcWndBuf::with_capacity(1))
        .unwrap();
    let request = Request::from_http(stream_id(), request, http::uri::Authority::from_static("example.com"));
    request.set_protocol("websocket");
    assert_eq!(request.protocol().unwrap().as_deref(), Some("websocket"));
    assert_eq!(request.scheme().unwrap(), "https");
}

#[test]
fn messages_keep_the_stream_id_across_cloning_and_cancellation() {
    let id = stream_id();
    let mut request =
        parse(&[(":method", "GET"), (":scheme", "https"), (":authority", "example.org"), (":path", "/")]).unwrap();
    let mut response = Response::from_http(id, http::Response::new(ArcWndBuf::with_capacity(1)));
    request.stop(H3ErrorCode::RequestCancelled.into());
    response.cancel(H3ErrorCode::RequestCancelled.into());
    assert_eq!(request.stream_id(), id);
    assert_eq!(response.clone().stream_id(), id);

    let mut request = Request::from_http(
        id,
        http::Request::new(ArcWndBuf::with_capacity(1)),
        http::uri::Authority::from_static("example.com"),
    );
    let mut response = Response::<Read>::from_parts(
        id,
        Response::parse_head(&mut std::iter::once(field((":status", "200")))).unwrap(),
        ArcWndBuf::with_capacity(1),
    );
    request.cancel(H3ErrorCode::RequestCancelled.into());
    response.stop(H3ErrorCode::RequestCancelled.into());
    assert_eq!(request.clone().stream_id(), id);
    assert_eq!(response.stream_id(), id);
}

#[test]
fn request_clone_encodes_changes_made_after_cloning() {
    let request = Request::from_http(
        stream_id(),
        http::Request::new(ArcWndBuf::with_capacity(1)),
        http::uri::Authority::from_static("example.com"),
    );
    let writer = request.clone();
    request
        .set_method(Method::CONNECT)
        .set_uri("wss://example.com/chat?room=1".parse().unwrap())
        .set_protocol("websocket")
        .set_header(header::ACCEPT, HeaderValue::from_static("text/plain"))
        .append_header(header::ACCEPT, HeaderValue::from_static("application/json"));

    assert_eq!(writer.method().unwrap(), Method::CONNECT);
    assert_eq!(writer.uri().unwrap(), "https://example.com/chat?room=1");
    assert_eq!(writer.path().unwrap(), "/chat?room=1");
    assert_eq!(writer.headers().unwrap().get_all(header::ACCEPT).iter().count(), 2);
    let expected = [
        (":method", "CONNECT"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/chat?room=1"),
        (":protocol", "websocket"),
        ("accept", "text/plain"),
        ("accept", "application/json"),
    ]
    .map(field);
    let (head, _) = writer.into_parts().unwrap();
    assert!(crate::core::request::fields(&head).eq(expected.iter().map(borrow_field)));
    request.set_method(Method::GET);
    assert_eq!(head.method, Method::CONNECT);
    assert_eq!(head.uri, "https://example.com/chat?room=1");
}

#[test]
fn response_clone_observes_status_and_sensitive_headers() {
    let response = Response::from_http(stream_id(), http::Response::new(ArcWndBuf::with_capacity(1)));
    let writer = response.clone();
    let mut cookie = HeaderValue::from_static("a=1");
    cookie.set_sensitive(true);
    response
        .set_status(StatusCode::CREATED)
        .set_header(header::SET_COOKIE, cookie)
        .append_header(header::SET_COOKIE, HeaderValue::from_static("b=2"));

    let mut expected = [(":status", "201"), ("set-cookie", "a=1"), ("set-cookie", "b=2")].map(field);
    expected[1].never_index = true;
    assert_eq!(writer.status().unwrap(), StatusCode::CREATED);
    assert!(writer.headers().unwrap()[header::SET_COOKIE].is_sensitive());
    let (head, _) = writer.into_parts().unwrap();
    assert!(crate::core::response::fields(&head).eq(expected.iter().map(borrow_field)));
    response.set_status(StatusCode::OK);
    assert_eq!(head.status, StatusCode::CREATED);
    assert!(head.headers[header::SET_COOKIE].is_sensitive());
}

#[tokio::test]
async fn head_ready_precedes_body_backpressure_and_is_shared_by_clones() {
    let mut request_body = ArcWndBuf::with_capacity(1);
    let mut response_body = ArcWndBuf::with_capacity(1);
    request_body.write_all(b"a").await.unwrap();
    response_body.write_all(b"b").await.unwrap();
    let mut request = Request::from_http(
        stream_id(),
        http::Request::new(request_body),
        http::uri::Authority::from_static("example.com"),
    );
    let mut response = Response::from_http(stream_id(), http::Response::new(response_body));
    let mut request_ready = request.clone().head_ready();
    let mut response_ready = response.clone().head_ready();

    assert_eq!(request.write(b"").await.unwrap(), 0);
    assert_eq!(response.write(b"").await.unwrap(), 0);
    assert!(futures::poll!(&mut request_ready).is_pending());
    assert!(futures::poll!(&mut response_ready).is_pending());

    assert!(request.write(b"x").now_or_never().is_none());
    assert!(futures::poll!(&mut request_ready).is_ready());
    assert!(futures::poll!(&mut response_ready).is_pending());
    assert!(response.write(b"y").now_or_never().is_none());
    assert!(futures::poll!(&mut response_ready).is_ready());
}

#[tokio::test]
async fn flush_and_shutdown_submit_heads_without_body_data() {
    for shutdown in [false, true] {
        let mut request = Request::from_http(
            stream_id(),
            http::Request::new(ArcWndBuf::with_capacity(1)),
            http::uri::Authority::from_static("example.com"),
        );
        let mut response = Response::from_http(stream_id(), http::Response::new(ArcWndBuf::with_capacity(1)));
        if shutdown {
            request.shutdown().await.unwrap();
            response.shutdown().await.unwrap();
        } else {
            request.flush().await.unwrap();
            response.flush().await.unwrap();
        }
        assert!(request.head_ready().now_or_never().is_some());
        assert!(response.head_ready().now_or_never().is_some());
        if !shutdown {
            request.write_all(b"x").await.unwrap();
            response.write_all(b"y").await.unwrap();
        }
    }
}

#[tokio::test]
async fn cancelling_an_unsubmitted_message_fails_its_head_waiter() {
    let id = stream_id();
    let mut request = Request::from_http(
        id,
        http::Request::new(ArcWndBuf::with_capacity(1)),
        http::uri::Authority::from_static("example.com"),
    );
    let mut response = Response::from_http(id, http::Response::new(ArcWndBuf::with_capacity(1)));
    let code = H3ErrorCode::RequestCancelled;
    request.cancel(code.into());
    response.cancel(code.into());
    assert_eq!(request.head_ready().await.unwrap_err().code, code);
    assert_eq!(response.head_ready().await.unwrap_err().code, code);
}
