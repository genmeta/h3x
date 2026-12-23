use std::sync::Arc;

use bytes::Bytes;
use http::Method;
use qtransport::{CancelStream, GetStreamId, StopSending, StreamId, VarInt};

use crate::{
    ArcWndBuf, ErrorCode, Result,
    common::{Read, Write, request::Request, response::Response},
    qpack::Field,
};

fn fields(values: &[(&'static str, &'static str)]) -> Vec<Field> {
    values
        .iter()
        .map(|(name, value)| Field {
            name: Bytes::from_static(name.as_bytes()),
            value: Bytes::from_static(value.as_bytes()),
            never_index: false,
        })
        .collect()
}

fn stream_id() -> StreamId {
    StreamId::from(VarInt::from_u32(5))
}

fn parse(values: &[(&'static str, &'static str)]) -> Result<Request<Read>> {
    Request::from_fields(stream_id(), fields(values), ArcWndBuf::new(1))
}

#[test]
fn rejects_malformed_request_pseudo_headers() {
    for values in [
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
            (":status", "200"),
        ][..],
        &[
            (":method", "GET"),
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
        ],
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            ("x-tag", "a"),
            (":path", "/"),
        ],
        &[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
            ("X-Tag", "a"),
        ],
    ] {
        assert!(matches!(
            parse(values),
            Err(error) if error.code == ErrorCode::MessageError
        ));
    }
}

#[test]
fn accepts_flexible_connect_pseudo_headers() {
    let connect = parse(&[(":method", "CONNECT")]).unwrap();
    assert_eq!(connect.authority(), "");

    let connect = parse(&[(":method", "CONNECT"), (":authority", "example.com:443")]).unwrap();
    assert_eq!(connect.authority(), "example.com:443");
    assert_eq!(connect.scheme(), "");
    assert_eq!(connect.path(), "");

    let extended = parse(&[
        (":method", "CONNECT"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/chat"),
        (":protocol", "websocket"),
    ])
    .unwrap();
    assert_eq!(extended.protocol(), Some("websocket"));

    parse(&[
        (":method", "CONNECT"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
    ])
    .unwrap();
    parse(&[
        (":method", "CONNECT"),
        (":authority", "example.com"),
        (":protocol", "websocket"),
    ])
    .unwrap();
}

#[test]
fn websocket_uri_schemes_are_normalized() {
    fn request(uri: &str, protocol: &str) -> Request<Write> {
        let request = http::Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .extension(Arc::<str>::from(protocol))
            .body(ArcWndBuf::new(1))
            .unwrap();
        Request::from_http(stream_id(), request)
    }

    assert_eq!(
        request("ws://example.com/chat", "websocket").scheme(),
        "http"
    );
    assert_eq!(
        request("wss://example.com/chat", "websocket").scheme(),
        "https"
    );
    assert_eq!(
        request("http://example.com/chat", "websocket").scheme(),
        "http"
    );
    assert_eq!(
        request("https://example.com/chat", "websocket").scheme(),
        "https"
    );

    // Other Extended CONNECT protocols keep their original scheme.
    assert_eq!(
        request("wss://example.com/chat", "connect-udp").scheme(),
        "wss"
    );

    // Metadata setters apply the same normalization as initial construction.
    let mut request = request("https://example.com/chat", "websocket");
    request.set_uri("ws://example.com/other".parse().unwrap());
    assert_eq!(request.scheme(), "http");

    let request = http::Request::builder()
        .method(Method::GET)
        .uri("wss://example.com/chat")
        .extension(Arc::<str>::from("websocket"))
        .body(ArcWndBuf::new(1))
        .unwrap();
    let mut request = Request::from_http(stream_id(), request);
    assert_eq!(request.scheme(), "wss");
    request.set_method(Method::CONNECT);
    assert_eq!(request.scheme(), "https");

    let request = http::Request::builder()
        .method(Method::CONNECT)
        .uri("wss://example.com/chat")
        .body(ArcWndBuf::new(1))
        .unwrap();
    let mut request = Request::from_http(stream_id(), request);
    request.set_protocol("websocket");
    assert_eq!(request.protocol(), Some("websocket"));
    assert_eq!(request.scheme(), "https");
}

#[test]
fn messages_keep_the_stream_id_across_cloning_and_cancellation() {
    let id = stream_id();
    let mut request = parse(&[(":method", "GET"), (":path", "/")]).unwrap();
    let mut response = Response::from_http(id, http::Response::new(ArcWndBuf::new(1)));
    request.stop(ErrorCode::RequestCancelled.into());
    response.cancel(ErrorCode::RequestCancelled.into());
    assert_eq!(request.stream_id(), id);
    assert_eq!(response.clone().stream_id(), id);

    let mut request = Request::from_http(id, http::Request::new(ArcWndBuf::new(1)));
    let mut response =
        Response::from_fields(id, fields(&[(":status", "200")]), ArcWndBuf::new(1)).unwrap();
    request.cancel(ErrorCode::RequestCancelled.into());
    response.stop(ErrorCode::RequestCancelled.into());
    assert_eq!(request.clone().stream_id(), id);
    assert_eq!(response.stream_id(), id);
}
