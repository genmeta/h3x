use support::connection_pair;
mod support;

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use h3x::{Body, BoxError, ReadRequest, ReadResponse, WriteRequest, WriteResponse};
use http::{Method, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody};
use tokio::io::AsyncWriteExt;

fn full(bytes: &'static [u8]) -> Body {
    Full::new(Bytes::from_static(bytes)).map_err(Into::into).boxed_unsync()
}
async fn collect(body: Body) -> Bytes {
    body.collect().await.unwrap().to_bytes()
}

#[tokio::test]
async fn local_extensions_survive_head_replacement_and_stay_off_the_wire() {
    let (client, server) = connection_pair();
    let (request, response) = client.post("/").await.unwrap();
    request.insert_extension(1u32).unwrap();
    response.insert_extension(2u32).unwrap();
    let outgoing = request.clone();
    let incoming = response.clone();
    let mut message = http::Request::post("/data").body(full(b"hello")).unwrap();
    message.extensions_mut().insert(99u32);
    request.write_request(message).await.unwrap();
    assert_eq!(outgoing.extension::<u32>().unwrap(), Some(1));
    let (request, response) = support::incoming(&server).await;
    assert_eq!(request.extension::<u32>().unwrap(), None);
    request.insert_extension(3u32).unwrap();
    let received = request.read_request().await.unwrap();
    assert_eq!(received.extensions().get::<u32>(), Some(&3));
    assert_eq!(collect(received.into_body()).await, "hello");
    response.insert_extension(4u32).unwrap();
    let reply = response.clone();
    response.write_response(http::Response::new(full(b"ok")), Method::POST).await.unwrap();
    assert_eq!(reply.extension::<u32>().unwrap(), Some(4));
    let received = incoming.read_response(Method::POST).await.unwrap();
    assert_eq!(received.extensions().get::<u32>(), Some(&2));
    assert_eq!(collect(received.into_body()).await, "ok");
}

#[tokio::test]
async fn content_length_request_and_response() {
    let (client, server) = connection_pair();
    let serving = tokio::spawn(async move {
        let (rs, ws) = support::incoming(&server).await;
        let request = rs.read_request().await.unwrap();
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri().path(), "/echo");
        assert_eq!(collect(request.into_body()).await, "hello");
        let response = http::Response::builder().header("content-length", "5").body(full(b"world")).unwrap();
        ws.write_response(response, Method::POST).await.unwrap();
    });
    let (ws, rs) = client.post("/echo").await.unwrap();
    let request = http::Request::builder()
        .method(Method::POST)
        .uri("https://example.com/echo")
        .header("content-length", "5")
        .body(full(b"hello"))
        .unwrap();
    let ((), response) = tokio::try_join!(ws.write_request(request), rs.read_response(Method::POST)).unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(collect(response.into_body()).await, "world");
    serving.await.unwrap();
}

#[tokio::test]
async fn adapter_resolves_relative_paths_and_rejects_cross_origin_replacements() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (client, server) = connection_pair();
        let (writer, response) = client.get("/").await.unwrap();
        writer.write_request(http::Request::get("https://other.org/").body(Body::default()).unwrap()).await.unwrap();
        assert_eq!(response.head_ready().await.unwrap_err().code, h3x::H3ErrorCode::MessageError);

        let (writer, response) = client.post("/").await.unwrap();
        writer.write_request(http::Request::post("/items").body(Body::default()).unwrap()).await.unwrap();
        let (request, mut reply) = support::incoming(&server).await;
        assert_eq!(request.uri().unwrap(), "https://example.com/items");
        reply.shutdown().await.unwrap();
        response.head_ready().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn adapters_keep_submitted_heads_when_sending_bodies() {
    let (client, server) = connection_pair();
    let (mut ws, rs) = client.post("/echo").await.unwrap();
    ws.flush().await.unwrap();
    let request = http::Request::get("/other").body(full(b"hello")).unwrap();
    ws.write_request(request).await.unwrap();
    let (peer_rs, mut peer_ws) = support::incoming(&server).await;
    let request = peer_rs.read_request().await.unwrap();
    assert_eq!(request.method(), Method::POST);
    assert_eq!(request.uri().path(), "/echo");
    assert_eq!(collect(request.into_body()).await, "hello");

    peer_ws.flush().await.unwrap();
    let response = http::Response::builder().status(StatusCode::NO_CONTENT).body(full(b"world")).unwrap();
    peer_ws.write_response(response, Method::POST).await.unwrap();
    let response = rs.read_response(Method::POST).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(collect(response.into_body()).await, "world");
}

#[tokio::test]
async fn completed_request_write_keeps_response_read_open() {
    let (client, server) = connection_pair();
    let (ws, rs) = client.post("/").await.unwrap();
    let request = http::Request::builder()
        .uri("https://example.com/")
        .method(Method::POST)
        .body(full(b"request complete"))
        .unwrap();
    ws.write_request(request).await.unwrap();
    let (peer_rs, peer_ws) = support::incoming(&server).await;
    let request = peer_rs.read_request().await.unwrap();
    assert_eq!(collect(request.into_body()).await, "request complete");
    let mut receiving = Box::pin(rs.read_response(Method::POST));
    assert!(tokio::time::timeout(Duration::from_millis(20), &mut receiving).await.is_err());
    peer_ws.write_response(http::Response::new(full(b"response complete")), Method::POST).await.unwrap();
    assert_eq!(collect(receiving.await.unwrap().into_body()).await, "response complete");
}

#[tokio::test]
async fn request_and_response_trailers_follow_streamed_data() {
    fn source(data: &'static [u8]) -> Body {
        let mut fields = http::HeaderMap::new();
        fields.append("x-checksum", http::HeaderValue::from_static("a"));
        fields.append("x-checksum", http::HeaderValue::from_static("b"));
        StreamBody::new(futures::stream::iter([
            Ok::<_, BoxError>(Frame::data(Bytes::from_static(data))),
            Ok(Frame::trailers(fields)),
        ]))
        .boxed_unsync()
    }
    let (client, server) = connection_pair();
    let serving = tokio::spawn(async move {
        let (rs, ws) = support::incoming(&server).await;
        let request = rs.read_request().await.unwrap();
        let received = request.into_body().collect().await.unwrap();
        assert_eq!(received.trailers().unwrap().get_all("x-checksum").iter().count(), 2);
        assert_eq!(received.to_bytes(), "hello");
        ws.write_response(http::Response::new(source(b"world")), Method::POST).await.unwrap();
    });
    let (ws, rs) = client.post("/").await.unwrap();
    let request =
        http::Request::builder().method(Method::POST).uri("https://example.com/").body(source(b"hello")).unwrap();
    let ((), response) = tokio::try_join!(ws.write_request(request), rs.read_response(Method::POST)).unwrap();
    let received = response.into_body().collect().await.unwrap();
    assert_eq!(received.trailers().unwrap().get_all("x-checksum").iter().count(), 2);
    assert_eq!(received.to_bytes(), "world");
    serving.await.unwrap();
}

#[tokio::test]
async fn connect_204_preserves_tunnel_data_after_request_fin() {
    let (client, server) = connection_pair();
    let (mut request, response) = client.connect("example.org:443").await.unwrap();
    request.shutdown().await.unwrap();
    let (_incoming, reply) = support::incoming(&server).await;
    let accepted = http::Response::builder().status(StatusCode::NO_CONTENT).body(full(b"tunnel")).unwrap();
    reply.write_response(accepted, Method::CONNECT).await.unwrap();
    let response = response.read_response(Method::CONNECT).await.unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(collect(response.into_body()).await, "tunnel");
}

#[tokio::test]
async fn websocket_over_extended_connect() {
    const CLIENT: &[u8] = b"\x81\x82\x01\x02\x03\x04\x69\x6b";
    const SERVER: &[u8] = b"\x81\x02ok";
    let (client, server) = connection_pair();
    let serving = tokio::spawn(async move {
        let (rs, ws) = support::incoming(&server).await;
        let request = rs.read_request().await.unwrap();
        assert_eq!(request.method(), Method::CONNECT);
        assert_eq!(request.extensions().get::<Arc<str>>().unwrap().as_ref(), "websocket");
        assert_eq!(request.uri().scheme_str(), Some("https"));
        assert_eq!(request.uri().path(), "/chat");
        let response = http::Response::builder().header("sec-websocket-protocol", "chat").body(full(SERVER)).unwrap();
        ws.write_response(response, Method::CONNECT).await.unwrap();
        assert_eq!(collect(request.into_body()).await, CLIENT);
    });
    let (ws, rs) = client.connect("https://example.com/chat").await.unwrap();
    let (release, released) = tokio::sync::oneshot::channel();
    let source = StreamBody::new(async_stream::stream! {
        released.await.unwrap();
        yield Ok::<_, BoxError>(Frame::data(Bytes::from_static(CLIENT)));
    })
    .boxed_unsync();
    let request = http::Request::builder()
        .method(Method::CONNECT)
        .uri("wss://example.com/chat")
        .extension(Arc::<str>::from("websocket"))
        .body(source)
        .unwrap();
    let sending = tokio::spawn(ws.write_request(request));
    let response = rs.read_response(Method::CONNECT).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    release.send(()).unwrap();
    assert_eq!(collect(response.into_body()).await, SERVER);
    sending.await.unwrap().unwrap();
    serving.await.unwrap();
}

#[tokio::test]
async fn known_frame_after_trailers_is_rejected() {
    for suffix in [&b"\x00\x00"[..], &b"\x01\x02\x00\x00"[..]] {
        let (client, server) = connection_pair();
        let (mut ws, rs) = support::raw_response(&client, &server).await;
        ws.write_all(b"\x01\x03\x00\x00\xd9\x01\x02\x00\x00").await.unwrap();
        ws.write_all(suffix).await.unwrap();
        ws.shutdown().await.unwrap();
        let response = rs.read_response(Method::GET).await.unwrap();
        let error = response.into_body().collect().await.unwrap_err();
        assert!(error.downcast_ref::<h3x::H3Error>().unwrap().code == h3x::H3ErrorCode::FrameUnexpected, "{error}");
    }
}

#[tokio::test]
async fn trailers_followed_by_fin_are_accepted() {
    let (client, server) = connection_pair();
    let (mut ws, rs) = support::raw_response(&client, &server).await;
    ws.write_all(b"\x01\x03\x00\x00\xd9\x01\x02\x00\x00").await.unwrap();
    ws.shutdown().await.unwrap();
    let response = rs.read_response(Method::GET).await.unwrap();
    assert!(collect(response.into_body()).await.is_empty());
}
