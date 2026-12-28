mod support;

use std::time::Duration;

use dmaterial::{GetStreamId, StreamId};
use h3x::{H3Connection, H3ErrorCode, Role, Settings, Transport};
use http::{HeaderValue, Method, StatusCode, header};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

#[tokio::test]
async fn method_helpers_deliver_decoded_heads_and_independent_bodies() {
    timeout(Duration::from_secs(3), async {
        let (client, server) = support::connection_pair();
        let listening = tokio::spawn(async move {
            server
                .listen(|mut request, mut response| async move {
                    assert_eq!(request.stream_id(), response.stream_id());
                    assert_eq!(request.scheme()?, "https");
                    assert_eq!(request.authority()?, "example.com");
                    let method = request.method()?;
                    if method == Method::OPTIONS {
                        assert_eq!(request.path()?, "*");
                    } else {
                        assert_eq!(request.path()?, "/item?q=1");
                    }
                    assert_eq!(request.headers()?[header::ACCEPT], "text/plain");
                    let mut data = Vec::new();
                    request.read_to_end(&mut data).await?;
                    if matches!(method, Method::POST | Method::QUERY) {
                        assert_eq!(data, vec![42; 150_000]);
                    } else {
                        assert!(data.is_empty());
                    }
                    response.set_status(StatusCode::CREATED);
                    response.set_header(header::ALLOW, HeaderValue::from_str(method.as_str()).unwrap());
                    response.write_all(b"ok").await?;
                    response.shutdown().await?;
                    Ok(())
                })
                .await
        });
        let path = "/item?q=1";
        for (i, method) in [
            Method::GET,
            Method::POST,
            Method::HEAD,
            Method::PUT,
            Method::DELETE,
            Method::PATCH,
            Method::OPTIONS,
            Method::TRACE,
            Method::QUERY,
        ]
        .into_iter()
        .enumerate()
        {
            let (mut req, mut resp) = match method {
                Method::GET => client.get(path).await,
                Method::POST => client.post(path).await,
                Method::HEAD => client.head(path).await,
                Method::PUT => client.put(path).await,
                Method::DELETE => client.delete(path).await,
                Method::PATCH => client.patch(path).await,
                Method::OPTIONS => client.options("*").await,
                Method::TRACE => client.trace(path).await,
                Method::QUERY => client.query(path).await,
                _ => unreachable!(),
            }
            .unwrap();
            assert_eq!(req.method().unwrap(), method);
            assert_eq!(req.authority().unwrap(), "example.com");
            assert_eq!(req.stream_id(), StreamId::new(Role::Client, dmaterial::Dir::Bi, i as u64));
            assert_eq!(req.stream_id(), resp.stream_id());
            req.set_header(header::ACCEPT, HeaderValue::from_static("text/plain"));
            if matches!(method, Method::POST | Method::QUERY) {
                req.write_all(&vec![42; 150_000]).await.unwrap();
            }
            req.shutdown().await.unwrap();
            resp.head_ready().await.unwrap();
            assert_eq!(resp.status().unwrap(), StatusCode::CREATED);
            assert_eq!(resp.headers().unwrap()[header::ALLOW], method.as_str());
            let mut data = Vec::new();
            resp.read_to_end(&mut data).await.unwrap();
            assert_eq!(
                data,
                if matches!(method, Method::HEAD | Method::OPTIONS) {
                    &b""[..]
                } else {
                    b"ok"
                }
            );
        }
        listening.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn listen_applies_response_headers_once_before_encoding() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use h3x::{Body, WriteResponse};

    timeout(Duration::from_secs(2), async {
        let (client, mut server) = support::connection_pair();
        let dates = ["Mon, 28 Dec 2026 00:00:00 GMT", "Mon, 28 Dec 2026 00:00:01 GMT"];
        let count = AtomicUsize::new(0);
        server.on_header_responsed(move |headers| {
            headers.entry(header::SERVER).or_insert(HeaderValue::from_static("default"));
            headers.insert(header::DATE, HeaderValue::from_static(dates[count.fetch_add(1, Ordering::Relaxed)]));
        });
        let (mut request, response) = client.get("/cancel").await.unwrap();
        request.shutdown().await.unwrap();
        let (_incoming, reply) = support::incoming(&server).await;
        drop(reply);
        assert_eq!(response.head_ready().await.unwrap_err().code, H3ErrorCode::RequestCancelled);

        for (i, expected) in ["default", "app"].into_iter().enumerate() {
            let (mut request, response) = client.get("/").await.unwrap();
            request.shutdown().await.unwrap();
            let (incoming, mut reply) = support::incoming(&server).await;
            if i == 0 {
                reply.flush().await.unwrap();
                response.head_ready().await.unwrap();
                assert!(!reply.headers().unwrap().contains_key(header::DATE));
                reply.shutdown().await.unwrap();
            } else {
                let message = http::Response::builder().header(header::SERVER, "app").body(Body::default()).unwrap();
                reply.write_response(message, incoming.method().unwrap()).await.unwrap();
            }
            response.head_ready().await.unwrap();
            let headers = response.headers().unwrap();
            assert_eq!(headers[header::SERVER], expected);
            assert_eq!(headers[header::DATE], dates[i]);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn response_callback_fields_are_validated_before_encoding() {
    let (client, mut server) = support::connection_pair();
    server.on_header_responsed(|headers| {
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    });
    let (mut request, response) = client.get("/").await.unwrap();
    request.shutdown().await.unwrap();
    let (_incoming, mut reply) = support::incoming(&server).await;
    reply.shutdown().await.unwrap();
    assert_eq!(response.head_ready().await.unwrap_err().code, H3ErrorCode::MessageError);
}

#[tokio::test]
async fn submitted_target_is_validated_without_affecting_the_next_request() {
    timeout(Duration::from_secs(2), async {
        let (client, server) = support::connection_pair();
        for target in ["https://other.org/items", "https://example.com:8443/items", "http://example.com/items"] {
            let (mut request, response) = client.get("/").await.unwrap();
            request.set_uri(target.parse().unwrap());
            request.shutdown().await.unwrap();
            assert_eq!(response.head_ready().await.unwrap_err().code, H3ErrorCode::MessageError, "{target}");
        }

        let (empty, _) = client.get(http::Uri::builder().build().unwrap()).await.unwrap();
        assert_eq!(empty.uri().unwrap(), "https://example.com/");
        let (mut request, response) = client.get("https://EXAMPLE.com:443?q=1").await.unwrap();
        request.shutdown().await.unwrap();
        let (incoming, mut reply) = support::incoming(&server).await;
        assert_eq!(incoming.path().unwrap(), "/?q=1");
        reply.shutdown().await.unwrap();
        response.head_ready().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn path_replacements_and_extended_connect_use_the_bound_authority() {
    timeout(Duration::from_secs(2), async {
        let (client, server) = support::connection_pair();
        let (mut request, response) = client.connect("/chat").await.unwrap();
        request.set_uri("/rooms?id=1".parse().unwrap()).set_protocol("websocket");
        assert_eq!(request.uri().unwrap(), "https://example.com/rooms?id=1");
        request.flush().await.unwrap();
        let (incoming, mut reply) = support::incoming(&server).await;
        assert_eq!(incoming.uri().unwrap(), "https://example.com/rooms?id=1");
        assert_eq!(incoming.protocol().unwrap().as_deref(), Some("websocket"));
        reply.shutdown().await.unwrap();
        response.head_ready().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn extended_connect_waits_for_settings_without_blocking_other_streams() {
    use h3x::CancelStream;

    let (client, peer) = support::transport_pair();
    let conn = H3Connection::new(client, "example.com", Settings::default()).unwrap();
    let (mut cancelled, response) = conn.connect("/cancel").await.unwrap();
    cancelled.set_protocol("websocket");
    cancelled.flush().await.unwrap();
    let (_, _cancelled_stream) = peer.accept_bi().await.unwrap();

    let mut streams = Vec::new();
    for path in ["/chat", "/other"] {
        let (mut request, response) = conn.get(path).await.unwrap();
        request.set_method(Method::CONNECT).set_protocol("websocket");
        request.write_all(b"early").await.unwrap();
        request.shutdown().await.unwrap();
        let (_, stream) = peer.accept_bi().await.unwrap();
        streams.push((stream, response));
    }
    let (mut plain, _reply) = conn.connect("proxy.example:443").await.unwrap();
    plain.flush().await.unwrap();
    let (_, (mut wire, _writer)) = peer.accept_bi().await.unwrap();
    assert_eq!(timeout(Duration::from_secs(1), wire.read_u8()).await.unwrap().unwrap(), 1);
    for ((wire, _), _) in &mut streams {
        assert!(timeout(Duration::from_millis(10), wire.read_u8()).await.is_err());
    }

    cancelled.cancel(H3ErrorCode::RequestCancelled.into());
    let error = timeout(Duration::from_secs(1), response.head_ready()).await.unwrap().unwrap_err();
    assert_eq!(error.code, H3ErrorCode::RequestCancelled);

    let (_, mut control) = peer.open_uni().await.unwrap().unwrap();
    control.write_all(&[0, 4, 2, 8, 1]).await.unwrap();
    for ((mut wire, _writer), _response) in streams {
        let mut bytes = Vec::new();
        timeout(Duration::from_secs(1), wire.read_to_end(&mut bytes)).await.unwrap().unwrap();
        assert_eq!(bytes[0], 1);
        assert!(bytes.ends_with(b"\x00\x05early"));
    }
}

#[tokio::test(start_paused = true)]
async fn extended_connect_disabled_or_omitted_only_cancels_the_request() {
    for settings in [&[0, 4, 0][..], &[0, 4, 2, 8, 0]] {
        let (client, peer) = support::transport_pair();
        let conn = H3Connection::new(client, "example.com", Settings::default()).unwrap();
        let (_, mut control) = peer.open_uni().await.unwrap().unwrap();
        control.write_all(settings).await.unwrap();
        for _ in 0..2 {
            let (mut request, response) = conn.connect("/chat").await.unwrap();
            request.set_protocol("websocket");
            request.flush().await.unwrap();
            let (_, (mut wire, _writer)) = peer.accept_bi().await.unwrap();
            let error = timeout(Duration::from_secs(1), response.head_ready()).await.unwrap().unwrap_err();
            assert!(matches!(error, h3x::H3Error::Stream(_)));
            assert_eq!(error.code, H3ErrorCode::RequestCancelled);
            assert!(error.reason.contains("Extended CONNECT"));
            assert_eq!(h3x::H3Error::from_stream_io(wire.read_u8().await.unwrap_err()).code, error.code);
        }
        let (mut request, _response) = conn.get("/ok").await.unwrap();
        request.shutdown().await.unwrap();
        let (_, (mut wire, _writer)) = peer.accept_bi().await.unwrap();
        assert_eq!(timeout(Duration::from_secs(1), wire.read_u8()).await.unwrap().unwrap(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn goaway_rejects_a_waiting_extended_connect_before_it_can_send() {
    let (client, peer) = support::transport_pair();
    let conn = H3Connection::new(client, "example.com", Settings::default()).unwrap();
    let (mut request, response) = conn.connect("/chat").await.unwrap();
    request.set_protocol("websocket");
    request.flush().await.unwrap();
    let (_, (mut wire, _writer)) = peer.accept_bi().await.unwrap();
    assert!(timeout(Duration::from_millis(10), wire.read_u8()).await.is_err());
    let (_, mut control) = peer.open_uni().await.unwrap().unwrap();
    // Both frames are available before the waiting writer runs again.
    control.write_all(&[0, 4, 2, 8, 1, 7, 1, 0]).await.unwrap();
    let error = timeout(Duration::from_secs(1), response.head_ready()).await.unwrap().unwrap_err();
    assert_eq!(error.code, H3ErrorCode::RequestRejected);
    assert_eq!(h3x::H3Error::from_stream_io(wire.read_u8().await.unwrap_err()).code, error.code);
}

#[tokio::test(start_paused = true)]
async fn reverse_extended_connect_uses_the_peer_field_limit_before_encoding() {
    let (peer, server) = support::transport_pair();
    let conn = H3Connection::new(server, "client.example", Settings::default()).unwrap();
    let (mut request, response) = conn.connect("/chat").await.unwrap();
    request.set_protocol("websocket");
    request.flush().await.unwrap();
    let (_, (mut wire, _writer)) = peer.accept_bi().await.unwrap();
    assert!(timeout(Duration::from_millis(10), wire.read_u8()).await.is_err());
    let (_, mut control) = peer.open_uni().await.unwrap().unwrap();
    // ENABLE_CONNECT_PROTOCOL = 1, MAX_FIELD_SECTION_SIZE = 0.
    control.write_all(&[0, 4, 4, 8, 1, 6, 0]).await.unwrap();
    let error = timeout(Duration::from_secs(1), response.head_ready()).await.unwrap().unwrap_err();
    assert_eq!(error.code, H3ErrorCode::ExcessiveLoad);
}

#[tokio::test]
async fn head_getters_return_the_original_error_after_cancellation() {
    use h3x::{CancelStream, StopSending};

    let (client, _server) = support::connection_pair();
    let (mut request, mut response) = client.post("/item").await.unwrap();
    request.cancel(H3ErrorCode::RequestCancelled.into());
    response.stop(H3ErrorCode::RequestRejected.into());

    let error = request.head_ready().await.unwrap_err();
    assert_eq!(request.method().unwrap_err(), error);
    assert_eq!(request.uri().unwrap_err(), error);
    assert_eq!(request.protocol().unwrap_err(), error);
    assert_eq!(request.authority().unwrap_err(), error);
    assert_eq!(request.path().unwrap_err(), error);
    assert_eq!(request.scheme().unwrap_err(), error);
    assert_eq!(request.headers().unwrap_err(), error);

    let error = response.head_ready().await.unwrap_err();
    assert_eq!(response.status().unwrap_err(), error);
    assert_eq!(response.headers().unwrap_err(), error);
}

#[tokio::test]
async fn response_body_uses_the_submitted_request_method() {
    let (client, server) = support::connection_pair();
    let (mut request, mut response) = client.head("/item").await.unwrap();
    request.set_method(Method::GET);
    request.shutdown().await.unwrap();
    let (incoming, mut reply) = support::incoming(&server).await;
    assert_eq!(incoming.method().unwrap(), Method::GET);
    reply.write_all(b"ok").await.unwrap();
    reply.shutdown().await.unwrap();
    let mut body = Vec::new();
    response.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"ok");
}

#[tokio::test]
async fn submitted_heads_ignore_changes_from_clones_but_allow_trailers() {
    let (client, server) = support::connection_pair();
    let (mut request, mut response) = client.post("/item").await.unwrap();
    request.set_header(header::ACCEPT, HeaderValue::from_static("text/plain"));
    request.flush().await.unwrap();
    request
        .clone()
        .set_method(Method::GET)
        .set_uri("/other".parse().unwrap())
        .set_protocol("websocket")
        .set_header(header::ACCEPT, HeaderValue::from_static("text/html"))
        .append_header(header::ACCEPT, HeaderValue::from_static("*/*"))
        .set_trailer(header::ETAG, HeaderValue::from_static("done"));
    assert_eq!(request.method().unwrap(), Method::POST);
    assert_eq!(request.path().unwrap(), "/item");
    assert_eq!(request.protocol().unwrap(), None);
    request.shutdown().await.unwrap();

    let (mut incoming, mut reply) = support::incoming(&server).await;
    assert_eq!(incoming.headers().unwrap()[header::ACCEPT], "text/plain");
    assert_eq!(incoming.headers().unwrap().len(), 1);
    incoming.read_to_end(&mut Vec::new()).await.unwrap();
    assert_eq!(incoming.trailers()[header::ETAG], "done");
    reply.set_status(StatusCode::CREATED);
    reply.write_all(b"ok").await.unwrap();
    reply
        .clone()
        .set_status(StatusCode::NO_CONTENT)
        .set_header(header::ALLOW, HeaderValue::from_static("GET"))
        .append_header(header::ALLOW, HeaderValue::from_static("POST"))
        .set_trailer(header::ETAG, HeaderValue::from_static("sent"));
    assert_eq!(reply.status().unwrap(), StatusCode::CREATED);
    assert!(reply.headers().unwrap().is_empty());
    reply.shutdown().await.unwrap();
    response.head_ready().await.unwrap();
    assert_eq!(response.status().unwrap(), StatusCode::CREATED);
    let mut body = Vec::new();
    response.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"ok");
    assert_eq!(response.trailers()[header::ETAG], "sent");
}

#[tokio::test]
async fn connect_preserves_authority_and_allows_writes_after_acceptance() {
    timeout(Duration::from_secs(2), async {
        let (client, server) = support::connection_pair();
        let (mut request, mut response) = client.connect("example.org:443").await.unwrap();
        request.flush().await.unwrap();
        let (mut incoming, mut reply) = support::incoming(&server).await;
        assert_eq!(incoming.method().unwrap(), Method::CONNECT);
        assert_eq!(incoming.authority().unwrap(), "example.org:443");
        assert!(incoming.scheme().unwrap().is_empty());
        assert!(incoming.path().unwrap().is_empty());
        reply.flush().await.unwrap();
        response.head_ready().await.unwrap();
        assert_eq!(response.status().unwrap(), StatusCode::OK);

        request.write_all(b"ping").await.unwrap();
        request.shutdown().await.unwrap();
        tokio::io::copy(&mut incoming, &mut reply).await.unwrap();
        reply.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        response.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"ping");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pending_headers_and_slow_handlers_do_not_block_other_requests() {
    timeout(Duration::from_secs(2), async {
        let (client, server) = support::connection_pair();
        let listening = tokio::spawn(async move {
            server
                .listen(|req, mut resp| async move {
                    if req.path()? == "/slow" {
                        std::future::pending::<()>().await;
                    }
                    resp.set_status(StatusCode::NO_CONTENT);
                    resp.shutdown().await?;
                    Ok(())
                })
                .await
        });
        assert_eq!(client.get("bad path").await.unwrap_err().code, H3ErrorCode::MessageError);
        let _waiting = client.get("/waiting").await.unwrap();
        let (mut slow, _response) = client.get("/slow").await.unwrap();
        slow.shutdown().await.unwrap();
        let (mut fast, response) = client.get("https://example.com/fast").await.unwrap();
        assert_eq!(fast.authority().unwrap(), "example.com");
        fast.shutdown().await.unwrap();
        response.head_ready().await.unwrap();
        assert_eq!(response.status().unwrap(), StatusCode::NO_CONTENT);
        listening.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_headers_skip_the_handler_and_handler_failure_is_stream_local() {
    timeout(Duration::from_secs(3), async {
        let (client, server) = support::connection_pair();
        let listening = tokio::spawn(async move {
            server
                .listen(|req, mut resp| async move {
                    match req.path()?.as_str() {
                        "/fail" => Err(H3ErrorCode::RequestRejected.stream("rejected by handler")),
                        "/ok" => {
                            resp.set_status(StatusCode::ACCEPTED);
                            resp.shutdown().await?;
                            Ok(())
                        }
                        _ => panic!("the handler received an invalid request"),
                    }
                })
                .await
        });

        let (_, (mut reader, mut writer)) = client.quic_connection().open_bi().await.unwrap().unwrap();
        // Empty QPACK field section, missing :method.
        writer.write_all(&[1, 2, 0, 0]).await.unwrap();
        let error = h3x::H3Error::from_stream_io(reader.read_u8().await.unwrap_err());
        assert_eq!(error.code, H3ErrorCode::MessageError);

        let (mut request, response) = client.get("/fail").await.unwrap();
        request.shutdown().await.unwrap();
        assert_eq!(response.head_ready().await.unwrap_err().code, H3ErrorCode::RequestRejected);

        let (mut request, response) = client.get("/ok").await.unwrap();
        request.shutdown().await.unwrap();
        response.head_ready().await.unwrap();
        assert_eq!(response.status().unwrap(), StatusCode::ACCEPTED);
        listening.abort();
    })
    .await
    .unwrap();
}
