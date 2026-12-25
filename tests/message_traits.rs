use support::connection_pair;
mod support;

use h3x::{Body, H3Error, H3ErrorCode, ReadResponse, Transport};
use http_body_util::BodyExt;
use qtransport::StopSending;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn headers(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut block = vec![0, 0];
    for (name, value) in fields {
        assert!(name.len() < 134 && value.len() < 127);
        if name.len() < 7 {
            block.push(0x20 | name.len() as u8);
        } else {
            block.extend([0x27, (name.len() - 7) as u8]);
        }
        block.extend(name.as_bytes());
        block.push(value.len() as u8);
        block.extend(value.as_bytes());
    }
    assert!(block.len() < 16384);
    let mut frame = vec![1];
    if block.len() < 64 {
        frame.push(block.len() as u8);
    } else {
        frame.extend(((block.len() as u16) | 0x4000).to_be_bytes());
    }
    frame.extend(block);
    frame
}

async fn receive(wire: Vec<u8>) -> h3x::Result<http::Response<Body>> {
    let (client, server) = connection_pair();
    let (mut ws, rs) = support::raw_response(&client, &server).await;
    ws.write_all(&wire).await.unwrap();
    ws.shutdown().await.unwrap();
    rs.read_response(http::Method::GET).await
}

#[tokio::test]
async fn informational_response_and_unknown_frames_before_final_headers() {
    let mut wire = vec![0x21, 2, 0xaa, 0xbb];
    wire.extend(headers(&[(":status", "100")]));
    wire.extend(headers(&[(":status", "103"), ("link", "</style.css>")]));
    wire.extend(headers(&[(":status", "200"), ("content-length", "3")]));
    wire.extend([0, 3, b'a', b'b', b'c']);
    wire.extend(headers(&[("x-checksum", "ok")]));
    let received = receive(wire).await.unwrap().into_body().collect().await.unwrap();
    assert_eq!(received.trailers().unwrap()["x-checksum"], "ok");
    assert_eq!(received.to_bytes(), "abc");
}

#[tokio::test(start_paused = true)]
async fn connect_request_rejects_trailers_even_before_the_reply() {
    let (client, server) = connection_pair();
    let (_, (_response, mut wire)) = client.quic_connection().open_bi().await.unwrap().unwrap();
    wire.write_all(&headers(&[(":method", "CONNECT"), (":authority", "example.org:443")])).await.unwrap();
    let (mut request, _reply) = support::incoming(&server).await;
    check_tunnel_reader(&mut request, &mut wire, &headers(&[("x-checksum", "early")])).await;
}

#[tokio::test]
async fn connect_tunnel_truncated_data_remains_a_frame_error() {
    let (client, server) = connection_pair();
    let (mut request, mut response) = client.connect("example.org:443").await.unwrap();
    request.flush().await.unwrap();
    let (_, (_incoming, mut wire)) = server.quic_connection().accept_bi().await.unwrap();
    wire.write_all(&headers(&[(":status", "200")])).await.unwrap();
    wire.write_all(&[0, 2, 42]).await.unwrap();
    wire.shutdown().await.unwrap();
    response.head_ready().await.unwrap();
    let error = H3Error::from_stream_io(response.read_to_end(&mut Vec::new()).await.unwrap_err());
    assert!(matches!(error, H3Error::Connection(_)));
    assert_eq!(error.code, H3ErrorCode::FrameError);
}

#[tokio::test]
async fn connect_rejection_preserves_response_content_and_trailers() {
    let (client, server) = connection_pair();
    let (mut request, mut response) = client.connect("example.org:443").await.unwrap();
    request.shutdown().await.unwrap();
    let (_incoming, mut reply) = support::incoming(&server).await;
    reply.set_status(http::StatusCode::FORBIDDEN);
    reply.set_header(http::header::CONTENT_LENGTH, 2.into());
    reply.set_trailer(http::header::ETAG, "denied".parse().unwrap());
    reply.write_all(b"no").await.unwrap();
    reply.shutdown().await.unwrap();
    response.head_ready().await.unwrap();
    assert_eq!(response.status().unwrap(), http::StatusCode::FORBIDDEN);
    let mut data = Vec::new();
    response.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"no");
    assert_eq!(response.trailers()[http::header::ETAG], "denied");
}

async fn check_tunnel_reader(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    wire: &mut support::Stream,
    suffix: &[u8],
) {
    // An unknown frame followed by one byte of tunnel DATA.
    wire.write_all(&[0x21, 1, 42, 0, 1, 7]).await.unwrap();
    assert_eq!(reader.read_u8().await.unwrap(), 7);
    wire.write_all(suffix).await.unwrap();
    // Keep the stream open. The reader must not wait for a length, FIN or QPACK.
    let result = tokio::time::timeout(std::time::Duration::from_secs(1), reader.read_u8()).await;
    let error = H3Error::from_stream_io(result.expect("tunnel reader stalled").unwrap_err());
    assert!(matches!(error, H3Error::Connection(_)));
    assert_eq!(error.code, H3ErrorCode::FrameUnexpected, "{suffix:?}");
}

const FORBIDDEN_TUNNEL_FRAMES: &[&[u8]] = &[&[1], &[1, 3, 2, 0, 0x80], &[1, 2, 0, 0], &[4]];

#[tokio::test(start_paused = true)]
async fn connect_tunnel_rejects_forbidden_response_frames_after_final_headers() {
    for suffix in FORBIDDEN_TUNNEL_FRAMES {
        let (client, server) = connection_pair();
        let (mut request, mut response) = client.connect("/chat").await.unwrap();
        request.set_protocol("websocket");
        request.flush().await.unwrap();
        let (_, (mut incoming, mut wire)) = server.quic_connection().accept_bi().await.unwrap();
        assert_eq!(incoming.read_u8().await.unwrap(), 1);
        wire.write_all(&headers(&[(":status", "103")])).await.unwrap();
        wire.write_all(&headers(&[(":status", "201")])).await.unwrap();
        response.head_ready().await.unwrap();
        assert_eq!(response.status().unwrap(), http::StatusCode::CREATED);
        check_tunnel_reader(&mut response, &mut wire, suffix).await;
    }
}

#[tokio::test(start_paused = true)]
async fn connect_tunnel_rejects_forbidden_request_frames_after_acceptance() {
    for suffix in FORBIDDEN_TUNNEL_FRAMES {
        let (client, server) = connection_pair();
        let (_, (mut response, mut wire)) = client.quic_connection().open_bi().await.unwrap().unwrap();
        wire.write_all(&headers(&[(":method", "CONNECT"), (":authority", "example.org:443")])).await.unwrap();
        let (mut request, mut reply) = support::incoming(&server).await;
        reply.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        response.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes[0], 1);
        check_tunnel_reader(&mut request, &mut wire, suffix).await;
    }
}

#[tokio::test]
async fn invalid_content_length_fails_before_publishing_headers() {
    for length in ["", "-1", "+1", "1.0", "1 2", "1, 1", "invalid", "18446744073709551616"] {
        let error = receive(headers(&[(":status", "200"), ("content-length", length)])).await.unwrap_err();
        assert_eq!(error.code, H3ErrorCode::MessageError, "{length:?}");
        assert!(matches!(error, H3Error::Stream(_)));
    }
    for second in ["0", "1"] {
        let error = receive(headers(&[(":status", "200"), ("content-length", "0"), ("content-length", second)]))
            .await
            .unwrap_err();
        assert_eq!(error.code, H3ErrorCode::MessageError);
    }
    for status in ["103", "204"] {
        let mut wire = headers(&[(":status", status), ("content-length", "0")]);
        if status == "103" {
            wire.extend(headers(&[(":status", "200")]));
        }
        assert_eq!(receive(wire).await.unwrap_err().code, H3ErrorCode::MessageError);
    }
}

#[tokio::test]
async fn content_length_counts_only_data_and_checks_fin_and_trailers() {
    for (length, trailers) in [("0", false), ("2", false), ("4", false), ("4", true), ("003", true)] {
        let mut wire = headers(&[(":status", "200"), ("content-length", length)]);
        wire.extend([0, 1, b'a', 0x21, 1, 42, 0, 2, b'b', b'c', 0, 0]);
        if trailers {
            wire.extend(headers(&[("x-checksum", "ok")]));
        }
        let received = receive(wire).await.unwrap().into_body().collect().await;
        if length == "003" {
            let received = received.unwrap();
            assert_eq!(received.trailers().unwrap()["x-checksum"], "ok");
            assert_eq!(received.to_bytes(), "abc");
        } else {
            let error = received.unwrap_err().downcast::<H3Error>().unwrap();
            assert_eq!(error.code, H3ErrorCode::MessageError, "{length}");
            assert!(matches!(*error, H3Error::Stream(_)));
        }
    }
}

#[tokio::test]
async fn truncated_streaming_data_error_reaches_body_consumer() {
    let mut wire = headers(&[(":status", "200"), ("content-length", "4")]);
    wire.extend([0, 4, b'a']);
    let error = receive(wire).await.unwrap().into_body().collect().await.unwrap_err();
    assert_eq!(error.downcast_ref::<h3x::H3Error>().unwrap().code, H3ErrorCode::FrameError);
}

#[tokio::test]
async fn malformed_response_pseudo_headers_are_rejected() {
    for fields in [
        vec![(":status", "099")],
        vec![(":status", "600")],
        vec![(":status", "999")],
        vec![(":status", "201"), (":status", "200")],
        vec![(":method", "GET"), (":status", "200")],
        vec![("x-tag", "a"), (":status", "200")],
    ] {
        assert_eq!(receive(headers(&fields)).await.unwrap_err().code, H3ErrorCode::MessageError);
    }
    let mut wire = headers(&[(":status", "101")]);
    wire.extend(headers(&[(":status", "200")]));
    assert_eq!(receive(wire).await.unwrap_err().code, H3ErrorCode::MessageError);
    assert_eq!(receive(headers(&[(":status", "599")])).await.unwrap().status(), 599);
}

#[tokio::test]
async fn repeated_regular_headers_are_preserved() {
    let response = receive(headers(&[(":status", "200"), ("x-tag", "a"), ("x-tag", "b")])).await.unwrap();
    assert_eq!(response.headers().get_all("x-tag").iter().count(), 2);
}

#[tokio::test]
async fn responses_without_content_reject_incoming_trailers() {
    for status in ["204", "304"] {
        let mut wire = headers(&[(":status", status)]);
        wire.extend(headers(&[("x-checksum", "unexpected")]));
        let error = receive(wire).await.unwrap().into_body().collect().await.unwrap_err();
        assert_eq!(error.downcast_ref::<h3x::H3Error>().unwrap().code, H3ErrorCode::MessageError);
    }
}

#[tokio::test]
async fn content_length_returns_body_before_data_arrives() {
    let (client, server) = connection_pair();
    let (mut ws, rs) = support::raw_response(&client, &server).await;
    ws.write_all(&headers(&[(":status", "200"), ("content-length", "3")])).await.unwrap();
    let response = tokio::time::timeout(std::time::Duration::from_secs(1), rs.read_response(http::Method::GET))
        .await
        .unwrap()
        .unwrap();
    ws.write_all(&[0, 3, b'a', b'b', b'c']).await.unwrap();
    ws.shutdown().await.unwrap();
    assert_eq!(response.into_body().collect().await.unwrap().to_bytes(), "abc");
}

#[tokio::test]
async fn stopping_a_backpressured_body_unblocks_sender_without_failing_connection() {
    let (client, server) = connection_pair();
    let (mut ws, mut rs) = support::raw_response(&client, &server).await;
    let mut wire = headers(&[(":status", "200")]);
    wire.extend([0, 0x80, 0x02, 0x00, 0x00]);
    wire.resize(wire.len() + 128 * 1024, b'x');
    let mut sending = tokio::spawn(async move { ws.write_all(&wire).await });
    let response = rs.clone().read_response(http::Method::GET).await.unwrap();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(50), &mut sending).await.is_err());
    rs.stop(H3ErrorCode::NoError.into());
    drop(response);
    let error = tokio::time::timeout(std::time::Duration::from_secs(1), sending).await.unwrap().unwrap().unwrap_err();
    assert_eq!(h3x::H3Error::from(error).code, H3ErrorCode::NoError);
    let (mut ws, rs) = support::raw_response(&client, &server).await;
    ws.write_all(&headers(&[(":status", "204")])).await.unwrap();
    ws.shutdown().await.unwrap();
    assert_eq!(rs.read_response(http::Method::GET).await.unwrap().status(), 204);
}
