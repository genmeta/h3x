use support::connection_pair;
mod support;

use h3x::{Body, H3Error, H3ErrorCode, ReadResponse};
use http_body_util::BodyExt;
use qtransport::StopSending;
use tokio::io::AsyncWriteExt;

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
