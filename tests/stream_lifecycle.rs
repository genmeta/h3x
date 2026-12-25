mod support;

use std::time::Duration;

use h3x::{H3Error, H3ErrorCode, Transport};
use qtransport::{CancelStream, GetStreamId, StopSending};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn both_halves_keep_the_transport_stream_id_after_shutdown_and_stop() {
    let (client, server) = support::connection_pair();
    let (mut writer, mut reader) = server.post("/").await.unwrap();
    writer.flush().await.unwrap();
    let (peer_reader, peer_writer) = support::incoming(&client).await;
    let id = qtransport::StreamId::new(h3x::Role::Server, qbase::sid::Dir::Bi, 0);
    assert_eq!(GetStreamId::stream_id(&peer_writer), id);
    assert_eq!(GetStreamId::stream_id(&peer_reader), id);
    writer.shutdown().await.unwrap();
    reader.stop(H3ErrorCode::RequestCancelled.into());
    assert_eq!(GetStreamId::stream_id(&writer), id);
    assert_eq!(GetStreamId::stream_id(&reader), id);
}

#[tokio::test]
async fn peer_goaway_rejects_new_requests_and_preserves_incoming_streams() {
    let (client, server) = support::connection_pair();
    let (_request, response) = server.post("/").await.unwrap();
    client.goaway().await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(1), response.head_ready())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code, H3ErrorCode::RequestRejected);
    assert_eq!(
        server.get("/").await.unwrap_err().code,
        H3ErrorCode::RequestRejected
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        let (mut writer, _reader) = client.post("/").await.unwrap();
        writer.write_all(b"still usable").await.unwrap();
        let (mut reader, _writer) = support::incoming(&server).await;
        let mut bytes = [0; 12];
        reader.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"still usable");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn goaway_preserves_admitted_requests_without_waiting_for_them() {
    let (client, server) = support::connection_pair();
    let (mut req, mut resp) = client.post("/").await.unwrap();
    req.shutdown().await.unwrap();
    let (mut incoming, mut reply) = support::incoming(&server).await;
    assert_eq!(incoming.read(&mut [0]).await.unwrap(), 0);
    tokio::time::timeout(Duration::from_secs(1), server.goaway())
        .await
        .unwrap()
        .unwrap();
    reply.write_all(b"response").await.unwrap();
    reply.shutdown().await.unwrap();
    let mut data = Vec::new();
    resp.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"response");
}

#[tokio::test]
async fn peer_goaway_interrupts_unsubmitted_messages() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (client, server) = support::connection_pair();
        let (mut request, response) = client.post("/").await.unwrap();
        server.goaway().await.unwrap();
        assert_eq!(
            response.head_ready().await.unwrap_err().code,
            H3ErrorCode::RequestRejected
        );
        tokio::task::yield_now().await;
        assert_eq!(
            H3Error::from_stream_io(request.write_all(b"late").await.unwrap_err()).code,
            H3ErrorCode::RequestRejected
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn peer_goaway_interrupts_a_full_upload_window() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (client, server) = support::connection_pair();
        let (mut request, response) = client.post("/").await.unwrap();
        // Keep the peer's QUIC stream unread and outside HTTP/3 admission.
        let _peer = server.quic_connection().accept_bi().await.unwrap();
        let payload = vec![1; 256 * 1024];
        let mut upload = std::pin::pin!(request.write_all(&payload));
        assert!(futures::poll!(&mut upload).is_pending());
        tokio::task::yield_now().await;
        assert!(futures::poll!(&mut upload).is_pending());
        server.goaway().await.unwrap();
        assert_eq!(
            H3Error::from_stream_io(upload.await.unwrap_err()).code,
            H3ErrorCode::RequestRejected
        );
        assert_eq!(
            response.head_ready().await.unwrap_err().code,
            H3ErrorCode::RequestRejected
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancellation_before_headers_reaches_the_other_direction_on_io() {
    tokio::time::timeout(Duration::from_secs(2), async {
        for stop_read in [false, true] {
            let (client, server) = support::connection_pair();
            let (mut req, mut resp) = client.post("/").await.unwrap();
            let (_, (mut peer_read, mut peer_write)) =
                server.quic_connection().accept_bi().await.unwrap();
            let code = H3ErrorCode::RequestCancelled;
            if stop_read {
                resp.stop(code.into());
                assert_eq!(resp.head_ready().await.unwrap_err().code, code);
                // The reader observes the cancelled window on its next DATA write.
                tokio::task::yield_now().await;
                peer_write
                    .write_all(&[1, 3, 0, 0, 0xd9, 0, 1, 42]) // :status 200, DATA
                    .await
                    .unwrap();
                assert_eq!(
                    H3Error::from_stream_io(peer_read.read_u8().await.unwrap_err()).code,
                    code
                );
                assert_eq!(
                    H3Error::from_stream_io(req.write_u8(1).await.unwrap_err()).code,
                    code
                );
            } else {
                req.cancel(code.into());
                assert_eq!(resp.head_ready().await.unwrap_err().code, code);
                assert_eq!(
                    H3Error::from_stream_io(peer_write.write_u8(1).await.unwrap_err()).code,
                    code
                );
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reset_during_response_headers_cancels_a_writer_waiting_for_the_application() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (client, server) = support::connection_pair();
        let (mut req, resp) = client.post("/").await.unwrap();
        let (_, (mut read, mut write)) = server.quic_connection().accept_bi().await.unwrap();
        write.cancel(H3ErrorCode::RequestRejected.into());
        let error = resp.head_ready().await.unwrap_err();
        assert_eq!(error.code, H3ErrorCode::RequestRejected);
        assert_eq!(
            H3Error::from_stream_io(read.read_u8().await.unwrap_err()).code,
            error.code
        );
        assert_eq!(
            H3Error::from_stream_io(req.write_u8(1).await.unwrap_err()),
            error
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn write_failure_stops_read_and_wakes_the_response_head() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (client, server) = support::connection_pair();
        let (mut req, resp) = client.post("/").await.unwrap();
        let (_, (mut read, mut write)) = server.quic_connection().accept_bi().await.unwrap();
        read.stop(H3ErrorCode::RequestRejected.into());
        req.flush().await.unwrap();
        assert_eq!(
            resp.head_ready().await.unwrap_err().code,
            H3ErrorCode::RequestRejected
        );
        assert_eq!(
            H3Error::from_stream_io(write.write_u8(1).await.unwrap_err()).code,
            H3ErrorCode::RequestRejected
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_response_submission_resets_the_peer_and_stops_the_upload() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (client, server) = support::connection_pair();
        let (mut request, response) = client.post("/").await.unwrap();
        request.flush().await.unwrap();
        let (mut incoming, reply) = support::incoming(&server).await;
        let code = H3ErrorCode::RequestRejected;
        reply.head_ready().error(code.stream("response rejected"));
        assert_eq!(response.head_ready().await.unwrap_err().code, code);
        assert_eq!(
            H3Error::from_stream_io(incoming.read_u8().await.unwrap_err()).code,
            code
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn no_error_stop_or_cancel_allows_an_early_response() {
    for stop_read in [true, false] {
        let (client, server) = support::connection_pair();
        let (mut req, mut resp) = client.post("/").await.unwrap();
        req.flush().await.unwrap();
        let (mut input, mut output) = support::incoming(&server).await;
        if stop_read {
            input.stop(H3ErrorCode::NoError.into());
        } else {
            req.cancel(H3ErrorCode::NoError.into());
        }
        output.write_all(b"early response").await.unwrap();
        output.shutdown().await.unwrap();
        let mut data = Vec::new();
        resp.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"early response");
    }
}

#[tokio::test]
async fn dropping_listener_releases_a_stream_still_waiting_for_headers() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (client, server) = support::connection_pair();
        let (_request, response) = client.post("/").await.unwrap();
        let mut listening =
            Box::pin(server.listen(|_, _| async { panic!("no request head was submitted") }));
        assert!(futures::poll!(&mut listening).is_pending());
        drop(listening);
        assert_eq!(
            response.head_ready().await.unwrap_err().code,
            H3ErrorCode::RequestCancelled
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dropping_the_last_unsubmitted_writer_cancels_the_pair() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (client, server) = support::connection_pair();
        let (request, response) = client.post("/").await.unwrap();
        let (_, (mut read, mut write)) = server.quic_connection().accept_bi().await.unwrap();
        drop(request.clone());
        tokio::task::yield_now().await;
        assert!(futures::poll!(std::pin::pin!(read.read_u8())).is_pending());
        let head = request.head_ready();
        drop(request);
        assert_eq!(head.await.unwrap_err().code, H3ErrorCode::RequestCancelled);
        assert_eq!(
            response.head_ready().await.unwrap_err().code,
            H3ErrorCode::RequestCancelled
        );
        assert_eq!(
            H3Error::from_stream_io(read.read_u8().await.unwrap_err()).code,
            H3ErrorCode::RequestCancelled
        );
        assert_eq!(
            H3Error::from_stream_io(write.write_u8(1).await.unwrap_err()).code,
            H3ErrorCode::RequestCancelled
        );

        let (mut request, response) = client.get("/").await.unwrap();
        request.shutdown().await.unwrap();
        let (_incoming, reply) = support::incoming(&server).await;
        drop(reply);
        assert_eq!(
            response.head_ready().await.unwrap_err().code,
            H3ErrorCode::RequestCancelled
        );
    })
    .await
    .unwrap();
}

async fn expect_no_error_stop(mut write: support::Stream) {
    // A write larger than the transport window waits for the STOP.
    let mut data = vec![0, 0x80, 0x02, 0, 0]; // DATA, 128 KiB
    data.resize(5 + 128 * 1024, 0);
    let error = write.write_all(&data).await.unwrap_err();
    assert_eq!(H3Error::from_stream_io(error).code, H3ErrorCode::NoError);
}

#[tokio::test]
async fn dropping_the_last_reader_stops_only_the_read_direction() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (client, server) = support::connection_pair();
        let (mut request, response) = client.post("/").await.unwrap();
        let (_, (mut read, mut write)) = server.quic_connection().accept_bi().await.unwrap();
        drop(response.clone());
        tokio::task::yield_now().await;
        let mut head = response.head_ready();
        assert!(futures::poll!(&mut head).is_pending());
        drop(response);
        assert_eq!(head.await.unwrap_err().code, H3ErrorCode::NoError);
        request.shutdown().await.unwrap();
        assert_eq!(read.read_u8().await.unwrap(), 1); // HEADERS
        write.write_all(&[1, 3, 0, 0, 0xd9]).await.unwrap(); // :status 200
        expect_no_error_stop(write).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dropping_submitted_writers_finishes_queued_body_and_trailers() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (client, server) = support::connection_pair();
        let (mut request, mut response): (
            h3x::ArcRequest<h3x::Write>,
            h3x::ArcResponse<h3x::Read>,
        ) = client.put("/").await.unwrap();
        request.write_all(b"one").await.unwrap();
        let mut tail = request.clone();
        drop(request);
        tokio::spawn(async move {
            tail.write_all(b"two").await.unwrap();
            tail.set_trailer(http::header::ETAG, "done".parse().unwrap());
        })
        .await
        .unwrap();
        let (mut incoming, reply) = support::incoming(&server).await;
        let mut bytes = Vec::new();
        incoming.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"onetwo");
        assert_eq!(incoming.trailers()[http::header::ETAG], "done");
        let mut writer = reply.clone();
        drop(reply);
        tokio::spawn(async move { writer.flush().await.unwrap() })
            .await
            .unwrap();
        response.head_ready().await.unwrap();
        assert_eq!(response.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn native_body_borrows_the_reader_and_http_body_keeps_it_alive() {
    use h3x::ReadResponse;
    tokio::time::timeout(Duration::from_secs(2), async {
        for standard in [false, true] {
            let (client, server) = support::connection_pair();
            let (mut write, response) = support::raw_response(&client, &server).await;
            write.write_all(&[1, 3, 0, 0, 0xd9]).await.unwrap(); // :status 200
            response.head_ready().await.unwrap();
            if standard {
                let body = response
                    .read_response(http::Method::GET)
                    .await
                    .unwrap()
                    .into_body();
                tokio::task::yield_now().await;
                write.write_all(&[0, 1, 42]).await.unwrap();
                drop(body);
            } else {
                let body: &h3x::ArcWndBuf = response.body();
                write.write_all(&[0, 1, 42]).await.unwrap();
                assert_eq!(body.read_chunk(1).await.unwrap().as_ref(), &[42]);
                drop(response);
            }
            expect_no_error_stop(write).await;
        }
    })
    .await
    .unwrap();
}
