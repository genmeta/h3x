use std::time::Duration;

use futures::FutureExt;
use http::{HeaderValue, Method, StatusCode, header};
use qtransport::CancelStream;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

use super::{Active, Passive, Quic, field, qpack, sid, write_headers};
use crate::{
    ArcHead, ArcWndBuf, H3Error, H3ErrorCode, Role,
    core::{Read, request::Request, response::Response},
    frame::MAX_DATA_CHUNK,
    stream::{ReadRequest, ReadResponse, WriteRequest, WriteResponse},
};

fn incoming_request() -> Request<Read> {
    Request::from_parts(sid(8), http::Request::new(()).into_parts().0, ArcWndBuf::with_capacity(32))
}

fn request_head(method: Method) -> ArcHead<http::request::Parts> {
    let mut request = http::Request::new(());
    *request.method_mut() = method;
    ArcHead::new(request.into_parts().0)
}

fn incoming_response() -> Response<Read> {
    Response::from_parts(sid(8), http::Response::new(()).into_parts().0, ArcWndBuf::with_capacity(32))
}

#[tokio::test]
async fn four_message_tasks_share_heads_and_stream_bodies_and_trailers() {
    timeout(Duration::from_secs(3), async {
        let client = Quic::new(Role::Client);
        let server = Quic::new(Role::Server);
        let (read, write) = client.queue(8);
        server.push(write.clone(), read);
        let (qa, qb) = (qpack(), qpack());
        let (_, (send, recv)) = Active::new(client, qa.clone()).open_bi().await.unwrap();
        let (_, (mut reply, accept)) = Passive::new(server, qb.clone()).accept_bi().await.unwrap();

        let mut request = Request::from_http(sid(8), http::Request::new(ArcWndBuf::with_capacity(128)));
        let mut sending = Box::pin(send.write_request(request.clone(), qa.clone()));
        assert!(futures::poll!(&mut sending).is_pending());
        assert!(write.0.bytes.lock().unwrap().is_empty());
        let sending = tokio::spawn(sending);
        request.set_method(Method::POST).set_uri("https://example.com/upload".parse().unwrap());
        let payload = vec![42; MAX_DATA_CHUNK + 17];
        request.write_all(&payload).await.unwrap();
        request.set_trailer(header::ETAG, HeaderValue::from_static("done"));
        request.shutdown().await.unwrap();
        sending.await.unwrap().unwrap();

        let mut incoming = incoming_request();
        let reading = tokio::spawn(accept.read_request(incoming.clone(), qb.clone()));
        incoming.head_ready().await.unwrap();
        assert_eq!(incoming.method().unwrap(), Method::POST);
        assert_eq!(incoming.path().unwrap(), "/upload");
        assert!(!reading.is_finished(), "body window should be full");
        let mut received = Vec::new();
        incoming.read_to_end(&mut received).await.unwrap();
        reading.await.unwrap().unwrap();
        assert_eq!(received, payload);
        assert_eq!(incoming.trailers()[header::ETAG], "done");

        write_headers(&mut reply, &qb, &[field(b":status", b"103")]).await;
        let mut response = Response::from_http(sid(8), http::Response::new(ArcWndBuf::with_capacity(8)));
        let sending = tokio::spawn(reply.write_response(response.clone(), incoming.head.clone(), qb));
        response.set_status(StatusCode::CREATED);
        response.write_all(b"ok").await.unwrap();
        response.set_trailer(header::ETAG, HeaderValue::from_static("created"));
        response.shutdown().await.unwrap();
        sending.await.unwrap().unwrap();

        let mut result = incoming_response();
        let reading = tokio::spawn(recv.read_response(result.clone(), request.head.clone(), qa));
        result.head_ready().await.unwrap();
        assert_eq!(result.status().unwrap(), StatusCode::CREATED);
        let mut received = Vec::new();
        result.read_to_end(&mut received).await.unwrap();
        reading.await.unwrap().unwrap();
        assert_eq!(received, b"ok");
        assert_eq!(result.trailers()[header::ETAG], "created");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_outgoing_fields_never_reach_the_wire() {
    let io = Quic::new(Role::Client);
    let (_, wire) = io.queue(8);
    let (_, (send, _)) = Active::new(io, qpack()).open_bi().await.unwrap();
    let mut request = Request::from_http(
        sid(8),
        http::Request::get("https://example.org/").body(ArcWndBuf::with_capacity(1)).unwrap(),
    );
    request.set_header(header::TE, HeaderValue::from_static("trailers"));
    request.append_header(header::TE, HeaderValue::from_static("gzip"));
    request.shutdown().await.unwrap();
    let error = send.write_request(request, qpack()).await.unwrap_err();
    assert_eq!(error.code, H3ErrorCode::MessageError);
    assert!(!error.is_connection());
    assert!(wire.0.bytes.lock().unwrap().is_empty());
    assert_eq!(wire.codes(), [H3ErrorCode::MessageError.as_u64()]);

    let io = Quic::new(Role::Server);
    let (_, wire) = io.queue(8);
    let (_, (reply, _)) = Passive::new(io, qpack()).accept_bi().await.unwrap();
    let mut response = Response::from_http(sid(8), http::Response::new(ArcWndBuf::with_capacity(1)));
    response.set_header(header::TE, HeaderValue::from_static("trailers"));
    response.shutdown().await.unwrap();
    let error = reply.write_response(response, request_head(Method::GET), qpack()).await.unwrap_err();
    assert_eq!(error.code, H3ErrorCode::MessageError);
    assert!(wire.0.bytes.lock().unwrap().is_empty());
    assert_eq!(wire.codes(), [H3ErrorCode::MessageError.as_u64()]);
}

#[tokio::test]
async fn invalid_trailers_fail_the_body_after_valid_headers() {
    let client = Quic::new(Role::Client);
    let server = Quic::new(Role::Server);
    let (read, write) = client.queue(8);
    server.push(write, read);
    let (_, (_, recv)) = Active::new(client, qpack()).open_bi().await.unwrap();
    let (_, (mut reply, _)) = Passive::new(server, qpack()).accept_bi().await.unwrap();
    write_headers(&mut reply, &qpack(), &[field(b":status", b"200")]).await;
    let trailers = crate::Trailers::default();
    trailers.set(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    let error = reply.write_trailer_frame(&qpack(), &trailers).await.unwrap_err();
    assert_eq!(error.code, H3ErrorCode::MessageError);
    // Inject an invalid field section without the sender's HTTP validation.
    write_headers(&mut reply, &qpack(), &[field(b"host", b"example.org")]).await;
    let mut response = incoming_response();
    let error = recv.read_response(response.clone(), request_head(Method::GET), qpack()).await.unwrap_err();
    assert_eq!(error.code, H3ErrorCode::MessageError);
    assert!(!error.is_connection());
    response.head_ready().await.unwrap();
    assert!(response.trailers().is_empty());
    assert_eq!(H3Error::from_stream_io(response.read_u8().await.unwrap_err()), error);
}

#[tokio::test]
async fn cancellation_before_submission_wakes_the_writer_without_sending_headers() {
    let io = Quic::new(Role::Client);
    let (_, wire) = io.queue(8);
    let (_, (send, _)) = Active::new(io, qpack()).open_bi().await.unwrap();
    let mut request = Request::from_http(sid(8), http::Request::new(ArcWndBuf::with_capacity(1)));
    let mut sending = std::pin::pin!(send.write_request(request.clone(), qpack()));
    assert!(futures::poll!(&mut sending).is_pending());
    request.cancel(H3ErrorCode::RequestCancelled.into());
    let error = sending.now_or_never().unwrap().unwrap_err();
    assert_eq!(error.code, H3ErrorCode::RequestCancelled);
    assert!(wire.0.bytes.lock().unwrap().is_empty());
    assert_eq!(wire.codes(), [H3ErrorCode::RequestCancelled.as_u64()]);
}

#[tokio::test]
async fn missing_headers_signal_failure_to_both_head_and_body_waiters() {
    let io = Quic::new(Role::Server);
    let (wire, _) = io.queue(8);
    let (_, (_, read)) = Passive::new(io, qpack()).accept_bi().await.unwrap();
    let mut request = incoming_request();
    let error = read.read_request(request.clone(), qpack()).await.unwrap_err();
    assert_eq!(error.code, H3ErrorCode::RequestIncomplete);
    assert_eq!(request.head_ready().now_or_never(), Some(Err(error.clone())));
    assert_eq!(H3Error::from_stream_io(request.read_u8().await.unwrap_err()), error);
    assert_eq!(wire.codes(), [H3ErrorCode::RequestIncomplete.as_u64()]);
}

#[tokio::test]
async fn get_finishes_at_headers_without_waiting_for_body_eof() {
    let client = Quic::new(Role::Client);
    let server = Quic::new(Role::Server);
    let (read, write) = client.queue(8);
    server.push(write, read);
    let (_, (send, _)) = Active::new(client, qpack()).open_bi().await.unwrap();
    let (_, (_, mut recv)) = Passive::new(server, qpack()).accept_bi().await.unwrap();
    let mut request = Request::from_http(sid(8), http::Request::new(ArcWndBuf::with_capacity(1)));
    request.set_method(Method::GET);
    request.set_trailer(header::ETAG, HeaderValue::from_static("ignored"));
    request.write_all(b"x").await.unwrap();
    let mut producer = request.clone();
    let mut blocked = std::pin::pin!(producer.write(b"y"));
    assert!(futures::poll!(&mut blocked).is_pending());

    send.write_request(request.clone(), qpack()).now_or_never().expect("GET should finish without body EOF").unwrap();
    assert_eq!(blocked.now_or_never().unwrap().unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
    let decoder = qpack();
    assert_eq!(
        recv.read_header_frame(&decoder, |fields| {
            Ok(fields.eq([field(b":method", b"GET"), field(b":path", b"/")]))
        })
        .await
        .unwrap(),
        Some(true)
    );
    assert_eq!(recv.read_next_frame(&decoder).await.unwrap(), None);
}

#[tokio::test]
async fn options_and_informational_responses_send_only_headers() {
    for (method, status) in [(Method::OPTIONS, StatusCode::OK), (Method::GET, StatusCode::CONTINUE)] {
        let client = Quic::new(Role::Client);
        let server = Quic::new(Role::Server);
        let (read, write) = client.queue(8);
        server.push(write, read);
        let (_, (reply, _)) = Passive::new(server, qpack()).accept_bi().await.unwrap();
        let (_, (_, mut recv)) = Active::new(client, qpack()).open_bi().await.unwrap();
        let mut response = Response::from_http(sid(8), http::Response::new(ArcWndBuf::with_capacity(1)));
        response.set_status(status);
        response.set_trailer(header::ETAG, HeaderValue::from_static("ignored"));
        response.write_all(b"x").await.unwrap();
        reply
            .write_response(response.clone(), request_head(method), qpack())
            .now_or_never()
            .expect("headers should finish without body EOF")
            .unwrap();
        let decoder = qpack();
        assert_eq!(
            recv.read_header_frame(&decoder, |fields| {
                Ok(fields.eq([field(b":status", status.as_str().as_bytes())]))
            })
            .await
            .unwrap(),
            Some(true)
        );
        assert_eq!(recv.read_next_frame(&decoder).await.unwrap(), None);
    }
}

#[tokio::test]
async fn bodyless_responses_finish_at_headers_and_reject_incoming_data() {
    for (method, status) in
        [(Method::HEAD, StatusCode::OK), (Method::GET, StatusCode::NO_CONTENT), (Method::GET, StatusCode::NOT_MODIFIED)]
    {
        let client = Quic::new(Role::Client);
        let server = Quic::new(Role::Server);
        let (read, write) = client.queue(8);
        server.push(write, read.clone());
        let (_, (reply, _)) = Passive::new(server, qpack()).accept_bi().await.unwrap();
        let (_, (_, recv)) = Active::new(client, qpack()).open_bi().await.unwrap();
        let mut response = Response::from_http(sid(8), http::Response::new(ArcWndBuf::with_capacity(1)));
        response.set_status(status);
        response.set_trailer(header::ETAG, HeaderValue::from_static("ignored"));
        response.write_all(b"x").await.unwrap();
        let head = request_head(method);
        reply.write_response(response, head.clone(), qpack()).now_or_never().unwrap().unwrap();

        let wire = read.0.bytes.lock().unwrap().clone();
        let mut result = incoming_response();
        recv.clone().read_response(result.clone(), head.clone(), qpack()).await.unwrap();
        assert_eq!(result.status().unwrap(), status);
        assert_eq!(result.read(&mut [0]).await.unwrap(), 0);
        assert!(result.trailers().is_empty());

        read.0.bytes.lock().unwrap().extend(wire);
        read.0.bytes.lock().unwrap().extend([0, 1, b'x']);
        let error = recv.read_response(incoming_response(), head, qpack()).await.unwrap_err();
        assert_eq!(error.code, H3ErrorCode::MessageError);
        assert!(!error.is_connection());
    }
}

#[tokio::test]
async fn truncated_data_and_frames_after_trailers_fail_the_body() {
    for after_trailers in [false, true] {
        let client = Quic::new(Role::Client);
        let server = Quic::new(Role::Server);
        let (read, write) = client.queue(8);
        server.push(write, read);
        let (_, (mut send, _)) = Active::new(client, qpack()).open_bi().await.unwrap();
        let (_, (_, recv)) = Passive::new(server, qpack()).accept_bi().await.unwrap();
        write_headers(&mut send, &qpack(), &[field(b":method", b"POST"), field(b":path", b"/")]).await;
        let expected = if after_trailers {
            write_headers(&mut send, &qpack(), &[field(b"etag", b"done")]).await;
            // An extension is skippable, but the next HEADERS must not wait on QPACK.
            send.write_all(&[0x21, 1, 42, 1, 3, 2, 0, 0x80]).await.unwrap();
            H3ErrorCode::FrameUnexpected
        } else {
            send.write_all(&[0, 4, b'x']).await.unwrap();
            H3ErrorCode::FrameError
        };
        let mut request = incoming_request();
        let error = recv.read_request(request.clone(), qpack()).now_or_never().unwrap().unwrap_err();
        assert_eq!(error.code, expected);
        assert!(error.is_connection());
        assert_eq!(request.method().unwrap(), Method::POST);
        assert_eq!(H3Error::from_stream_io(request.read_u8().await.unwrap_err()), error);
    }
}
