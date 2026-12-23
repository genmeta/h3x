mod support;

use std::time::Duration;

use h3x::{ErrorCode, Role};
use http::{HeaderValue, Method, StatusCode, header};
use qtransport::{GetStreamId, StreamId};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

#[tokio::test]
async fn six_methods_deliver_decoded_heads_and_independent_bodies() {
    timeout(Duration::from_secs(3), async {
        let (client, server) = support::connection_pair();
        let listening = tokio::spawn(async move {
            server
                .listen(|mut request, mut response| async move {
                    assert_eq!(request.stream_id(), response.stream_id());
                    assert_eq!(request.path(), "/item?q=1");
                    assert_eq!(request.headers()[header::ACCEPT], "text/plain");
                    let mut data = Vec::new();
                    request.read_to_end(&mut data).await?;
                    if request.method() == Method::POST {
                        assert_eq!(data, vec![42; 150_000]);
                    } else {
                        assert!(data.is_empty());
                    }
                    response.set_status(StatusCode::CREATED);
                    response.set_header(
                        header::ALLOW,
                        HeaderValue::from_str(request.method().as_str()).unwrap(),
                    );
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
                _ => client.patch(path).await,
            }
            .unwrap();
            assert_eq!(req.method(), method);
            assert_eq!(
                req.stream_id(),
                StreamId::new(Role::Client, qbase::sid::Dir::Bi, i as u64)
            );
            assert_eq!(req.stream_id(), resp.stream_id());
            req.set_header(header::ACCEPT, HeaderValue::from_static("text/plain"));
            if method == Method::POST {
                req.write_all(&vec![42; 150_000]).await.unwrap();
            }
            req.shutdown().await.unwrap();
            resp.head_ready().await.unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            assert_eq!(resp.headers()[header::ALLOW], method.as_str());
            let mut data = Vec::new();
            resp.read_to_end(&mut data).await.unwrap();
            assert_eq!(
                data,
                if method == Method::HEAD {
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
async fn pending_headers_and_slow_handlers_do_not_block_other_requests() {
    timeout(Duration::from_secs(2), async {
        let (client, server) = support::connection_pair();
        let listening = tokio::spawn(async move {
            server
                .listen(|req, mut resp| async move {
                    if req.path() == "/slow" {
                        std::future::pending::<()>().await;
                    }
                    resp.set_status(StatusCode::NO_CONTENT);
                    resp.shutdown().await?;
                    Ok(())
                })
                .await
        });
        assert_eq!(
            client.get("bad path").await.unwrap_err().code,
            ErrorCode::MessageError
        );
        let _waiting = client.get("/waiting").await.unwrap();
        let (mut slow, _response) = client.get("/slow").await.unwrap();
        slow.shutdown().await.unwrap();
        let (mut fast, response) = client.get("https://example.org/fast").await.unwrap();
        assert_eq!(fast.authority(), "example.org");
        fast.shutdown().await.unwrap();
        response.head_ready().await.unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        listening.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_headers_skip_the_handler_and_handler_failure_is_stream_local() {
    use h3x::Transport;

    timeout(Duration::from_secs(3), async {
        let (client, server) = support::connection_pair();
        let listening = tokio::spawn(async move {
            server
                .listen(|req, mut resp| async move {
                    match req.path().as_str() {
                        "/fail" => Err(ErrorCode::RequestRejected.stream("rejected by handler")),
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

        let (_, (mut reader, mut writer)) =
            client.quic_connection().open_bi().await.unwrap().unwrap();
        // Empty QPACK field section, missing :method.
        writer.write_all(&[1, 2, 0, 0]).await.unwrap();
        let error = h3x::Error::from_stream_io(reader.read_u8().await.unwrap_err());
        assert_eq!(error.code, ErrorCode::MessageError);

        let (mut request, response) = client.get("/fail").await.unwrap();
        request.shutdown().await.unwrap();
        assert_eq!(
            response.head_ready().await.unwrap_err().code,
            ErrorCode::RequestRejected
        );

        let (mut request, response) = client.get("/ok").await.unwrap();
        request.shutdown().await.unwrap();
        response.head_ready().await.unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        listening.abort();
    })
    .await
    .unwrap();
}
