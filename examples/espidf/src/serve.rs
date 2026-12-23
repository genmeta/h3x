use std::time::Duration;

use bytes::Bytes;
use dquic::{ArcConnection, ParameterId, QuicEndpoint, qbase::datagram::MAX_DATAGRAM_SIZE};
use h3x::{ALPN, Body, ErrorCode, H3Connection, ReadRequest, Role, Settings, StopSending, WriteResponse};
#[cfg(not(target_os = "espidf"))]
use h3x::{ReadResponse, WriteRequest};
#[cfg(not(target_os = "espidf"))]
use http::Request;
use http::{Method, Response, StatusCode, header};
use http_body_util::BodyExt;
#[cfg(not(target_os = "espidf"))]
use http_body_util::Full;
use tokio::{sync::Semaphore, time::timeout};

use crate::Error;

type SetLamp = fn(bool) -> Result<bool, Error>;
type Connection = H3Connection<ArcConnection>;

#[derive(Clone)]
pub(crate) struct CloseAfterResponse;

const MAX_FIELD_SECTION_SIZE: u64 = 2 * 1024;
const INITIAL_CONNECTION_WINDOW: u32 = 16 * 1024;
const INITIAL_BIDI_STREAM_WINDOW: u32 = 8 * 1024;
const INITIAL_UNI_STREAM_WINDOW: u32 = 4 * 1024;
// Both identities share the same heap. Keep the single slot on internal-RAM-only boards.
const MAX_HTTP3_CONNECTIONS: usize = if cfg!(any(not(target_os = "espidf"), esp_idf_spiram_use_malloc)) { 4 } else { 1 };
const HTTP3_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(not(target_os = "espidf"))]
const MAX_RESPONSE_BODY_SIZE: usize = 16 * 1024;

#[cfg(not(target_os = "espidf"))]
pub fn client_endpoint() -> Result<QuicEndpoint, Error> {
    let mut endpoint = QuicEndpoint::anonymous();
    configure(&mut endpoint, Role::Client)?;
    Ok(endpoint)
}

#[cfg(not(target_os = "espidf"))]
pub async fn control(connected: dquic::Connected, on: bool) -> Result<(StatusCode, Vec<u8>), Error> {
    fetch(connected, Method::POST, if on { "/lamp/on" } else { "/lamp/off" }, b"").await
}

#[cfg(not(target_os = "espidf"))]
pub async fn fetch((_, peer, native): dquic::Connected, method: Method, path: &str, body: &[u8]) -> Result<(StatusCode, Vec<u8>), Error> {
    if native.alpn() != ALPN {
        return Err("server did not negotiate h3".into());
    }
    let connection = http3_connection(native.clone())?;
    let started = std::time::Instant::now();
    let result = async {
        let extended_connect = connection.supports_extended_connect().await?;
        eprintln!("HTTP3 timing: peer settings {:?}, Extended CONNECT={extended_connect}", started.elapsed());
        request(&connection, peer.name(), method, path, body).await
    }.await;
    eprintln!("HTTP3 timing: response complete {:?}", started.elapsed());
    let closed = if result.is_ok() {
        let closed = connection.goaway().await;
        native.close(ErrorCode::NoError.into(), "HTTP/3 request finished").await;
        closed
    } else {
        connection.close(ErrorCode::NoError.into(), "HTTP/3 request failed").await;
        Ok(())
    };
    eprintln!("HTTP3 timing: connection closed {:?}", started.elapsed());
    closed?;
    result
}

#[cfg(not(target_os = "espidf"))]
async fn request(connection: &Connection, authority: &str, method: Method, path: &str, body: &[u8]) -> Result<(StatusCode, Vec<u8>), Error> {
    let started = std::time::Instant::now();
    let request =
        Request::builder().method(method.clone()).uri(format!("https://{authority}{path}"))
            .header(header::CONTENT_TYPE, "application/json").body(Full::new(Bytes::copy_from_slice(body)))?;
    let (writer, mut reader) = connection.request(method.clone(), request.uri().clone()).await?;
    let writing = async {
        let result = writer.write_request(request).await;
        eprintln!("HTTP3 timing: request submitted {:?}", started.elapsed());
        result
    };
    let reading = async {
        let result = reader.clone().read_response(method).await;
        eprintln!("HTTP3 timing: response headers {:?}", started.elapsed());
        result
    };
    let (written, response) = tokio::join!(writing, reading);
    let (parts, mut body) = response?.into_parts();
    // A server can finish an error response before stopping an unread request body.
    if parts.status.is_success() {
        written?;
    }
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            if bytes.len() + data.len() > MAX_RESPONSE_BODY_SIZE {
                reader.stop(ErrorCode::RequestCancelled.into());
                return Err("HTTP/3 response exceeds 16 KiB".into());
            }
            bytes.extend_from_slice(&data);
        }
    }
    eprintln!("HTTP3 timing: response body {} bytes {:?}", bytes.len(), started.elapsed());
    Ok((parts.status, bytes))
}

pub(crate) fn http3_connection(native: ArcConnection) -> h3x::Result<Connection> {
    // Use literal QPACK fields and a small field-section limit.
    H3Connection::new(native, Settings::new(MAX_FIELD_SECTION_SIZE, 0, 0)?, |_| {})
}

pub fn configure(endpoint: &mut QuicEndpoint, role: Role) -> Result<(), Error> {
    endpoint.set_alpn(vec![ALPN.to_vec()]);
    for (id, value) in [
        (ParameterId::InitialMaxStreamsBidi, 2u32),
        (ParameterId::InitialMaxStreamsUni, 3),
        (ParameterId::InitialMaxData, INITIAL_CONNECTION_WINDOW),
        (ParameterId::InitialMaxStreamDataBidiLocal, INITIAL_BIDI_STREAM_WINDOW),
        (ParameterId::InitialMaxStreamDataBidiRemote, INITIAL_BIDI_STREAM_WINDOW),
        (ParameterId::InitialMaxStreamDataUni, INITIAL_UNI_STREAM_WINDOW),
        (ParameterId::MaxUdpPayloadSize, MAX_DATAGRAM_SIZE as u32),
        (ParameterId::ActiveConnectionIdLimit, 2),
    ] {
        endpoint.set_parameters(role, id, value)?;
    }
    Ok(())
}

/// Drive HTTP/3 on a connection accepted by a native dquic domain listener.
pub async fn serve_connection<F, Fut>(native: ArcConnection, handler: F) -> Result<(), Error>
where
    F: Fn(http::Request<Body>) -> Fut,
    Fut: std::future::Future<Output = Result<Response<Body>, Error>>,
{
    static PERMITS: Semaphore = Semaphore::const_new(MAX_HTTP3_CONNECTIONS);
    let Ok(_permit) = PERMITS.try_acquire() else {
        native.close(ErrorCode::ExcessiveLoad.into(), "HTTP/3 server busy").await;
        return Ok(());
    };
    #[cfg(target_os = "espidf")]
    crate::report_heap("HTTP/3 handshake complete");
    let connection = http3_connection(native)?;
    let (done, mut completed) = tokio::sync::mpsc::channel(1);
    let listening = connection.listen(|mut reader, writer| {
        let done = &done;
        let handler = &handler;
        async move {
            let result = timeout(Duration::from_secs(12), async {
                let request = reader.clone().read_request().await?;
                let method = request.method().clone();
                let response = handler(request).await?;
                let finished = response.extensions().get::<CloseAfterResponse>().is_some();
                writer.write_response(response, method).await?;
                // A route may have replied without consuming the entire upload.
                reader.stop(ErrorCode::NoError.into());
                Ok::<bool, Error>(finished)
            }).await.map_err(Error::from).and_then(|result| result);
            let _ = done.send(result).await;
            Ok(())
        }
    });
    tokio::pin!(listening);
    let result = async {
        loop {
            tokio::select! {
                result = &mut listening => return result.map_err(Error::from),
                result = timeout(HTTP3_IDLE_TIMEOUT, completed.recv()) => match result {
                    Ok(Some(Ok(false))) => continue,
                    Ok(Some(Ok(true))) => {
                        connection.goaway().await?;
                        // The last response may still be in the background writer.
                        let _ = timeout(HTTP3_IDLE_TIMEOUT, &mut listening).await;
                    }
                    Ok(Some(Err(error))) => return Err(error),
                    _ => {}
                }
            }
            return Ok(());
        }
    }.await;
    drop(connection.close(ErrorCode::NoError.into(), "HTTP/3 connection finished"));
    println!("HTTP3: connection finished {result:?}");
    #[cfg(target_os = "espidf")]
    crate::report_heap("HTTP/3 connection finished");
    result
}

pub async fn lamp(request: http::Request<Body>, set_lamp: SetLamp) -> Result<Response<Body>, Error> {
    let (parts, mut body) = request.into_parts();
    if !parts.uri.host().is_some_and(|host| host.eq_ignore_ascii_case("walle.lamp.dhttp.net")) {
        return crate::provisioning::response(StatusCode::MISDIRECTED_REQUEST, "application/json", b"{\"error\":\"wrong authority\"}\n".as_slice());
    }
    if parts.uri.path() == "/" {
        if parts.method != Method::GET {
            let mut response = crate::provisioning::response(StatusCode::METHOD_NOT_ALLOWED, "application/json", b"{\"error\":\"use GET\"}\n".as_slice())?;
            response.headers_mut().insert(header::ALLOW, "GET".parse()?);
            return Ok(response);
        }
        while let Some(frame) = body.frame().await {
            if frame?.into_data().is_ok_and(|data| !data.is_empty()) {
                return crate::provisioning::response(StatusCode::PAYLOAD_TOO_LARGE, "application/json", b"{\"error\":\"body must be empty\"}\n".as_slice());
            }
        }
        return crate::provisioning::response(StatusCode::OK, "text/html; charset=utf-8", Bytes::from_static(include_bytes!("control.html")));
    }
    let (status, payload) = lamp_response(&parts.method, parts.uri.path(), &mut body, set_lamp).await?;
    let mut response = crate::provisioning::response(status, "application/json", Bytes::from_static(payload))?;
    if status == StatusCode::METHOD_NOT_ALLOWED {
        response.headers_mut().insert(header::ALLOW, "POST".parse()?);
    }
    Ok(response)
}

async fn lamp_response(method: &Method, path: &str, body: &mut Body, set_lamp: SetLamp) -> Result<(StatusCode, &'static [u8]), Error> {
    let on = match path {
        "/lamp/on" => true,
        "/lamp/off" => false,
        _ => return Ok((StatusCode::NOT_FOUND, b"{\"error\":\"not found\"}\n")),
    };
    if *method != Method::POST {
        return Ok((StatusCode::METHOD_NOT_ALLOWED, b"{\"error\":\"use POST\"}\n"));
    }
    while let Some(frame) = body.frame().await {
        if frame?.into_data().is_ok_and(|bytes| !bytes.is_empty()) {
            return Ok((StatusCode::PAYLOAD_TOO_LARGE, b"{\"error\":\"body must be empty\"}\n"));
        }
    }
    match set_lamp(on) {
        Ok(level) if level == on => {
            println!("LAMP: GPIO6 level={}", u8::from(level));
            let payload: &'static [u8] = if level {
                b"{\"lamp\":\"on\",\"gpio\":6,\"level\":1}\n"
            } else {
                b"{\"lamp\":\"off\",\"gpio\":6,\"level\":0}\n"
            };
            Ok((StatusCode::OK, payload))
        }
        result => {
            eprintln!("LAMP: GPIO6 failed: {result:?}");
            Ok((StatusCode::INTERNAL_SERVER_ERROR, b"{\"error\":\"GPIO write failed\"}\n"))
        }
    }
}
