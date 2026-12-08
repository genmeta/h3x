//! HTTP/3 provisioning routes backed by the ESP-IDF Wi-Fi component.
use h3x::Body;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use serde::{Deserialize, Serialize};

use crate::Error;

const MAX_CREDENTIALS_SIZE: usize = 512;

#[derive(Deserialize)]
struct Credentials {
    ssid: String,
    password: String,
}

impl Credentials {
    fn valid(&self) -> bool {
        let ssid = self.ssid.as_bytes();
        let password = self.password.as_bytes();
        !ssid.is_empty() && ssid.len() <= 32 && !ssid.contains(&0) && !password.contains(&0)
            && (password.is_empty() || (8..=63).contains(&password.len())
                || (password.len() == 64 && password.iter().all(u8::is_ascii_hexdigit)))
    }
}

#[derive(Serialize)]
struct AccessPoint {
    ssid: String,
    rssi: i8,
    secured: bool,
}

pub(crate) fn response(status: StatusCode, content_type: &'static str, payload: impl Into<Bytes>) -> Result<Response<Body>, Error> {
    let payload = payload.into();
    Ok(Response::builder().status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_LENGTH, payload.len())
        .body(Full::new(payload).map_err(Into::into).boxed_unsync())?)
}

fn json(status: StatusCode, value: serde_json::Value) -> Result<Response<Body>, Error> {
    response(status, "application/json", serde_json::to_vec(&value)?)
}

pub async fn respond(request: Request<Body>) -> Result<Response<Body>, Error> {
    let (parts, mut body) = request.into_parts();
    if !parts.uri.host().is_some_and(|host| host.eq_ignore_ascii_case("init.device.dhttp.net")) {
        return json(StatusCode::MISDIRECTED_REQUEST, serde_json::json!({"error":"wrong authority"}));
    }
    let expected = match parts.uri.path() {
        "/" | "/status" | "/scan" => Method::GET,
        "/configure" => Method::POST,
        _ => return json(StatusCode::NOT_FOUND, serde_json::json!({"error":"not found"})),
    };
    if parts.method != expected {
        let mut reply = json(StatusCode::METHOD_NOT_ALLOWED, serde_json::json!({"error":"wrong method"}))?;
        reply.headers_mut().insert(header::ALLOW, expected.as_str().parse()?);
        return Ok(reply);
    }
    if expected == Method::GET {
        // Finish the request direction before replying; dropping an unread body
        // would send STOP_SENDING even for an empty GET whose FIN is still queued.
        while let Some(frame) = body.frame().await {
            if frame?.into_data().is_ok_and(|data| !data.is_empty()) {
                return json(StatusCode::PAYLOAD_TOO_LARGE, serde_json::json!({"error":"GET body must be empty"}));
            }
        }
    }
    match parts.uri.path() {
        "/" => response(StatusCode::OK, "text/html; charset=utf-8",
            Bytes::from_static(include_bytes!("../components/dquic_network/index.html"))),
        "/status" => match status() {
            Ok(state) => {
                let connected = state["state"] == "connected";
                let mut response = json(StatusCode::OK, state)?;
                if connected {
                    // Release the single HTTP/3 slot before the browser switches
                    // networks and opens the lamp identity.
                    response.extensions_mut().insert(crate::http3::CloseAfterResponse);
                }
                Ok(response)
            }
            Err(error) => backend_error(error),
        },
        "/scan" => match tokio::task::spawn_blocking(scan).await? {
            Ok(mut records) => {
                records.sort_by_key(|record| std::cmp::Reverse(record.rssi));
                let mut seen = std::collections::HashSet::new();
                records.retain(|record| !record.ssid.is_empty() && seen.insert(record.ssid.clone()));
                json(StatusCode::OK, serde_json::json!({"networks": records}))
            }
            Err(error) => backend_error(error),
        },
        "/configure" => {
            if !parts.headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.split(';').next().is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))) {
                return json(StatusCode::BAD_REQUEST, serde_json::json!({"error":"expected application/json"}));
            }
            let mut bytes = Vec::new();
            while let Some(frame) = body.frame().await {
                if let Ok(data) = frame?.into_data() {
                    if bytes.len() + data.len() > MAX_CREDENTIALS_SIZE {
                        return json(StatusCode::PAYLOAD_TOO_LARGE, serde_json::json!({"error":"credentials exceed 512 bytes"}));
                    }
                    bytes.extend_from_slice(&data);
                }
            }
            let credentials = serde_json::from_slice::<Credentials>(&bytes);
            bytes.fill(0);
            let Ok(credentials) = credentials else {
                return json(StatusCode::BAD_REQUEST, serde_json::json!({"error":"invalid credentials JSON"}));
            };
            if !credentials.valid() {
                return json(StatusCode::BAD_REQUEST, serde_json::json!({"error":"invalid SSID or password"}));
            }
            match configure(&credentials) {
                Ok(()) => json(StatusCode::OK, serde_json::json!({"accepted":true})),
                Err(error) => backend_error(error),
            }
        }
        _ => unreachable!(),
    }
}

fn backend_error(error: Error) -> Result<Response<Body>, Error> {
    eprintln!("PROVISIONING: Wi-Fi operation failed: {error}");
    json(StatusCode::SERVICE_UNAVAILABLE, serde_json::json!({"error":"Wi-Fi busy; please retry"}))
}

#[cfg(target_os = "espidf")]
fn status() -> Result<serde_json::Value, Error> {
    let mut state = unsafe { std::mem::zeroed() };
    unsafe { esp_idf_sys::esp!(esp_idf_sys::network::dquic_network_snapshot(&mut state))?; }
    let names = ["idle", "connecting", "failed", "connected"];
    Ok(serde_json::json!({"state": names[state.setup_state as usize],
        "ip": std::net::Ipv4Addr::from(state.station.ipv4).to_string(),
        "reason": state.disconnect_reason, "provisioned": state.provisioned}))
}

#[cfg(target_os = "espidf")]
fn scan() -> Result<Vec<AccessPoint>, Error> {
    let mut records: [esp_idf_sys::network::dquic_wifi_ap; 20] = unsafe { std::mem::zeroed() };
    let mut count = 0;
    unsafe { esp_idf_sys::esp!(esp_idf_sys::network::dquic_network_scan(records.as_mut_ptr(), records.len() as u32, &mut count))?; }
    Ok(records[..count as usize].iter().map(|record| {
        let length = record.ssid.iter().position(|byte| *byte == 0).unwrap_or(record.ssid.len());
        AccessPoint { ssid: String::from_utf8_lossy(&record.ssid[..length]).into_owned(), rssi: record.rssi, secured: record.secured }
    }).collect())
}

#[cfg(target_os = "espidf")]
fn configure(credentials: &Credentials) -> Result<(), Error> {
    unsafe { esp_idf_sys::esp!(esp_idf_sys::network::dquic_network_configure(
        credentials.ssid.as_ptr(), credentials.ssid.len() as u32,
        credentials.password.as_ptr(), credentials.password.len() as u32))?; }
    Ok(())
}

#[cfg(not(target_os = "espidf"))]
fn status() -> Result<serde_json::Value, Error> {
    Err("Wi-Fi status requires ESP-IDF".into())
}

#[cfg(not(target_os = "espidf"))]
fn scan() -> Result<Vec<AccessPoint>, Error> {
    Err("Wi-Fi scanning requires ESP-IDF".into())
}

#[cfg(not(target_os = "espidf"))]
fn configure(_: &Credentials) -> Result<(), Error> {
    Err("Wi-Fi configuration requires ESP-IDF".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::{Method, StatusCode};
    use http_body_util::{BodyExt, Full};

    #[tokio::test]
    async fn invalid_credentials_never_reach_wifi() -> Result<(), Error> {
        for body in [
            r#"{"ssid":"","password":"12345678"}"#,
            r#"{"ssid":"router","password":"short"}"#,
            r#"{"ssid":"router\u0000hidden","password":"12345678"}"#,
            r#"{"ssid":"router","password":"000000000000000000000000000000000000000000000000000000000000000g"}"#,
            r#"{"ssid":false,"password":"12345678"}"#,
            "not json",
        ] {
            let request = Request::builder().method(Method::POST).uri("https://init.device.dhttp.net/configure")
                .header("content-type", "application/json")
                .body(Full::new(Bytes::copy_from_slice(body.as_bytes())).map_err(Into::into).boxed_unsync())?;
            assert_eq!(respond(request).await?.status(), StatusCode::BAD_REQUEST, "{body}");
        }
        Ok(())
    }
}
