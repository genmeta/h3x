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
