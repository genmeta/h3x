use std::{fmt::Write, sync::Arc, time::{Duration, UNIX_EPOCH}};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use dquic::{ArcAddrBook, ArcConnection, ArcQuicEndpoint, Endpoint, Scope, dbasis::EndpointAddr};
use h3x::{H3ErrorCode, H3Connection, ReadResponse, StopSending, WriteRequest};
use http::{Method, Request, StatusCode};
use http_body_util::Full;
use qtls::SignatureScheme;
use ring::digest::{SHA256, digest};
use tokio::time::{sleep, timeout};

use crate::{Error, mdns, serve};

const RECORD_TTL: u32 = 30;
const REFRESH: Duration = Duration::from_secs(20);
const RETRY: Duration = Duration::from_secs(5);

fn external(endpoints: &[EndpointAddr]) -> impl Iterator<Item = EndpointAddr> {
    endpoints.iter().copied().filter(|addr| addr.scope() == Some(Scope::External))
}

/// Observe and renew the lamp's external addresses for the lifetime of this STA network.
pub async fn maintain(lamp: Arc<Endpoint>, authority: String) {
    let mut addresses = ArcAddrBook::global().watch_endpoints();
    let sequence = match mdns::primary_sequence(&lamp) {
        Ok(sequence) => sequence,
        Err(error) => { eprintln!("DDNS: invalid lamp identity: {error}"); return; }
    };
    loop {
        let current: Vec<_> = external(&addresses.borrow_and_update()).collect();
        if current.is_empty() {
            if addresses.changed().await.is_err() { return; }
            continue;
        }
        #[cfg(target_os = "espidf")]
        crate::report_heap("DDNS starting");
        let send = async {
            let request = signed_request(&lamp, sequence, &authority, &current)?;
            Session::connect(lamp.clone(), &authority).await?.send(request).await
        };
        let delay = match timeout(Duration::from_secs(10), send).await {
            Ok(Ok(lease)) => {
                println!("DDNS: published {} endpoints, lease {lease:?}", current.len());
                REFRESH
            }
            result => {
                eprintln!("DDNS: publish failed: {result:?}");
                RETRY
            }
        };
        #[cfg(target_os = "espidf")]
        crate::report_heap("DDNS finished");
        tokio::select! {
            // Ignore changes confined to the LAN until the next renewal.
            changed = addresses.wait_for(|next| external(next).ne(current.iter().copied())) => if changed.is_err() { return; },
            _ = sleep(delay) => {}
        }
    }
}

// genmeta/ddns v2 signs the DNS response body and the exact signature parameters.
fn signed_request(lamp: &Endpoint, sequence: u32, authority: &str, endpoints: &[EndpointAddr]) -> Result<Request<Full<Bytes>>, Error> {
    let mut packet = vec![0; 12];
    packet[2] = 0x80;
    packet[6..8].copy_from_slice(&u16::try_from(endpoints.len())?.to_be_bytes());
    for &endpoint in endpoints {
        if let EndpointAddr::Mediate { agent, outer } = endpoint
            && agent.is_ipv4() != outer.is_ipv4()
        {
            return Err("DDNS agent and outer address families differ".into());
        }
        mdns::put_e_record(&mut packet, lamp.name(), sequence, endpoint, RECORD_TTL);
        if packet.len() > u16::MAX as usize { return Err("DDNS packet too large".into()); }
    }

    let content = format!("sha-256=:{}:", STANDARD.encode(digest(&SHA256, &packet)));
    let created = UNIX_EPOCH.elapsed()?.as_secs();
    let mut fingerprint = String::with_capacity(64);
    for byte in digest(&SHA256, &lamp.cert_chain()[0]).as_ref() { write!(fingerprint, "{byte:02x}")?; }
    let params = format!(r#"("content-digest");created={created};keyid="sha256:{fingerprint}";alg="ecdsa-p384-sha384""#);
    let input = format!("\"content-digest\": {content}\n\"@signature-params\": {params}");
    let signer = lamp.signing_key().choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
        .ok_or("lamp publication requires the P-384 key")?;
    let signature = STANDARD.encode(signer.sign(input.as_bytes())?);
    Ok(Request::post(format!("https://{authority}/api/v2/publish?host={}", lamp.name()))
        .header(http::header::CONTENT_TYPE, "application/octet-stream")
        .header("content-digest", content)
        .header("signature-input", format!("dns={params}"))
        .header("signature", format!("dns=:{signature}:"))
        .body(Full::new(Bytes::from(packet)))?)
}

struct Session(H3Connection<ArcConnection>);

impl Session {
    async fn connect(lamp: Arc<Endpoint>, authority: &str) -> Result<Self, Error> {
        let endpoint = ArcQuicEndpoint::from(lamp);
        serve::configure(&endpoint, h3x::Role::Client)?;
        let (_, _, native) = endpoint.connect(authority.to_owned()).await?;
        if native.alpn() != h3x::ALPN {
            drop(native.close(H3ErrorCode::GeneralProtocolError.into(), "DDNS requires h3"));
            return Err("DDNS did not negotiate h3".into());
        }
        Ok(Self(serve::http3_connection(native, authority)?))
    }

    async fn send(&self, request: Request<Full<Bytes>>) -> Result<Duration, Error> {
        #[cfg(target_os = "espidf")]
        crate::report_heap("DDNS connected");
        let (writer, mut reader) = self.0.post(request.uri().clone()).await?;
        let upload = async {
            match writer.write_request(request).await {
                Err(error) if error.code == H3ErrorCode::NoError => Ok(()),
                result => result,
            }
        };
        let (_, response) = tokio::try_join!(upload, reader.clone().read_response(Method::POST))?;
        reader.stop(H3ErrorCode::NoError.into());
        if response.status() != StatusCode::OK {
            return Err(format!("DDNS returned {}", response.status()).into());
        }
        let mut leases = response.headers().get_all("dhttp-dns-lease-millis").iter();
        let value = leases.next().ok_or("missing DDNS lease")?.to_str()?;
        if leases.next().is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid DDNS lease".into());
        }
        let lease = Duration::from_millis(value.parse()?);
        if lease.is_zero() { return Err("zero DDNS lease".into()); }
        Ok(lease)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        drop(self.0.close(H3ErrorCode::NoError.into(), "DDNS session ended"));
    }
}
