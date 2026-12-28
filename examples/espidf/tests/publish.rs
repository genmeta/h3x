#![cfg(not(target_os = "espidf"))]

use std::{sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use dquic::{
    ArcAddrBook, CertificateDer, Dock, Endpoint, NameService, PrivateKeyDer, QuicEndpoint, RootCerts, Scope, SystemDNS,
    qdns::EndpointAddr,
};
use dquic_esp_idf::{Error, publish};
use h3x::{H3Connection, ReadRequest, WriteResponse};
use http_body_util::{BodyExt, Full};
use qtls::PemObject;
use ring::{digest::{SHA256, digest}, signature::{ECDSA_P384_SHA384_ASN1, UnparsedPublicKey}};
use tokio::{sync::mpsc, time::{self, Instant, timeout}};
use x509_cert::{Certificate, der::Decode};

// Skip only idle time. The loopback QUIC handshakes run with the clock ticking.
async fn advance_idle(seconds: u64) {
    time::pause();
    time::advance(Duration::from_secs(seconds)).await;
    time::resume();
}

// This test owns the process-wide root store, address book and QUIC registry.
#[tokio::test]
async fn lamp_publishes_signed_external_endpoints() -> Result<(), Error> {
    let mut roots = CertificateDer::pem_slice_iter(include_bytes!("../keychain/root-bundle.pem")).collect::<Result<Vec<_>, _>>()?;
    roots.push(CertificateDer::from(include_bytes!("../keychain/ca.der").as_slice()));
    RootCerts::set(roots)?;
    NameService::add(Arc::new(SystemDNS));
    let origin = Endpoint::new(
        "localhost",
        vec![CertificateDer::from(include_bytes!("../keychain/server.der").as_slice())],
        qtls::load_private_key(PrivateKeyDer::try_from(include_bytes!("../keychain/server.key.der").as_slice())?)?,
        include_bytes!("../keychain/server.ocsp").to_vec(),
    );
    let lamp = Endpoint::new(
        "walle.lamp.dhttp.net",
        CertificateDer::pem_slice_iter(include_bytes!("../keychain/walle.lamp/ssl/fullchain.crt")).collect::<Result<Vec<_>, _>>()?,
        qtls::load_private_key(PrivateKeyDer::from_pem_slice(include_bytes!("../keychain/walle.lamp/ssl/privkey.pem"))?)?,
        include_bytes!("../keychain/walle.lamp/ssl/stapling.ocsp").to_vec(),
    );
    let server = Dock::global().ephemeral_socket("127.0.0.1:0".parse()?)?;
    let authority = format!("localhost:{}", server.socket().address().port());
    let _client = Dock::global().use_socket("127.0.0.1:0".parse()?)?;
    let (tx, mut rx) = mpsc::channel(1);
    QuicEndpoint::from(origin).listen(Scope::Loopback, move |accepted| { let _ = tx.try_send(accepted); })?;

    let book = ArcAddrBook::global();
    let lan = "192.168.1.2:4433".parse()?;
    book.add_sock_addr(lan);
    let publisher = tokio::spawn(publish::maintain(lamp.clone(), authority));
    let mapped = EndpointAddr::mediate("192.0.2.1:20002".parse()?, "192.0.2.2:61234".parse()?);
    book.add_endpoint_addr(lan, mapped)?;
    timeout(Duration::from_secs(45), async {
        let direct = EndpointAddr::direct("[2606:4700:4700::1111]:4433".parse()?);
        let cert = Certificate::from_der(&lamp.cert_chain()[0])?;
        let key = cert.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap();
        let key = UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, key);
        let owner = b"\x05walle\x04lamp\x05dhttp\x03net\0";
        // E, IN, TTL 30, primary device 1. Mediate carries outer, then agent.
        let mapped_record = b"\x01\x0a\0\x01\0\0\0\x1e\0\x0e\x70\x01\xef\x32\xc0\0\x02\x02\x4e\x22\xc0\0\x02\x01";
        let direct_record = b"\x01\x0a\0\x01\0\0\0\x1e\0\x14\xe0\x01\x11\x51\x26\x06\x47\0\x47\0\0\0\0\0\0\0\0\0\x11\x11";
        let mut lease_sent = Instant::now();
        for (step, count) in [1, 2, 2].into_iter().enumerate() {
            let mut expected = vec![0, 0, 0x80, 0, 0, 0, 0, count, 0, 0, 0, 0];
            if count == 2 {
                expected.extend(owner);
                expected.extend(direct_record);
            }
            expected.extend(owner);
            expected.extend(mapped_record);
            if step == 1 {
                advance_idle(10).await;
                book.add_sock_addr(direct.addr());
            }
            if step == 2 { advance_idle(19).await; }
            let (peer, local, native) = timeout(Duration::from_secs(5), rx.recv()).await?.unwrap();
            if step == 1 { assert!(lease_sent.elapsed() < Duration::from_secs(15)); }
            if step == 2 { assert!(lease_sent.elapsed() >= Duration::from_secs(20)); }
            assert_eq!(peer.unwrap().name(), lamp.name());
            let connection = H3Connection::new(native, local.name(), Default::default())?;
            let (tx, mut requests) = mpsc::channel(1);
            let listener = connection.listen(|request, response| {
                tx.try_send((request, response)).unwrap();
                std::future::ready(Ok(()))
            });
            tokio::pin!(listener);
            let (reader, writer) = tokio::select! {
                result = &mut listener => panic!("listener exited early: {result:?}"),
                pair = timeout(Duration::from_secs(3), requests.recv()) => pair?.unwrap(),
            };
            let request = reader.read_request().await?;
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().path_and_query().unwrap(), "/api/v2/publish?host=walle.lamp.dhttp.net");
            let (parts, body) = request.into_parts();
            assert_eq!(parts.headers[http::header::CONTENT_TYPE], "application/octet-stream");
            let bytes = body.collect().await?.to_bytes();
            assert_eq!(&bytes[..], expected);
            let content = format!("sha-256=:{}:", STANDARD.encode(digest(&SHA256, &bytes)));
            assert_eq!(parts.headers["content-digest"], content);
            let params = parts.headers["signature-input"].to_str()?.strip_prefix("dns=").unwrap();
            let (prefix, suffix) = params.split_once(";keyid=").unwrap();
            let created: u64 = prefix.strip_prefix("(\"content-digest\");created=").unwrap().parse()?;
            assert!(std::time::UNIX_EPOCH.elapsed()?.as_secs().abs_diff(created) < 10);
            let fingerprint = digest(&SHA256, &lamp.cert_chain()[0]).as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>();
            assert_eq!(suffix, format!(r#""sha256:{fingerprint}";alg="ecdsa-p384-sha384""#));
            let input = format!("\"content-digest\": {content}\n\"@signature-params\": {params}");
            let signature = parts.headers["signature"].to_str()?.strip_prefix("dns=:").unwrap().strip_suffix(':').unwrap();
            key.verify(input.as_bytes(), &STANDARD.decode(signature)?).unwrap();
            let body = Full::new(Bytes::new()).map_err(Into::into).boxed_unsync();
            let response = http::Response::builder().header("dhttp-dns-lease-millis", "30000").body(body)?;
            // The publisher stops reading once it has received the lease headers.
            lease_sent = Instant::now();
            if let Err(error) = writer.write_response(response, parts.method).await {
                assert_eq!(error.code, h3x::H3ErrorCode::NoError);
            }
            assert!(timeout(Duration::from_secs(3), &mut listener).await?.is_err());
        }
        book.del_sock_addr(direct.addr());
        book.del_sock_addr(lan);
        Ok::<_, Error>(())
    }).await??;
    // With only loopback addresses remaining, no new connection should be opened.
    tokio::task::yield_now().await;
    advance_idle(21).await;
    assert!(timeout(Duration::from_millis(200), rx.recv()).await.is_err());
    publisher.abort();
    assert!(publisher.await.unwrap_err().is_cancelled());
    Ok(())
}
