use std::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use std::{fmt, net::SocketAddr, sync::Arc};
use dquic::{Dock, NameService, RootCerts, CertificateDer, Endpoint, PrivateKeyDer, Scope};
use dquic::qdns::{EndpointAddr, Family, Publish, PublishFuture, Resolve, ResolveFuture, Source};
use qtls::PemObject;
use futures_util::{StreamExt, stream};
use futures_util::FutureExt;
use tokio::time::timeout;

use super::*;

#[derive(Debug)]
struct Targets(SocketAddr);
impl fmt::Display for Targets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("test mDNS targets") }
}
impl Resolve for Targets {
    fn lookup<'a>(&'a self, _: &'a str, _: &'a str, _: Option<Family>) -> ResolveFuture<'a> {
        async move { Ok(stream::iter([(Source::Mdns { nic_ip: self.0.ip() }, EndpointAddr::direct(self.0))]).boxed()) }.boxed()
    }
}
impl Publish for Targets {
    fn publish<'a>(&'a self, _: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        async { Ok(()) }.boxed()
    }
}

static LAMP: AtomicBool = AtomicBool::new(false);
static WRITES: AtomicUsize = AtomicUsize::new(0);

fn mock_lamp(on: bool) -> Result<bool, Error> {
    WRITES.fetch_add(1, Ordering::SeqCst);
    LAMP.store(on, Ordering::SeqCst);
    Ok(on)
}

#[tokio::test]
async fn http3_lamp_routes_and_connection_lifecycle() -> Result<(), Error> {
    timeout(Duration::from_secs(30), async {
        RootCerts::set(CertificateDer::pem_slice_iter(include_bytes!("../../keychain/root-bundle.pem")).collect::<Result<Vec<_>, _>>()?)?;
        let dock = Dock::global();
        let server_socket = dock.ephemeral_socket("127.0.0.1:0".parse()?)?;
        let _client_socket = dock.use_socket("127.0.0.1:0".parse()?)?;
        let bound = server_socket.socket().address();
        NameService::add(Arc::new(Targets(bound)));
        for (name, chain, key, ocsp, scopes) in [
            ("init.device.dhttp.net", include_bytes!("../../keychain/init.device/ssl/fullchain.crt").as_slice(),
                include_bytes!("../../keychain/init.device/ssl/privkey.pem").as_slice(),
                include_bytes!("../../keychain/init.device/ssl/stapling.ocsp").as_slice(), Scope::Loopback | Scope::Internal),
            ("walle.lamp.dhttp.net", include_bytes!("../../keychain/walle.lamp/ssl/fullchain.crt").as_slice(),
                include_bytes!("../../keychain/walle.lamp/ssl/privkey.pem").as_slice(),
                include_bytes!("../../keychain/walle.lamp/ssl/stapling.ocsp").as_slice(), Scope::Loopback | Scope::Internal | Scope::External),
        ] {
            let identity = Endpoint::new(name, CertificateDer::pem_slice_iter(chain).collect::<Result<Vec<_>, _>>()?,
                PrivateKeyDer::from_pem_slice(key)?, ocsp.to_vec())?;
            let mut endpoint = QuicEndpoint::from(identity);
            configure(&mut endpoint, Role::Server)?;
            endpoint.listen(scopes, move |(_, _, native)| {
                tokio::spawn(async move {
                    if name == "init.device.dhttp.net" {
                        let _ = serve_connection(native, crate::provisioning::respond).await;
                    } else {
                        let _ = serve_connection(native, |request| lamp(request, mock_lamp)).await;
                    }
                });
            })?;
        }
        let registry = dquic::qconnection::ServerRegistry::global();
        assert!(!registry.get(Some("init.device.dhttp.net")).unwrap().scopes.contains(Scope::External));
        assert!(registry.get(Some("walle.lamp.dhttp.net")).unwrap().scopes.contains(Scope::External));
        let mut endpoint = QuicEndpoint::anonymous();
        configure(&mut endpoint, Role::Client)?;
        let (_, remote, native) = endpoint.connect(format!("walle.lamp.dhttp.net:{}", bound.port())).await?;
        assert_eq!(native.alpn(), ALPN);
        assert_eq!(remote.name(), "walle.lamp.dhttp.net");
        let connection = http3_connection(native.clone())?;
        assert!(connection.supports_extended_connect().await?);

        let (status, body) = request(&connection, "walle.lamp.dhttp.net", Method::POST, "/lamp/on", b"").await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"{\"lamp\":\"on\",\"gpio\":6,\"level\":1}\n");
        assert!(LAMP.load(Ordering::SeqCst));
        assert_eq!(WRITES.load(Ordering::SeqCst), 1);

        // Keep the first lamp connection open across other clients and both identities.
        let mut clients = Vec::new();
        for name in ["init.device.dhttp.net", "walle.lamp.dhttp.net", "walle.lamp.dhttp.net"] {
            let (_, _, other) = endpoint.connect(format!("{name}:{}", bound.port())).await?;
            let client = http3_connection(other)?;
            assert!(client.supports_extended_connect().await?);
            assert_eq!(request(&client, name, Method::GET, "/", b"").await?.0, StatusCode::OK);
            clients.push(client);
        }
        let (_, _, extra) = endpoint.connect(format!("init.device.dhttp.net:{}", bound.port())).await?;
        let busy = http3_connection(extra)?.supports_extended_connect().await.unwrap_err();
        assert_eq!(busy.code, ErrorCode::ExcessiveLoad);
        let leaving = clients.pop().unwrap();
        leaving.clone().goaway().await?;
        leaving.close(ErrorCode::NoError.into(), "test complete").await;
        let next = endpoint.connect(format!("init.device.dhttp.net:{}", bound.port())).await?;
        assert_eq!(fetch(next, Method::GET, "/", b"").await?.0, StatusCode::OK);

        // The writer must enforce the field-section limit advertised by the lamp.
        let limited = clients.pop().unwrap();
        let (writer, reader) = limited.get("https://walle.lamp.dhttp.net/").await?;
        let oversized = Request::builder().uri("https://walle.lamp.dhttp.net/")
            .header("x-large", "x".repeat(MAX_FIELD_SECTION_SIZE as usize)).body(Full::new(Bytes::new()))?;
        writer.write_request(oversized).await?;
        assert_eq!(reader.head_ready().await.unwrap_err().code, ErrorCode::ExcessiveLoad);
        limited.close(ErrorCode::NoError.into(), "test complete").await;
        for client in clients {
            client.goaway().await?;
            client.close(ErrorCode::NoError.into(), "test complete").await;
        }

        assert_eq!(request(&connection, "walle.lamp.dhttp.net", Method::GET, "/lamp/off", b"").await?.0, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(request(&connection, "walle.lamp.dhttp.net", Method::POST, "/missing", b"").await?.0, StatusCode::NOT_FOUND);
        assert_eq!(request(&connection, "walle.lamp.dhttp.net", Method::POST, "/lamp/off", b"unexpected").await?.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(LAMP.load(Ordering::SeqCst));
        assert_eq!(WRITES.load(Ordering::SeqCst), 1);

        let (status, body) = request(&connection, "walle.lamp.dhttp.net", Method::POST, "/lamp/off", b"").await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"{\"lamp\":\"off\",\"gpio\":6,\"level\":0}\n");
        assert!(!LAMP.load(Ordering::SeqCst));
        assert_eq!(WRITES.load(Ordering::SeqCst), 2);

        connection.clone().goaway().await?;
        // Local GOAWAY only stops requests initiated by the peer.
        assert_eq!(request(&connection, "walle.lamp.dhttp.net", Method::POST, "/missing", b"").await?.0, StatusCode::NOT_FOUND);
        drop(connection);
        native.close(0u32.into(), "test complete").await;

        for on in [true, false] {
            let connected = endpoint.connect(format!("walle.lamp.dhttp.net:{}", bound.port())).await?;
            let native = connected.2.clone();
            let (status, _) = control(connected, on).await?;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(LAMP.load(Ordering::SeqCst), on);
            assert!(native.close(0u32.into(), "test complete").now_or_never().is_some(), "control returned before QUIC termination");
        }
        let connected = endpoint.connect(format!("init.device.dhttp.net:{}", bound.port())).await?;
        let (_, page) = fetch(connected, Method::GET, "/", b"").await?;
        let page = std::str::from_utf8(&page)?;
        assert!(page.contains("<select id=\"ssid\""));
        assert!(!page.contains("192.168.4.1"));
        let connected = endpoint.connect(format!("init.device.dhttp.net:{}", bound.port())).await?;
        assert_eq!(fetch(connected, Method::POST, "/lamp/on", b"").await?.0, StatusCode::NOT_FOUND);
        assert!(!LAMP.load(Ordering::SeqCst));
        let connected = endpoint.connect(format!("walle.lamp.dhttp.net:{}", bound.port())).await?;
        assert_eq!(fetch(connected, Method::GET, "/configure", b"").await?.0, StatusCode::NOT_FOUND);
        let connected = endpoint.connect(format!("walle.lamp.dhttp.net:{}", bound.port())).await?;
        let (status, page) = fetch(connected, Method::GET, "/", b"").await?;
        assert_eq!(status, StatusCode::OK);
        let page = std::str::from_utf8(&page)?;
        assert!(page.contains("<title>DHttp-E 灯控</title>"));
        assert!(page.contains("<h1>DHttp-E 灯控</h1>"));
        assert!(page.contains("/lamp/"));
        assert!(!LAMP.load(Ordering::SeqCst));
        registry.remove("init.device.dhttp.net");
        registry.remove("walle.lamp.dhttp.net");
        Ok::<(), Error>(())
    })
    .await?
}
