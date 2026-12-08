//! Native dquic + h3x client for the ESP32 lamp endpoints.
use std::{
    fmt,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};

use dquic::{
    CertificateDer, Dock, NameService, RootCerts,
    qdns::{EndpointAddr, Family, Publish, PublishFuture, Resolve, ResolveFuture, Source},
};
use futures_util::{FutureExt, StreamExt, stream};
use tokio::time::timeout;
use qtls::PemObject;
use http::Method;

type Error = dquic_esp_idf::Error;

#[derive(Debug)]
struct LampTarget(SocketAddr);

impl fmt::Display for LampTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("explicit lamp target")
    }
}

impl Resolve for LampTarget {
    fn lookup<'a>(&'a self, _: &'a str, _: &'a str, _: Option<Family>) -> ResolveFuture<'a> {
        async move { Ok(stream::iter([(Source::System, EndpointAddr::direct(self.0))]).boxed()) }.boxed()
    }
}

impl Publish for LampTarget {
    fn publish<'a>(&'a self, _: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        async { Ok(()) }.boxed()
    }
}

#[cfg(target_os = "macos")]
fn interface_index(local: SocketAddr) -> Result<u32, Error> {
    if let SocketAddr::V6(address) = local
        && address.scope_id() != 0
    {
        return Ok(address.scope_id());
    }
    for interface in nix::ifaddrs::getifaddrs()? {
        let Some(address) = interface.address else {
            continue;
        };
        let matches = match local {
            SocketAddr::V4(local) => address.as_sockaddr_in().is_some_and(|address| address.ip() == *local.ip()),
            SocketAddr::V6(local) => address.as_sockaddr_in6().is_some_and(|address| address.ip() == *local.ip()),
        };
        if matches {
            return Ok(nix::net::if_::if_nametoindex(interface.interface_name.as_str())?);
        }
    }
    Err(format!("no network interface owns {}", local.ip()).into())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Error> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() != 2 || !matches!(args[1].as_str(), "on" | "off" | "lamp-page" | "page" | "scan" | "status" | "configure") {
        return Err("usage: lamp-client DEVICE_IP:PORT on|off|lamp-page|page|scan|status|configure (configure reads JSON on stdin)".into());
    }
    let target: SocketAddr = args[0].parse()?;
    let route = UdpSocket::bind(if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    route.connect(target)?;
    let mut local = route.local_addr()?;
    local.set_port(0);
    drop(route);
    RootCerts::set(CertificateDer::pem_slice_iter(include_bytes!("../../keychain/root-bundle.pem")).collect::<Result<Vec<_>, _>>()?)?;
    NameService::add(Arc::new(LampTarget(target)));
    #[cfg(target_os = "macos")]
    {
        let index = interface_index(local)?;
        Dock::global().with_socket_factory(Arc::new(move |address| dquic::UdpSocket::bind(address, index)));
    }
    let socket = Dock::global().use_socket(local)?;
    let name = if matches!(args[1].as_str(), "on" | "off" | "lamp-page") { "walle.lamp.dhttp.net" } else { "init.device.dhttp.net" };
    let path = match args[1].as_str() { "on" => "/lamp/on", "off" => "/lamp/off", "page" | "lamp-page" => "/", "scan" => "/scan", "status" => "/status", _ => "/configure" };
    let method = if matches!(args[1].as_str(), "on" | "off" | "configure") { Method::POST } else { Method::GET };
    let mut body = Vec::new();
    if args[1] == "configure" {
        use std::io::Read;
        std::io::stdin().take(513).read_to_end(&mut body)?;
        if body.len() > 512 { return Err("credentials exceed 512 bytes".into()); }
    }
    eprintln!("dquic + h3x: {} -> {target}, TLS identity {name}", socket.address());
    let started = Instant::now();
    let mut phase = "QUIC handshake";
    let result = timeout(Duration::from_secs(20), async {
        let mut endpoint = dquic_esp_idf::http3::client_endpoint()?;
        endpoint.set_keylog(std::env::var_os("SSLKEYLOGFILE").is_some());
        let connection = endpoint.connect(format!("{name}:{}", target.port())).await?;
        eprintln!("QUIC handshake complete in {:?}", started.elapsed());
        phase = "HTTP/3 request, response and connection shutdown";
        dquic_esp_idf::http3::fetch(connection, method, path, &body).await
    })
    .await
    .map_err(|_| format!("timed out after {:?} during {phase}", started.elapsed()))??;
    println!("HTTP/3 {}\n{}", result.0, std::str::from_utf8(&result.1)?);
    if !result.0.is_success() {
        return Err("lamp server rejected the request".into());
    }
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn loopback_binding_selects_its_interface() -> Result<(), Error> {
        assert_eq!(interface_index("127.0.0.1:0".parse()?)?, nix::net::if_::if_nametoindex("lo0")?);
        Ok(())
    }
}
