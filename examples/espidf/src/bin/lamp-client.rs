// Native dquic + h3x client for the ESP32 lamp endpoints.
use std::{
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};
#[cfg(target_os = "macos")]
use std::sync::Arc;

use dquic::{CertificateDer, Dock, NameServices, RootCerts, dbasis::EndpointAddr};
use tokio::time::timeout;
use qtls::PemObject;
use http::Method;

type Error = dquic_esp_idf::Error;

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
    #[cfg(target_os = "macos")]
    {
        let index = interface_index(local)?;
        Dock::global().with_socket_factory(Arc::new(move |address| dquic::UdpSocket::bind(address, index)));
    }
    let socket = Dock::global().use_socket(local)?;
    let name = if matches!(args[1].as_str(), "on" | "off" | "lamp-page") { "walle.lamp.dhttp.net" } else { "init.device.dhttp.net" };
    NameServices::global()?.insert(name, std::iter::once(EndpointAddr::direct(target)));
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
        let endpoint = dquic_esp_idf::serve::client_endpoint()?;
        endpoint.set_keylog(std::env::var_os("SSLKEYLOGFILE").is_some());
        let connection = endpoint.connect(name.to_owned()).await?;
        eprintln!("QUIC handshake complete in {:?}", started.elapsed());
        phase = "HTTP/3 request, response and connection shutdown";
        dquic_esp_idf::serve::fetch(connection, method, path, &body).await
    })
    .await
    .map_err(|_| format!("timed out after {:?} during {phase}", started.elapsed()))??;
    println!("HTTP/3 {}\n{}", result.0, std::str::from_utf8(&result.1)?);
    if !result.0.is_success() {
        return Err("lamp server rejected the request".into());
    }
    Ok(())
}
