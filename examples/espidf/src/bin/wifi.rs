use std::{
    io,
    collections::BTreeMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    sync::{Arc, OnceLock},
    time::Duration,
};

use dquic::{
    CertificateDer, Dock, Endpoint, PrivateKeyDer, QuicEndpoint, RootCerts, Scope, SystemDNS,
    qdns::{Family, Resolve},
    qprotocol::addr_book::Candidate,
};
use esp_idf_sys::network::{dquic_network_snapshot, dquic_network_start, dquic_network_state, dquic_network_interface};
use dquic_esp_idf::{http3, mdns::{Mdns, NetworkBinding}, provisioning};
use qtls::PemObject;
use tokio::{
    sync::{mpsc, watch},
    time::{MissedTickBehavior, interval, timeout, sleep},
};

type Error = dquic_esp_idf::Error;
static CHANGED: OnceLock<watch::Sender<()>> = OnceLock::new();
const STUN_HOST: &str = "bootstrap.genmeta.net";
const PORT: u16 = 4433;
unsafe extern "C" fn changed() {
    if let Some(notify) = CHANGED.get() {
        notify.send_replace(());
    }
}

fn main() -> Result<(), Error> {
    dquic_esp_idf::initialize_network()?;
    dquic_esp_idf::report_heap("before Wi-Fi");
    unsafe {
        esp_idf_sys::esp!(esp_idf_sys::gpio_set_level(6, 0))?;
        let gpio = esp_idf_sys::gpio_config_t {
            pin_bit_mask: 1 << 6,
            mode: esp_idf_sys::gpio_mode_t_GPIO_MODE_INPUT_OUTPUT,
            ..Default::default()
        };
        esp_idf_sys::esp!(esp_idf_sys::gpio_config(&gpio))?;
    }
    println!("LAMP: GPIO6 initialized off");
    let (notify, events) = watch::channel(());
    CHANGED.set(notify).unwrap();
    unsafe {
        esp_idf_sys::esp!(dquic_network_start(Some(changed)))?;
    }
    dquic_esp_idf::report_heap("Wi-Fi started");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .thread_stack_size(dquic_esp_idf::BLOCKING_TASK_STACK_SIZE)
        .build()?
        .block_on(run(events))
}

fn snapshot() -> Result<dquic_network_state, Error> {
    // The C snapshot contains only booleans, integers and byte arrays.
    let mut state: dquic_network_state = unsafe { std::mem::zeroed() };
    unsafe {
        esp_idf_sys::esp!(dquic_network_snapshot(&mut state))?;
    }
    Ok(state)
}

fn addresses(interface: &dquic_network_interface) -> Vec<SocketAddr> {
    let mut addresses = Vec::new();
    let ipv4 = Ipv4Addr::from(interface.ipv4);
    if !ipv4.is_unspecified() { addresses.push(SocketAddr::new(ipv4.into(), PORT)); }
    for bytes in &interface.ipv6[..interface.ipv6_count as usize] {
        let ip = Ipv6Addr::from(*bytes);
        if !ip.is_unspecified() && !ip.is_multicast() {
            let scope = if ip.is_unicast_link_local() { interface.ifindex } else { 0 };
            addresses.push(SocketAddrV6::new(ip, PORT, 0, scope).into());
        }
    }
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

fn bindings(state: &dquic_network_state) -> Vec<NetworkBinding> {
    let mut bindings = vec![
        NetworkBinding { name: "lo".into(), ifindex: 0, address: ([127, 0, 0, 1], PORT).into() },
        NetworkBinding { name: "lo".into(), ifindex: 0, address: (Ipv6Addr::LOCALHOST, PORT).into() },
    ];
    for interface in [&state.access_point, &state.station] {
        let name = unsafe { std::ffi::CStr::from_ptr(interface.name.as_ptr()) }.to_string_lossy().into_owned();
        for address in addresses(interface) {
            bindings.push(NetworkBinding { name: name.clone(), ifindex: interface.ifindex, address });
        }
    }
    bindings.sort();
    bindings.dedup();
    bindings
}

async fn bootstrap() -> (Vec<std::net::SocketAddrV4>, Vec<SocketAddrV6>) {
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for family in [Family::V4, Family::V6] {
        let lookup = async {
            use futures_util::StreamExt;
            let records = SystemDNS.lookup(STUN_HOST, "20002", Some(family)).await?;
            Ok::<_, std::io::Error>(records.collect::<Vec<_>>().await)
        };
        match timeout(Duration::from_secs(10), lookup).await {
            Ok(Ok(records)) => {
                for (_, endpoint) in records {
                    match endpoint.addr() {
                        SocketAddr::V4(address) => ipv4.push(address),
                        SocketAddr::V6(address) => ipv6.push(address),
                    }
                }
            }
            result => eprintln!("STUN DNS {family:?}: {result:?}"),
        }
    }
    (ipv4, ipv6)
}

async fn run(mut events: watch::Receiver<()>) -> Result<(), Error> {
    RootCerts::set(CertificateDer::pem_slice_iter(include_bytes!("../../keychain/root-bundle.pem")).collect::<Result<Vec<_>, _>>()?)?;
    let init_identity = Endpoint::new(
        "init.device.dhttp.net",
        CertificateDer::pem_slice_iter(include_bytes!("../../keychain/init.device/ssl/fullchain.crt")).collect::<Result<Vec<_>, _>>()?,
        PrivateKeyDer::from_pem_slice(include_bytes!("../../keychain/init.device/ssl/privkey.pem"))?,
        include_bytes!("../../keychain/init.device/ssl/stapling.ocsp").to_vec(),
    )?;
    let lamp_identity = Endpoint::new(
        "walle.lamp.dhttp.net",
        CertificateDer::pem_slice_iter(include_bytes!("../../keychain/walle.lamp/ssl/fullchain.crt")).collect::<Result<Vec<_>, _>>()?,
        PrivateKeyDer::from_pem_slice(include_bytes!("../../keychain/walle.lamp/ssl/privkey.pem"))?,
        include_bytes!("../../keychain/walle.lamp/ssl/stapling.ocsp").to_vec(),
    )?;
    let mut init = QuicEndpoint::from(init_identity.clone());
    http3::configure(&mut init, h3x::Role::Server)?;
    init.listen(Scope::Loopback | Scope::Internal, |(_, _, native)| {
        tokio::spawn(async move {
            if let Err(error) = http3::serve_connection(native, provisioning::respond).await {
                eprintln!("HTTP3 init: {error}");
            }
        });
    })?;
    let mut lamp = QuicEndpoint::from(lamp_identity.clone());
    http3::configure(&mut lamp, h3x::Role::Server)?;
    lamp.listen(Scope::Loopback | Scope::Internal | Scope::External, |(_, _, native)| {
        tokio::spawn(async move {
            if let Err(error) = http3::serve_connection(native, |request| http3::lamp(request, set_lamp)).await {
                eprintln!("HTTP3 lamp: {error}");
            }
        });
    })?;
    let mut mdns = Mdns::new(&[
        (init_identity, Scope::Loopback | Scope::Internal),
        (lamp_identity, Scope::Loopback | Scope::Internal | Scope::External),
    ])?;
    // DoH registration/reporting for walle.lamp.dhttp.net is deferred.
    // init.device.dhttp.net is deliberately never handed to an external publisher.
    let (notify, mut candidates) = mpsc::unbounded_channel();
    dquic::ArcAddrBook::global().attach_puncher(notify);
    tokio::spawn(async move {
        while let Some(candidate) = candidates.recv().await {
            match candidate {
                Candidate::New { link, nat } => println!("STUN: local={} public={} nat={nat:?}", link.src, link.dst),
                Candidate::Invalid { link } => println!("STUN: withdrawn {link:?}"),
            }
        }
    });
    let mut timer = interval(Duration::from_secs(2));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut sockets: BTreeMap<SocketAddr, Arc<dquic::UdpSocket>> = BTreeMap::new();
    let mut previous_station = Vec::new();
    let mut online_task: Option<tokio::task::JoinHandle<()>> = None;
    println!("READY: HTTP/3 init.device.dhttp.net and walle.lamp.dhttp.net on port {PORT}");
    println!("READY: Wi-Fi firmware running; provisioning available without Internet");
    loop {
        tokio::select! { result = events.changed() => { result?; }, _ = timer.tick() => {} }
        let state = snapshot()?;
        let current = bindings(&state);
        let dock = Dock::global();
        sockets.retain(|address, _| {
            if !current.iter().any(|binding| binding.address == *address) {
                dock.recycle(*address, io::ErrorKind::AddrNotAvailable.into());
                println!("NETWORK: removed {address}");
                false
            } else { dock.find_socket(*address).is_some() }
        });
        for binding in &current {
            if sockets.contains_key(&binding.address) { continue; }
            match dock.use_socket(binding.address) {
                Ok(socket) => {
                    println!("NETWORK: registered {} {}", binding.name, socket.address());
                    sockets.insert(binding.address, socket);
                    dquic_esp_idf::report_heap("socket added");
                }
                Err(error) => eprintln!("NETWORK: bind {}: {error}", binding.address),
            }
        }
        let active = current.into_iter().filter(|binding| sockets.contains_key(&binding.address)).collect::<Vec<_>>();
        if let Err(error) = mdns.reconcile(&active).await { eprintln!("MDNS: reconcile: {error}"); }
        let station = addresses(&state.station);
        if station != previous_station {
            if let Some(task) = online_task.take() { task.abort(); }
            dock.bootstrap4(std::iter::empty());
            dock.bootstrap6(std::iter::empty());
            if !station.is_empty() {
                online_task = Some(tokio::spawn(async {
                    loop {
                        let (ipv4, ipv6) = bootstrap().await;
                        Dock::global().bootstrap4(ipv4.iter().copied());
                        Dock::global().bootstrap6(ipv6.iter().copied());
                        println!("STUN: SystemDNS bootstrap4={ipv4:?} bootstrap6={ipv6:?}");
                        if !ipv4.is_empty() || !ipv6.is_empty() { break; }
                        sleep(Duration::from_secs(10)).await;
                    }
                }));
            }
            previous_station = station;
        }
    }
}

fn set_lamp(on: bool) -> Result<bool, Error> {
    unsafe {
        esp_idf_sys::esp!(esp_idf_sys::gpio_set_level(6, u32::from(on)))?;
        Ok(esp_idf_sys::gpio_get_level(6) != 0)
    }
}
