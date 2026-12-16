use std::{collections::BTreeMap, io, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6}, sync::Arc};

use bytes::BufMut;
use dquic::{Endpoint, qbase::{net::route::Scopes, varint::{VarInt, WriteVarInt}}, qdns::EndpointAddr};
use socket2::{Domain, Socket, Type};
use tokio::{net::UdpSocket, task::JoinHandle};
use x509_cert::{Certificate, der::Decode, ext::pkix::SubjectKeyIdentifier};

use crate::Error;

const PORT: u16 = 5353;
const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
const SERVICE: &str = "_dhttp.local";
const MAX_PACKET: usize = 1536;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct NetworkBinding {
    pub name: String,
    pub ifindex: u32,
    pub address: SocketAddr,
}

struct Publication {
    name: String,
    sequence: u32,
    scopes: Scopes,
}

struct Session {
    binding: NetworkBinding,
    addresses: Vec<SocketAddr>,
    socket: Arc<UdpSocket>,
    task: JoinHandle<()>,
}

pub struct Mdns {
    publications: Arc<Vec<Publication>>,
    sessions: BTreeMap<(u32, bool), Session>,
}

pub(crate) fn primary_sequence(identity: &Endpoint) -> Result<u32, Error> {
    let certificate = Certificate::from_der(identity.cert_chain().first().ok_or("empty identity certificate")?.as_ref())?;
    let (_, ski) = certificate.tbs_certificate().get_extension::<SubjectKeyIdentifier>()?.ok_or("missing DHTTP key identifier")?;
    let text = std::str::from_utf8(ski.0.as_bytes())?;
    let mut fields = text.split(':');
    let sequence: u32 = fields.next().ok_or("missing DHTTP sequence")?.parse()?;
    if sequence > i32::MAX as u32 || fields.next() != Some("0") {
        return Err("DNS publication requires a primary DHTTP certificate".into());
    }
    Ok(sequence)
}

impl Mdns {
    pub fn new(identities: &[(Arc<Endpoint>, Scopes)]) -> Result<Self, Error> {
        let publications = identities.iter().map(|(identity, scopes)| {
            let sequence = primary_sequence(identity)?;
            Ok(Publication { name: local_name(identity.name()), sequence, scopes: *scopes })
        }).collect::<Result<Vec<_>, Error>>()?;
        Ok(Self { publications: Arc::new(publications), sessions: BTreeMap::new() })
    }

    /// Synchronize one multicast socket per interface and address family.
    /// All live QUIC addresses on that same interface are advertised together.
    pub async fn reconcile(&mut self, bindings: &[NetworkBinding]) -> Result<(), Error> {
        let mut desired: BTreeMap<(u32, bool), NetworkBinding> = BTreeMap::new();
        for binding in bindings.iter().filter(|binding| binding.ifindex != 0 && !binding.address.ip().is_loopback()) {
            let key = (binding.ifindex, binding.address.is_ipv6());
            let selected = desired.entry(key).or_insert_with(|| binding.clone());
            if matches!(binding.address.ip(), IpAddr::V6(ip) if ip.is_unicast_link_local()) {
                *selected = binding.clone();
            }
        }
        let keys = self.sessions.keys().copied().collect::<Vec<_>>();
        for key in keys {
            let session = &self.sessions[&key];
            let addresses = interface_addresses(bindings, key.0);
            if desired.get(&key) == Some(&session.binding) && addresses == session.addresses && !session.task.is_finished() {
                continue;
            }
            let session = self.sessions.remove(&key).unwrap();
            session.task.abort();
            let _ = session.task.await;
            let goodbye = answer(0, &self.publications, &session.addresses, None, 0);
            let _ = session.socket.send_to(&goodbye, multicast(&session.binding)).await;
            println!("MDNS: removed {} {}", session.binding.name, session.binding.address.ip());
        }
        let mut error = None;
        for (key, binding) in desired {
            if self.sessions.contains_key(&key) { continue; }
            match bind(&binding) {
                Ok(socket) => {
                    let socket = Arc::new(socket);
                    let addresses = interface_addresses(bindings, binding.ifindex);
                    let publications = self.publications.clone();
                    let receiver = socket.clone();
                    let records = addresses.clone();
                    let destination = multicast(&binding);
                    let task = tokio::spawn(async move {
                        let mut buffer = [0; MAX_PACKET + 1];
                        loop {
                            let (size, _) = match receiver.recv_from(&mut buffer).await {
                                Ok(packet) => packet,
                                Err(error) => { eprintln!("MDNS: receive failed: {error}"); break; }
                            };
                            if size > MAX_PACKET { continue; }
                            let Some((id, questions)) = questions(&buffer[..size]) else { continue; };
                            let reply = answer(id, &publications, &records, Some(&questions), 300);
                            if reply.len() > 12 && reply.len() <= MAX_PACKET {
                                if let Err(error) = receiver.send_to(&reply, destination).await {
                                    eprintln!("MDNS: send failed: {error}");
                                }
                            }
                        }
                    });
                    let initial = answer(0, &self.publications, &addresses, None, 300);
                    if let Err(failed) = socket.send_to(&initial, destination).await {
                        eprintln!("MDNS: announcement failed: {failed}");
                    }
                    println!("MDNS: registered {} {} records={addresses:?}", binding.name, binding.address.ip());
                    self.sessions.insert(key, Session { binding, addresses, socket, task });
                }
                Err(failed) => { eprintln!("MDNS: bind {} {}: {failed}", binding.name, binding.address.ip()); error = Some(failed); }
            }
        }
        error.map_or(Ok(()), |error| Err(error.into()))
    }
}

impl Drop for Mdns {
    fn drop(&mut self) {
        for session in self.sessions.values() { session.task.abort(); }
    }
}

fn interface_addresses(bindings: &[NetworkBinding], index: u32) -> Vec<SocketAddr> {
    let mut addresses = bindings.iter().filter(|binding| binding.ifindex == index).map(|binding| binding.address).collect::<Vec<_>>();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

fn multicast(binding: &NetworkBinding) -> SocketAddr {
    if binding.address.is_ipv4() { (GROUP_V4, PORT).into() }
    else { SocketAddrV6::new(GROUP_V6, PORT, 0, binding.ifindex).into() }
}

fn bind(binding: &NetworkBinding) -> io::Result<UdpSocket> {
    let socket = Socket::new(if binding.address.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 }, Type::DGRAM, None)?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    #[cfg(not(any(target_os = "espidf", target_os = "windows")))]
    socket.set_reuse_port(true)?;
    #[cfg(target_os = "espidf")]
    {
        use std::os::fd::AsRawFd;
        let name = std::ffi::CString::new(binding.name.as_str())?;
        if unsafe { esp_idf_sys::network::dquic_network_bind_socket(socket.as_raw_fd(), name.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(target_os = "macos")]
    {
        let index = std::num::NonZeroU32::new(binding.ifindex);
        if binding.address.is_ipv4() { socket.bind_device_by_index_v4(index)?; }
        else { socket.bind_device_by_index_v6(index)?; }
    }
    #[cfg(target_os = "linux")]
    socket.bind_device(Some(binding.name.as_bytes()))?;
    match binding.address.ip() {
        IpAddr::V4(ip) => {
            socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, PORT)).into())?;
            socket.set_multicast_loop_v4(true)?;
            socket.set_multicast_ttl_v4(255)?;
            socket.join_multicast_v4(&GROUP_V4, &ip)?;
            socket.set_multicast_if_v4(&ip)?;
        }
        IpAddr::V6(_) => {
            socket.set_only_v6(true)?;
            socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, PORT)).into())?;
            socket.set_multicast_loop_v6(true)?;
            socket.set_multicast_hops_v6(255)?;
            socket.join_multicast_v6(&GROUP_V6, binding.ifindex)?;
            socket.set_multicast_if_v6(binding.ifindex)?;
        }
    }
    UdpSocket::from_std(socket.into())
}

fn local_name(name: &str) -> String {
    name.strip_suffix(".dhttp.net").map(|prefix| format!("{prefix}.{SERVICE}")).unwrap_or_else(|| name.to_owned())
}

/// Read bounded DNS names, including compression. Limit jumps to reject pointer loops.
fn read_name(packet: &[u8], offset: &mut usize) -> Option<String> {
    let mut cursor = *offset;
    let mut jumped = false;
    let mut labels = Vec::new();
    let mut length = 0;
    for _ in 0..128 {
        let size = *packet.get(cursor)?;
        cursor += 1;
        if size & 0xc0 == 0xc0 {
            let next = *packet.get(cursor)?;
            if !jumped { *offset = cursor + 1; jumped = true; }
            cursor = (((size & 0x3f) as usize) << 8) | next as usize;
        } else if size == 0 {
            if !jumped { *offset = cursor; }
            return Some(labels.join("."));
        } else {
            if size > 63 { return None; }
            let end = cursor.checked_add(size as usize)?;
            let label = std::str::from_utf8(packet.get(cursor..end)?).ok()?;
            length += size as usize + 1;
            if length > 254 { return None; }
            labels.push(label.to_ascii_lowercase());
            cursor = end;
        }
    }
    None
}

fn questions(packet: &[u8]) -> Option<(u16, Vec<String>)> {
    if packet.len() < 12 || packet[2] & 0xf8 != 0 { return None; }
    let count = u16::from_be_bytes([packet[4], packet[5]]);
    if count == 0 || count > 16 { return None; }
    let mut offset = 12;
    let mut names = Vec::new();
    for _ in 0..count {
        let name = read_name(packet, &mut offset)?;
        let question = packet.get(offset..offset + 4)?;
        let kind = u16::from_be_bytes([question[0], question[1]]);
        let class = u16::from_be_bytes([question[2], question[3]]) & 0x7fff;
        if matches!(kind, 1 | 12 | 28 | 255 | 266) && matches!(class, 1 | 255) { names.push(name); }
        offset += 4;
    }
    Some((u16::from_be_bytes([packet[0], packet[1]]), names))
}

fn answer(id: u16, publications: &[Publication], addresses: &[SocketAddr], questions: Option<&[String]>, ttl: u32) -> Vec<u8> {
    let mut packet = vec![0; 12];
    packet[..2].copy_from_slice(&id.to_be_bytes());
    packet[2] = 0x80;
    let mut count = 0u16;
    for publication in publications {
        if questions.is_some_and(|questions| !questions.iter().any(|name| name == &publication.name || name == SERVICE)) { continue; }
        for address in addresses {
            let endpoint = EndpointAddr::direct(*address);
            if !endpoint.scope().is_some_and(|scope| publication.scopes.contains(scope)) { continue; }
            put_e_record(&mut packet, &publication.name, publication.sequence, endpoint, ttl);
            count += 1;
        }
    }
    packet[6..8].copy_from_slice(&count.to_be_bytes());
    packet
}

/// Primary DHTTP E record (type 266). A mediated endpoint encodes outer before agent.
pub(crate) fn put_e_record(packet: &mut Vec<u8>, name: &str, sequence: u32, endpoint: EndpointAddr, ttl: u32) {
    for label in name.split('.') { packet.push(label.len() as u8); packet.extend_from_slice(label.as_bytes()); }
    packet.push(0);
    packet.put_u16(266);
    packet.put_u16(1);
    packet.put_u32(ttl);
    let size_offset = packet.len();
    packet.put_u16(0);
    let mut flags = 0x40;
    if endpoint.addr().is_ipv6() { flags |= 0x80; }
    if sequence != 0 { flags |= 0x20; }
    if matches!(endpoint, EndpointAddr::Mediate { .. }) { flags |= 0x10; }
    packet.push(flags);
    if sequence != 0 { packet.put_varint(&VarInt::from(sequence)); }
    put_address(packet, endpoint.addr());
    if let EndpointAddr::Mediate { agent, .. } = endpoint { put_address(packet, agent); }
    let length = (packet.len() - size_offset - 2) as u16;
    packet[size_offset..size_offset + 2].copy_from_slice(&length.to_be_bytes());
}

fn put_address(packet: &mut Vec<u8>, address: SocketAddr) {
    packet.put_u16(address.port());
    match address.ip() {
        IpAddr::V4(ip) => packet.extend_from_slice(&ip.octets()),
        IpAddr::V6(ip) => packet.extend_from_slice(&ip.octets()),
    }
}
