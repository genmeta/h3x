use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use dquic::{Dock, ddns::{Family, Resolve}};
use tokio::{task::JoinSet, time::{Instant, sleep_until, timeout_at}};

const STUN_HOST: &str = "bootstrap.genmeta.net:20002";
const RETRY: Duration = Duration::from_secs(10);

pub(super) fn start(tasks: &mut JoinSet<()>, dock: &Arc<Dock>, dns: Arc<impl Resolve + 'static>) {
    for family in [Family::V4, Family::V6] {
        let dock = dock.clone();
        let dns = dns.clone();
        tasks.spawn(async move {
            loop {
                let next = Instant::now() + RETRY;
                match timeout_at(next, bootstrap(&dock, dns.as_ref(), family)).await {
                    Ok(Ok(())) => return,
                    Ok(Err(error)) => eprintln!("STUN DNS {family}: {error}"),
                    Err(_) => eprintln!("STUN DNS {family}: timed out"),
                }
                sleep_until(next).await;
            }
        });
    }
}

async fn bootstrap(dock: &Arc<Dock>, dns: &impl Resolve, family: Family) -> io::Result<()> {
    let records = dns.resolve(STUN_HOST, Some(family), None).await?;
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for endpoint in records.into_values().flat_map(|hosts| hosts.into_values()).flat_map(|result| result.addresses) {
        match (family, endpoint.addr()) {
            (Family::V4, SocketAddr::V4(addr)) => ipv4.push(addr),
            (Family::V6, SocketAddr::V6(addr)) => ipv6.push(addr),
            _ => {}
        }
    }
    if !ipv4.is_empty() {
        println!("STUN: SystemDNS bootstrap4={ipv4:?}");
        dock.bootstrap4(ipv4);
    } else if !ipv6.is_empty() {
        println!("STUN: SystemDNS bootstrap6={ipv6:?}");
        dock.bootstrap6(ipv6);
    } else {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no matching addresses"));
    }
    Ok(())
}
