use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use dquic::{Dock, qdns::{Family, Resolve}};
use futures_util::StreamExt;
use tokio::{task::JoinSet, time::{Instant, sleep_until, timeout_at}};

const STUN_HOST: &str = "bootstrap.genmeta.net";
const RETRY: Duration = Duration::from_secs(10);

pub(super) fn start(tasks: &mut JoinSet<()>, dock: &Arc<Dock>, dns: Arc<dyn Resolve>) {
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

async fn bootstrap(dock: &Arc<Dock>, dns: &dyn Resolve, family: Family) -> io::Result<()> {
    let mut records = dns.lookup(STUN_HOST, "20002", Some(family)).await?;
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    while let Some((_, endpoint)) = records.next().await {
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
