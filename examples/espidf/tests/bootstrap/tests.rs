use std::{fmt, sync::atomic::{AtomicUsize, Ordering}, time::Duration};

use dquic::{
    qdns::{EndpointAddr, ResolveFuture, Source},
    qprotocol::{ForwardProtocol, QuicProtocol, StunProtocol, topology::Topology},
};
use futures_util::{FutureExt, StreamExt, stream};
use tokio::time::{Instant, timeout};

use super::*;

#[derive(Debug, Default)]
struct Dns {
    v4: AtomicUsize,
    v6: AtomicUsize,
    stall_v4: bool,
}

impl fmt::Display for Dns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("test DNS") }
}

impl Resolve for Dns {
    fn lookup<'a>(&'a self, host: &'a str, port: &'a str, family: Option<Family>) -> ResolveFuture<'a> {
        assert_eq!((host, port), ("bootstrap.genmeta.net", "20002"));
        async move {
            let answers = match family.unwrap() {
                Family::V4 => {
                    self.v4.fetch_add(1, Ordering::SeqCst);
                    if self.stall_v4 { std::future::pending::<()>().await; }
                    vec!["1.2.3.4:20002", "1.2.3.5:20002"]
                }
                Family::V6 => match self.v6.fetch_add(1, Ordering::SeqCst) {
                    0 => vec![],
                    1 => return Err(std::io::ErrorKind::NotFound.into()),
                    _ => vec!["[2001:db8::1]:20002"],
                },
            };
            Ok(stream::iter(answers.into_iter().map(|address|
                (Source::System, EndpointAddr::direct(address.parse().unwrap()))
            )).boxed())
        }.boxed()
    }
}

fn dock() -> Arc<Dock> {
    Dock::new(Arc::new(Topology::new(
        Arc::new(StunProtocol::new()), Arc::new(ForwardProtocol::new()), Arc::new(QuicProtocol::new()),
    )))
}

#[tokio::test(start_paused = true)]
async fn retry_only_the_missing_family() {
    let dock = dock();
    let stun = dock.topology().stun();
    let dns = Arc::new(Dns::default());
    let mut tasks = JoinSet::new();
    let started = Instant::now();
    start(&mut tasks, &dock, dns.clone());
    tasks.join_next().await.unwrap().unwrap();
    assert_eq!(started.elapsed(), Duration::ZERO);
    tokio::task::yield_now().await;
    assert_eq!(dns.v6.load(Ordering::SeqCst), 1);
    assert_eq!(stun.stun_servers4().len(), 2);
    assert!(stun.stun_servers6().is_empty());
    timeout(Duration::from_secs(21), tasks.join_all()).await.unwrap();
    assert_eq!(started.elapsed(), Duration::from_secs(20));
    assert_eq!(dns.v4.load(Ordering::SeqCst), 1);
    assert_eq!(dns.v6.load(Ordering::SeqCst), 3);
    assert_eq!(stun.stun_servers6()[0].to_string(), "[2001:db8::1]:20002");
}

#[tokio::test(start_paused = true)]
async fn stalled_ipv4_does_not_block_ipv6_or_survive_disconnect() {
    let dock = dock();
    let dns = Arc::new(Dns { stall_v4: true, ..Default::default() });
    dns.v6.store(2, Ordering::SeqCst);
    let mut tasks = JoinSet::new();
    start(&mut tasks, &dock, dns.clone());
    timeout(Duration::from_secs(1), tasks.join_next()).await.unwrap().unwrap().unwrap();
    assert_eq!(dock.topology().stun().stun_servers6().len(), 1);
    tokio::time::sleep(Duration::from_secs(11)).await;
    tasks.shutdown().await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(dns.v4.load(Ordering::SeqCst), 2);
    assert!(dock.topology().stun().stun_servers4().is_empty());
}
