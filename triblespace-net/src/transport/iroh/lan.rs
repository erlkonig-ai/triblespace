//! mDNS on every network this host is on.
//!
//! mDNS on its own speaks on one interface, that of the default route. A host
//! that also sits on a virtual LAN, such as ZeroTier, is then not found there,
//! and a laptop away from home has no other route to the machines it left. So
//! this announces and listens on every interface that is up, and starts over
//! when they change.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use futures::stream::BoxStream;
use iroh::Watcher as _;
use iroh::address_lookup::{AddressLookup, EndpointData, Error, Item};
use iroh_base::EndpointId;
use iroh_mdns_address_lookup::MdnsAddressLookup;
use tracing::{debug, warn};

/// The IPv4 addresses to speak mDNS on, in a fixed order: those of the networks
/// the endpoint can be reached on.
///
/// This is where peers are looked for, not a boundary. With no address at all,
/// or none whose socket opens, the mDNS crate falls back to the default route.
fn speaks_on(up: impl IntoIterator<Item = IpAddr>, bound: Option<SocketAddr>) -> Vec<Ipv4Addr> {
    let mut addrs: Vec<Ipv4Addr> = match bound.map(|addr| addr.ip()) {
        Some(addr) if addr.is_loopback() => vec![Ipv4Addr::LOCALHOST],
        Some(IpAddr::V4(addr)) if !addr.is_unspecified() => vec![addr],
        // Every network; an IPv6 address is announced over IPv4 multicast too.
        _ => up
            .into_iter()
            .filter_map(|addr| match addr {
                IpAddr::V4(addr) if !addr.is_loopback() => Some(addr),
                _ => None,
            })
            .collect(),
    };
    addrs.sort_unstable();
    addrs.dedup();
    addrs
}

fn up(state: &netwatch::interfaces::State) -> Vec<IpAddr> {
    state
        .interfaces
        .values()
        .filter(|interface| interface.is_up())
        .flat_map(|interface| interface.addrs().map(|net| net.addr()).collect::<Vec<_>>())
        .collect()
}

#[derive(Debug)]
struct Shared {
    id: EndpointId,
    service: Option<String>,
    mdns: RwLock<Option<MdnsAddressLookup>>,
    /// What the endpoint last published, for an mDNS that starts after it.
    published: RwLock<Option<EndpointData>>,
}

impl Shared {
    /// Replace the running mDNS by one on these addresses.
    fn speak_on(&self, addrs: Vec<Ipv4Addr>) {
        debug!(?addrs, "mDNS interfaces");
        let mut builder = MdnsAddressLookup::builder().multicast_interfaces_v4(addrs);
        if let Some(service) = &self.service {
            builder = builder.service_name(service.clone());
        }
        // Best effort: without it the endpoint keeps its other routes.
        let mdns = builder
            .build(self.id)
            .inspect_err(|error| warn!(%error, "mDNS failed to start; no LAN discovery"))
            .ok();
        let published = self.published.read().expect("published lock");
        if let (Some(mdns), Some(data)) = (&mdns, &*published) {
            mdns.publish(data);
        }
        *self.mdns.write().expect("mdns lock") = mdns;
    }
}

/// LAN discovery for one endpoint. Dropping it stops it.
#[derive(Debug)]
pub(super) struct LanDiscovery {
    shared: Arc<Shared>,
    follow: Option<tokio::task::JoinHandle<()>>,
}

impl LanDiscovery {
    /// `service` names a private mDNS service for a test; `None` is iroh's own.
    pub(super) async fn start(
        id: EndpointId,
        bound: Option<SocketAddr>,
        service: Option<String>,
    ) -> Self {
        let shared = Arc::new(Shared {
            id,
            service,
            mdns: RwLock::default(),
            published: RwLock::default(),
        });
        let monitor = netwatch::netmon::Monitor::new()
            .await
            .inspect_err(
                |error| warn!(%error, "cannot watch interfaces; mDNS will not follow them"),
            )
            .ok();
        let Some(monitor) = monitor else {
            let state = netwatch::interfaces::State::new().await;
            shared.speak_on(speaks_on(up(&state), bound));
            return Self {
                shared,
                follow: None,
            };
        };
        let mut states = monitor.interface_state();
        let mut current = speaks_on(up(&states.get()), bound);
        shared.speak_on(current.clone());
        let follow = tokio::spawn({
            let shared = shared.clone();
            async move {
                let _monitor = monitor;
                while let Ok(state) = states.updated().await {
                    let next = speaks_on(up(&state), bound);
                    if next != current {
                        shared.speak_on(next.clone());
                        current = next;
                    }
                }
            }
        });
        Self {
            shared,
            follow: Some(follow),
        }
    }
}

impl Drop for LanDiscovery {
    fn drop(&mut self) {
        if let Some(follow) = &self.follow {
            follow.abort();
        }
    }
}

impl AddressLookup for LanDiscovery {
    fn publish(&self, data: &EndpointData) {
        *self.shared.published.write().expect("published lock") = Some(data.clone());
        if let Some(mdns) = &*self.shared.mdns.read().expect("mdns lock") {
            mdns.publish(data);
        }
    }

    fn resolve(&self, id: EndpointId) -> Option<BoxStream<'static, Result<Item, Error>>> {
        self.shared
            .mdns
            .read()
            .expect("mdns lock")
            .as_ref()?
            .resolve(id)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use futures::StreamExt as _;
    use iroh_base::{SecretKey, TransportAddr};

    use super::*;

    fn ips(addrs: &[&str]) -> Vec<IpAddr> {
        addrs.iter().map(|addr| addr.parse().unwrap()).collect()
    }

    #[test]
    fn speaks_on_every_ipv4_network_and_not_on_loopback() {
        let up = ips(&[
            "127.0.0.1",
            "192.168.1.5",
            "fe80::1",
            "10.242.0.7",
            "192.168.1.5",
        ]);
        let all = [Ipv4Addr::new(10, 242, 0, 7), Ipv4Addr::new(192, 168, 1, 5)];
        assert_eq!(speaks_on(up.clone(), None), all);
        assert_eq!(speaks_on(up, Some("0.0.0.0:7001".parse().unwrap())), all);
    }

    /// Never empty: to the mDNS crate an empty list means its default, which is
    /// the LAN, also for an endpoint bound to loopback.
    #[test]
    fn a_bound_endpoint_speaks_where_it_can_be_reached() {
        let up = ips(&["192.168.1.5", "10.242.0.7"]);
        let bound = |addr: &str| speaks_on(up.clone(), Some(addr.parse().unwrap()));
        assert_eq!(bound("127.0.0.1:7001"), [Ipv4Addr::LOCALHOST]);
        assert_eq!(bound("[::1]:7001"), [Ipv4Addr::LOCALHOST]);
        assert_eq!(bound("10.242.0.7:0"), [Ipv4Addr::new(10, 242, 0, 7)]);
        assert_eq!(bound("[2001:db8::7]:0"), speaks_on(up.clone(), None));
    }

    async fn finds(finder: &LanDiscovery, id: EndpointId) -> Option<EndpointData> {
        let mut found = finder.resolve(id)?;
        let item = tokio::time::timeout(Duration::from_secs(8), found.next());
        Some(item.await.ok()??.ok()?.endpoint_info().data.clone())
    }

    /// What was published before mDNS moved to other interfaces is still
    /// announced on the new ones.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_is_found_again_after_the_interfaces_change() {
        let loopback = Some("127.0.0.1:0".parse().unwrap());
        let id = |seed: u8| SecretKey::from_bytes(&[seed; 32]).endpoint_id();
        let service = Some(format!("tribles-lan-{}", std::process::id()));
        let here = LanDiscovery::start(id(1), loopback, service.clone()).await;
        let there = LanDiscovery::start(id(2), loopback, service).await;
        let data = EndpointData::from_iter([TransportAddr::Ip("127.0.0.1:4711".parse().unwrap())]);
        there.publish(&data);
        assert_eq!(finds(&here, id(2)).await, Some(data.clone()));

        there.shared.speak_on(vec![Ipv4Addr::LOCALHOST]);
        here.shared.speak_on(vec![Ipv4Addr::LOCALHOST]);
        assert_eq!(finds(&here, id(2)).await, Some(data));
    }
}
