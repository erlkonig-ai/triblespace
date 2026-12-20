//! mDNS on every network this host is on, each told only its own addresses.
//!
//! mDNS on its own speaks on one interface, that of the default route. A host
//! that also sits on a virtual LAN, such as ZeroTier, is then not found there,
//! and a laptop away from home has no other route to the machines it left. So
//! one mDNS runs per network, and they start over when the networks change.
//!
//! Each announcer filters the endpoint's IP list to its own interface.
//! This is best effort. If an interface disappears between our probe and
//! swarm-discovery opening its socket, that crate can send the filtered
//! announcement on the default network.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use futures::stream::{BoxStream, StreamExt as _, select_all};
use iroh::Watcher as _;
use iroh::address_lookup::{AddrFilter, AddressLookup, EndpointData, Error, Item};
use iroh_base::{EndpointId, TransportAddr};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use socket2::{Domain, Protocol, Socket, Type};
use tracing::{debug, warn};

/// A network to speak mDNS on.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Network {
    /// The address whose interface carries it.
    on: Ipv4Addr,
    /// This host's addresses there, the only ones announced.
    addrs: Vec<IpAddr>,
}

/// The networks an endpoint can be reached on, from each interface's addresses.
///
/// One bound to a single address has that one or, while the address cannot be
/// used, none. mDNS here is IPv4, so one bound to a routed IPv6 address has none.
fn networks(
    interfaces: impl IntoIterator<Item = Vec<IpAddr>>,
    bound: Option<SocketAddr>,
) -> Vec<Network> {
    let one = |on: Ipv4Addr, addr: IpAddr| {
        vec![Network {
            on,
            addrs: vec![addr],
        }]
    };
    match bound.map(|addr| addr.ip()) {
        Some(addr) if addr.is_loopback() => one(Ipv4Addr::LOCALHOST, addr),
        Some(IpAddr::V4(on)) if !on.is_unspecified() => one(on, on.into()),
        Some(IpAddr::V6(addr)) if !addr.is_unspecified() => Vec::new(),
        _ => {
            let mut networks: Vec<Network> = interfaces
                .into_iter()
                .filter_map(|mut addrs| {
                    addrs.retain(|addr| !addr.is_loopback());
                    addrs.sort_unstable();
                    let on = addrs.iter().find_map(|addr| match addr {
                        IpAddr::V4(addr) => Some(*addr),
                        IpAddr::V6(_) => None,
                    })?;
                    Some(Network { on, addrs })
                })
                .collect();
            networks.sort_unstable();
            networks
        }
    }
}

/// Whether mDNS can speak on this network, asked by opening its socket.
///
/// The mDNS crate (swarm-discovery 0.6.6) sends on the default route when it
/// cannot open the socket of a named interface, and so would tell that network
/// the addresses meant for this one. The steps here are its own, in its order.
fn opens(network: &Network, port: u16) -> std::io::Result<()> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(all(
        unix,
        not(any(target_os = "illumos", target_os = "solaris", target_os = "cygwin"))
    ))]
    let _ = socket.set_reuse_port(true);
    socket.bind(&SocketAddr::from((network.on, port)).into())?;
    socket.set_multicast_loop_v4(true)?;
    socket.join_multicast_v4(&Ipv4Addr::new(224, 0, 0, 251), &network.on)?;
    socket.set_multicast_if_v4(&network.on)?;
    socket.set_multicast_ttl_v4(16)?;
    socket.set_nonblocking(true)
}

fn usable(state: &netwatch::interfaces::State, bound: Option<SocketAddr>) -> Vec<Network> {
    let up = state
        .interfaces
        .values()
        .filter(|interface| interface.is_up());
    let mut networks = networks(
        up.map(|interface| interface.addrs().map(|net| net.addr()).collect()),
        bound,
    );
    networks.retain(|network| {
        opens(network, 5353)
            .inspect_err(|error| debug!(on = %network.on, %error, "no mDNS on this network"))
            .is_ok()
    });
    networks
}

#[derive(Debug)]
struct Shared {
    id: EndpointId,
    service: Option<String>,
    mdns: RwLock<Vec<MdnsAddressLookup>>,
    /// What the endpoint last published, for an mDNS that starts after it.
    published: RwLock<Option<EndpointData>>,
}

impl Shared {
    /// Replace the running mDNS by one per network.
    fn speak_on(&self, networks: &[Network]) {
        debug!(?networks, "mDNS networks");
        let published = self.published.read().expect("published lock");
        let mdns = networks
            .iter()
            .filter_map(|Network { on, addrs }| {
                let here = addrs.clone();
                let mut builder = MdnsAddressLookup::builder()
                    .multicast_interfaces_v4(vec![*on])
                    .addr_filter(AddrFilter::new(move |addrs| {
                        let on_it = |addr: &&TransportAddr| match addr {
                            TransportAddr::Ip(addr) => here.contains(&addr.ip()),
                            _ => true,
                        };
                        Cow::Owned(addrs.iter().filter(on_it).cloned().collect())
                    }));
                if let Some(service) = &self.service {
                    builder = builder.service_name(service.clone());
                }
                // Best effort: without it the endpoint keeps its other routes.
                let mdns = builder
                    .build(self.id)
                    .inspect_err(|error| warn!(%on, %error, "mDNS failed to start"))
                    .ok()?;
                if let Some(data) = &*published {
                    mdns.publish(data);
                }
                Some(mdns)
            })
            .collect();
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
            shared.speak_on(&usable(&state, bound));
            return Self {
                shared,
                follow: None,
            };
        };
        let mut states = monitor.interface_state();
        let mut current = usable(&states.get(), bound);
        shared.speak_on(&current);
        let follow = tokio::spawn({
            let shared = shared.clone();
            async move {
                let _monitor = monitor;
                while let Ok(state) = states.updated().await {
                    let next = usable(&state, bound);
                    if next != current {
                        shared.speak_on(&next);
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
        for mdns in &*self.shared.mdns.read().expect("mdns lock") {
            mdns.publish(data);
        }
    }

    fn resolve(&self, id: EndpointId) -> Option<BoxStream<'static, Result<Item, Error>>> {
        let mdns = self.shared.mdns.read().expect("mdns lock");
        let found: Vec<_> = mdns.iter().filter_map(|mdns| mdns.resolve(id)).collect();
        (!found.is_empty()).then(|| select_all(found).boxed())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh_base::SecretKey;

    use super::*;

    fn ips(addrs: &[&str]) -> Vec<IpAddr> {
        addrs.iter().map(|addr| addr.parse().unwrap()).collect()
    }

    /// Each interface is a network of its own, told of no other's addresses.
    #[test]
    fn every_ipv4_network_is_told_only_its_own_addresses() {
        let up = || {
            vec![
                ips(&["127.0.0.1", "::1"]),
                ips(&["fe80::1", "192.168.1.5"]),
                ips(&["10.242.0.7"]),
                ips(&["fe80::2"]),
            ]
        };
        let net = |on: &str, addrs: &[&str]| Network {
            on: on.parse().unwrap(),
            addrs: ips(addrs),
        };
        let all = [
            net("10.242.0.7", &["10.242.0.7"]),
            net("192.168.1.5", &["192.168.1.5", "fe80::1"]),
        ];
        assert_eq!(networks(up(), None), all);
        assert_eq!(networks(up(), Some("0.0.0.0:7001".parse().unwrap())), all);
        let bound = |addr: &str| networks(up(), Some(addr.parse().unwrap()));
        assert_eq!(bound("10.242.0.7:0"), [net("10.242.0.7", &["10.242.0.7"])]);
        assert_eq!(bound("[::1]:7001"), [net("127.0.0.1", &["::1"])]);
        assert!(bound("[2001:db8::7]:0").is_empty());
    }

    /// 192.0.2.1 is a documentation address: this host does not have it. A port
    /// somebody holds alone is the other way an address that is here fails.
    #[test]
    fn a_network_whose_socket_does_not_open_is_not_spoken_on() {
        let net = |on: Ipv4Addr| Network {
            on,
            addrs: vec![on.into()],
        };
        assert!(opens(&net(Ipv4Addr::LOCALHOST), 5353).is_ok());
        assert!(opens(&net(Ipv4Addr::new(192, 0, 2, 1)), 5353).is_err());
        let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = held.local_addr().unwrap().port();
        assert!(opens(&net(Ipv4Addr::LOCALHOST), port).is_err());
    }

    async fn finds(finder: &LanDiscovery, id: EndpointId) -> Option<EndpointData> {
        let mut found = finder.resolve(id)?;
        let item = tokio::time::timeout(Duration::from_secs(8), found.next());
        Some(item.await.ok()??.ok()?.endpoint_info().data.clone())
    }

    /// What was published before the networks changed is announced on the new
    /// ones, without the addresses of any other.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_is_found_again_by_its_address_on_this_network_only() {
        let loopback = Some("127.0.0.1:0".parse().unwrap());
        let id = |seed: u8| SecretKey::from_bytes(&[seed; 32]).endpoint_id();
        let service = Some(format!("tribles-lan-{}", std::process::id()));
        let here = LanDiscovery::start(id(1), loopback, service.clone()).await;
        let there = LanDiscovery::start(id(2), loopback, service).await;
        let data = |addrs: &[&str]| {
            EndpointData::from_iter(
                addrs
                    .iter()
                    .map(|addr| TransportAddr::Ip(addr.parse().unwrap())),
            )
        };
        there.publish(&data(&["127.0.0.1:4711", "10.242.0.7:4711"]));
        let local = Some(data(&["127.0.0.1:4711"]));
        assert_eq!(finds(&here, id(2)).await, local);

        let again = networks([], loopback);
        there.shared.speak_on(&again);
        here.shared.speak_on(&again);
        assert_eq!(finds(&here, id(2)).await, local);
    }
}
