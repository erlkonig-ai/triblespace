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
use std::time::Duration;

use futures::stream::{BoxStream, StreamExt as _, select_all};
use iroh::Watcher as _;
use iroh::address_lookup::{AddrFilter, AddressLookup, EndpointData, Error, Item};
use iroh_base::{EndpointId, TransportAddr};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use socket2::{Domain, Protocol, Socket, Type};
use tracing::{debug, info, warn};

/// Retry cadence while one or more candidate networks failed `opens()` or
/// `MdnsAddressLookup::build()`. Stops once every candidate has a live listener.
const RETRY_INTERVAL: Duration = Duration::from_secs(5);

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
        Some(IpAddr::V4(on)) if !on.is_unspecified() => {
            if interfaces
                .into_iter()
                .flatten()
                .any(|addr| addr == IpAddr::V4(on))
            {
                one(on, on.into())
            } else {
                Vec::new()
            }
        }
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
            networks.dedup();
            networks
        }
    }
}

/// Bind a short-lived `SO_REUSEADDR + SO_REUSEPORT` IPv4 wildcard socket on
/// `port` while opening per-interface mDNS sockets on macOS.
///
/// XNU's `SO_REUSEPORT` anti-hijacking check rejects a specific-IP
/// `bind(iface_ip, 5353)` when another UID (`_mdnsresponder`) holds `*.5353`,
/// unless the current UID already holds a `0.0.0.0:5353` socket. Both
/// [`opens`] and `swarm-discovery 0.6.6`'s `Sockets::new` bind the specific
/// interface socket before `0.0.0.0:5353`, so without this anchor the first
/// listener on macOS fails with `EADDRINUSE` (`os error 48`). Holding it
/// across [`opens`] and [`MdnsAddressLookup::build`] lets both succeed;
/// dropping it once `reconcile` returns leaves `MdnsAddressLookup`'s own
/// `0.0.0.0:5353` socket active.
#[cfg(target_os = "macos")]
fn wildcard_reuse_anchor(port: u16) -> Result<Socket, (&'static str, std::io::Error)> {
    let socket =
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| ("socket", e))?;
    socket
        .set_reuse_address(true)
        .map_err(|e| ("set_reuse_address", e))?;
    socket
        .set_reuse_port(true)
        .map_err(|e| ("set_reuse_port", e))?;
    socket
        .bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())
        .map_err(|e| ("bind", e))?;
    Ok(socket)
}

/// Whether mDNS can speak on this network, asked by opening its socket.
///
/// The mDNS crate (swarm-discovery 0.6.6) sends on the default route when it
/// cannot open the socket of a named interface, and so would tell that network
/// the addresses meant for this one. The steps here are its own, in its order.
fn opens(network: &Network, port: u16) -> Result<(), (&'static str, std::io::Error)> {
    let socket =
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| ("socket", e))?;
    socket
        .set_reuse_address(true)
        .map_err(|e| ("set_reuse_address", e))?;
    #[cfg(all(
        unix,
        not(any(target_os = "illumos", target_os = "solaris", target_os = "cygwin"))
    ))]
    let _ = socket.set_reuse_port(true);
    socket
        .bind(&SocketAddr::from((network.on, port)).into())
        .map_err(|e| ("bind", e))?;
    socket
        .set_multicast_loop_v4(true)
        .map_err(|e| ("set_multicast_loop_v4", e))?;
    socket
        .join_multicast_v4(&Ipv4Addr::new(224, 0, 0, 251), &network.on)
        .map_err(|e| ("join_multicast_v4", e))?;
    socket
        .set_multicast_if_v4(&network.on)
        .map_err(|e| ("set_multicast_if_v4", e))?;
    socket
        .set_multicast_ttl_v4(16)
        .map_err(|e| ("set_multicast_ttl_v4", e))?;
    socket
        .set_nonblocking(true)
        .map_err(|e| ("set_nonblocking", e))
}

fn candidates(state: &netwatch::interfaces::State, bound: Option<SocketAddr>) -> Vec<Network> {
    let up = state
        .interfaces
        .values()
        .filter(|interface| interface.is_up());
    networks(
        up.map(|interface| interface.addrs().map(|net| net.addr()).collect()),
        bound,
    )
}

/// Reconcile `active` (actually-built listeners) against `candidates`.
///
/// Listeners whose `Network` left `candidates` are dropped. Listeners already
/// present in `active` are kept untouched. Missing candidates are built via
/// `build`; each newly built listener receives `on_built`. Returns whether
/// every candidate in `candidates` now has a live listener.
fn reconcile_entries<L>(
    active: &mut Vec<(Network, L)>,
    candidates: &[Network],
    warned: &mut Vec<(Ipv4Addr, String)>,
    mut build: impl FnMut(&Network) -> Result<L, String>,
    mut on_built: impl FnMut(&L),
) -> bool {
    active.retain(|(net, _)| candidates.contains(net));
    warned.retain(|(on, _)| candidates.iter().any(|net| net.on == *on));
    for net in candidates {
        if active.iter().any(|(existing, _)| existing == net) {
            continue;
        }
        match build(net) {
            Ok(listener) => {
                if let Some(pos) = warned.iter().position(|(on, _)| *on == net.on) {
                    warned.remove(pos);
                    info!(on = %net.on, "mDNS listener recovered on network");
                }
                on_built(&listener);
                active.push((net.clone(), listener));
            }
            Err(reason) => {
                match warned.iter_mut().find(|(on, _)| *on == net.on) {
                    Some((_, prev)) if *prev == reason => {
                        debug!(on = %net.on, error = %reason, "mDNS still unavailable on network");
                    }
                    Some((_, prev)) => {
                        *prev = reason.clone();
                        warn!(on = %net.on, error = %reason, "mDNS unavailable on network; will retry");
                    }
                    None => {
                        warn!(on = %net.on, error = %reason, "mDNS unavailable on network; will retry");
                        warned.push((net.on, reason));
                    }
                }
            }
        }
    }
    active.sort_by(|(a, _), (b, _)| a.cmp(b));
    active.len() == candidates.len()
}

#[derive(Debug, Default)]
struct LogState {
    /// Last warning logged per network IPv4 address to avoid retry log spam.
    warned: Vec<(Ipv4Addr, String)>,
    /// Last `(candidates, active)` IPv4 summary logged at `info`, so startup
    /// (including `[]`) and any change are visible without retry log spam.
    last_summary: Option<(Vec<Ipv4Addr>, Vec<Ipv4Addr>)>,
}

#[derive(Debug)]
struct Shared {
    id: EndpointId,
    service: Option<String>,
    /// UDP port probed by `opens()`; always `5353` in production, configurable
    /// in tests to exercise real retry timers on an isolated ephemeral port.
    probe_port: u16,
    /// Listeners that actually built, paired with the exact `Network` they serve.
    active: RwLock<Vec<(Network, MdnsAddressLookup)>>,
    /// Deduplication state for `info`/`warn` logs emitted by `reconcile`.
    log_state: RwLock<LogState>,
    /// What the endpoint last published, for an mDNS that starts after it.
    published: RwLock<Option<EndpointData>>,
}

impl Shared {
    /// Reconcile live mDNS listeners against `candidates`, keeping already-built
    /// listeners intact and retrying any missing candidate. Returns `true` when
    /// every candidate network has an active listener.
    fn reconcile(&self, candidates: &[Network]) -> bool {
        debug!(?candidates, "mDNS candidate networks");
        let published = self.published.read().expect("published lock");
        let mut active = self.active.write().expect("mdns lock");
        let mut log_state = self.log_state.write().expect("log_state lock");
        let id = self.id;
        let service = self.service.as_deref();
        let probe_port = self.probe_port;
        #[cfg(target_os = "macos")]
        let _wildcard_anchor = if candidates
            .iter()
            .any(|net| !active.iter().any(|(existing, _)| existing == net))
        {
            match wildcard_reuse_anchor(5353) {
                Ok(socket) => Some(socket),
                Err((op, error)) => {
                    warn!(op, %error, "mDNS wildcard reuse anchor unavailable on 0.0.0.0:5353");
                    None
                }
            }
        } else {
            None
        };
        let all_active = reconcile_entries(
            &mut active,
            candidates,
            &mut log_state.warned,
            |net| {
                opens(net, probe_port)
                    .map_err(|(op, error)| format!("mDNS socket {op} failed: {error}"))?;
                let here = net.addrs.clone();
                let mut builder = MdnsAddressLookup::builder()
                    .multicast_interfaces_v4(vec![net.on])
                    .addr_filter(AddrFilter::new(move |addrs| {
                        let on_it = |addr: &&TransportAddr| match addr {
                            TransportAddr::Ip(addr) => here.contains(&addr.ip()),
                            _ => true,
                        };
                        Cow::Owned(addrs.iter().filter(on_it).cloned().collect())
                    }));
                if let Some(service) = service {
                    builder = builder.service_name(service.to_owned());
                }
                builder
                    .build(id)
                    .map_err(|error| format!("mDNS failed to start: {error:#}"))
            },
            |mdns| {
                if let Some(data) = &*published {
                    mdns.publish(data);
                }
            },
        );
        let summary = (
            candidates.iter().map(|net| net.on).collect::<Vec<_>>(),
            active.iter().map(|(net, _)| net.on).collect::<Vec<_>>(),
        );
        if log_state.last_summary.as_ref() != Some(&summary) {
            info!(active = ?summary.1, candidates = ?summary.0, "mDNS listeners");
            log_state.last_summary = Some(summary);
        }
        all_active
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
        Self::start_with(id, bound, service, RETRY_INTERVAL, 5353).await
    }

    async fn start_with(
        id: EndpointId,
        bound: Option<SocketAddr>,
        service: Option<String>,
        retry_interval: Duration,
        probe_port: u16,
    ) -> Self {
        let shared = Arc::new(Shared {
            id,
            service,
            probe_port,
            active: RwLock::default(),
            log_state: RwLock::default(),
            published: RwLock::default(),
        });
        let monitor = netwatch::netmon::Monitor::new()
            .await
            .inspect_err(
                |error| warn!(%error, "cannot watch interfaces; mDNS will not follow changes"),
            )
            .ok();
        let Some(monitor) = monitor else {
            let state = netwatch::interfaces::State::new().await;
            let mut all_active = shared.reconcile(&candidates(&state, bound));
            let follow = (!all_active).then(|| {
                let shared = shared.clone();
                tokio::spawn(async move {
                    while !all_active {
                        tokio::time::sleep(retry_interval).await;
                        let state = netwatch::interfaces::State::new().await;
                        all_active = shared.reconcile(&candidates(&state, bound));
                    }
                })
            });
            return Self { shared, follow };
        };
        let mut states = monitor.interface_state();
        let mut last_state = states.get();
        let mut all_active = shared.reconcile(&candidates(&last_state, bound));
        let follow = tokio::spawn({
            let shared = shared.clone();
            async move {
                let _monitor = monitor;
                loop {
                    if all_active {
                        match states.updated().await {
                            Ok(state) => {
                                last_state = state;
                                all_active = shared.reconcile(&candidates(&last_state, bound));
                            }
                            Err(_) => break,
                        }
                    } else {
                        tokio::select! {
                            updated = states.updated() => match updated {
                                Ok(state) => {
                                    last_state = state;
                                    all_active = shared.reconcile(&candidates(&last_state, bound));
                                }
                                Err(_) => break,
                            },
                            _ = tokio::time::sleep(retry_interval) => {
                                all_active = shared.reconcile(&candidates(&last_state, bound));
                            }
                        }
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
        for (_, mdns) in &*self.shared.active.read().expect("mdns lock") {
            mdns.publish(data);
        }
    }

    fn resolve(&self, id: EndpointId) -> Option<BoxStream<'static, Result<Item, Error>>> {
        let active = self.shared.active.read().expect("mdns lock");
        let found: Vec<_> = active
            .iter()
            .filter_map(|(_, mdns)| mdns.resolve(id))
            .collect();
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
        let mut dup = up();
        dup.push(ips(&["10.242.0.7"]));
        assert_eq!(networks(dup, None), all);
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
        // Drop and rebuild listeners to verify prior published EndpointData
        // is republished onto newly constructed listeners.
        assert!(there.shared.reconcile(&[]));
        assert!(here.shared.reconcile(&[]));
        assert!(there.shared.reconcile(&again));
        assert!(here.shared.reconcile(&again));
        assert_eq!(finds(&here, id(2)).await, local);
    }

    /// Two interfaces, one fails build once after opens succeeds, same snapshot
    /// twice: the healthy listener stays intact without rebuilding, and the
    /// failed one is retried on the next pass and receives the published data.
    #[test]
    fn two_interfaces_one_fails_build_once_retains_healthy_and_retries_missing_on_same_snapshot() {
        let net = |on: &str| Network {
            on: on.parse().unwrap(),
            addrs: ips(&[on]),
        };
        let a = net("10.242.0.7");
        let b = net("192.168.1.5");
        let snapshot = vec![a.clone(), b.clone()];
        let mut active: Vec<(Network, usize)> = Vec::new();
        let mut warned = Vec::new();
        let mut a_calls = 0usize;
        let mut b_calls = 0usize;
        let mut next_id = 1usize;
        let mut published_to = Vec::new();

        let first = reconcile_entries(
            &mut active,
            &snapshot,
            &mut warned,
            |n| {
                if *n == a {
                    a_calls += 1;
                    let id = next_id;
                    next_id += 1;
                    Ok(id)
                } else {
                    b_calls += 1;
                    Err("transient build failure".to_owned())
                }
            },
            |id| published_to.push(*id),
        );
        assert!(!first, "missing candidate B must keep retry active");
        assert_eq!(active, vec![(a.clone(), 1)]);
        assert_eq!((a_calls, b_calls), (1, 1));
        assert_eq!(published_to, vec![1]);
        assert_eq!(warned.len(), 1);

        // Same snapshot again: A is NOT rebuilt, B is retried and succeeds.
        let second = reconcile_entries(
            &mut active,
            &snapshot,
            &mut warned,
            |n| {
                if *n == a {
                    a_calls += 1;
                    Ok(999)
                } else {
                    b_calls += 1;
                    let id = next_id;
                    next_id += 1;
                    Ok(id)
                }
            },
            |id| published_to.push(*id),
        );
        assert!(second, "all candidates now have live listeners");
        assert_eq!(active, vec![(a.clone(), 1), (b.clone(), 2)]);
        assert_eq!((a_calls, b_calls), (1, 2));
        assert_eq!(published_to, vec![1, 2]);
        assert!(warned.is_empty());

        // Dropping B removes only B and keeps A intact.
        let third = reconcile_entries(
            &mut active,
            std::slice::from_ref(&a),
            &mut warned,
            |_| unreachable!("surviving listener A must not be rebuilt"),
            |_| unreachable!("no new listener built"),
        );
        assert!(third);
        assert_eq!(active, vec![(a, 1)]);
    }

    /// A transient `opens()` failure (port held exclusively) retries and
    /// recovers cleanly on the same snapshot once the port is released.
    #[test]
    fn retry_recovers_after_transient_opens_failure_on_held_port() {
        let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = held.local_addr().unwrap().port();
        let net = Network {
            on: Ipv4Addr::LOCALHOST,
            addrs: vec![Ipv4Addr::LOCALHOST.into()],
        };
        let mut active: Vec<(Network, u8)> = Vec::new();
        let mut warned = Vec::new();

        let first = reconcile_entries(
            &mut active,
            std::slice::from_ref(&net),
            &mut warned,
            |n| {
                opens(n, port)
                    .map(|()| 1)
                    .map_err(|(op, e)| format!("{op}: {e}"))
            },
            |_| {},
        );
        assert!(!first);
        assert!(active.is_empty());
        assert_eq!(warned.len(), 1);
        assert!(warned[0].1.starts_with("bind:"), "got {}", warned[0].1);

        drop(held);
        let second = reconcile_entries(
            &mut active,
            std::slice::from_ref(&net),
            &mut warned,
            |n| {
                opens(n, port)
                    .map(|()| 2)
                    .map_err(|(op, e)| format!("{op}: {e}"))
            },
            |_| {},
        );
        assert!(second);
        assert_eq!(active, vec![(net, 2)]);
        assert!(warned.is_empty());
    }

    /// Explicit non-loopback bind follows interface presence: present -> absent
    /// -> present drops the dead listener and builds a fresh one on return,
    /// while explicit loopback keeps its synthetic candidate even on `[]`.
    #[test]
    fn explicit_non_loopback_bind_drops_when_absent_and_rebuilds_on_return() {
        let bound = Some("10.242.0.7:0".parse().unwrap());
        let present = networks(vec![ips(&["10.242.0.7"])], bound);
        let absent = networks(Vec::<Vec<IpAddr>>::new(), bound);
        assert_eq!(present.len(), 1);
        assert!(absent.is_empty());
        assert_eq!(
            networks(Vec::<Vec<IpAddr>>::new(), Some("127.0.0.1:0".parse().unwrap())).len(),
            1
        );

        let mut active: Vec<(Network, usize)> = Vec::new();
        let mut warned = Vec::new();
        let mut next_id = 1usize;
        let mut build = |_: &Network| {
            let id = next_id;
            next_id += 1;
            Ok(id)
        };
        assert!(reconcile_entries(&mut active, &present, &mut warned, &mut build, |_| {}));
        assert_eq!(active, vec![(present[0].clone(), 1)]);
        assert!(reconcile_entries(&mut active, &absent, &mut warned, &mut build, |_| {}));
        assert!(active.is_empty());
        assert!(reconcile_entries(&mut active, &present, &mut warned, &mut build, |_| {}));
        assert_eq!(active, vec![(present[0].clone(), 2)]);
    }

    /// Live async timer recovery on `LanDiscovery`: when startup `opens()` fails
    /// on an exclusively held port, `follow`'s retry timer recovers automatically
    /// after the port is released without calling `reconcile` or changing interfaces,
    /// republishing the previously published `EndpointData` over real loopback mDNS.
    #[tokio::test(flavor = "multi_thread")]
    async fn follow_timer_recovers_and_republishes_without_interface_change() {
        let loopback = Some("127.0.0.1:0".parse().unwrap());
        let id = |seed: u8| SecretKey::from_bytes(&[seed; 32]).endpoint_id();
        let service = Some(format!("tribles-lan-retry-{}", std::process::id()));
        let here = LanDiscovery::start(id(11), loopback, service.clone()).await;

        let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let blocked_port = held.local_addr().unwrap().port();
        let there = LanDiscovery::start_with(
            id(12),
            loopback,
            service,
            Duration::from_millis(50),
            blocked_port,
        )
        .await;
        assert!(
            there.shared.active.read().unwrap().is_empty(),
            "startup must fail opens() while ephemeral probe port is exclusively held"
        );

        let local = EndpointData::from_iter([TransportAddr::Ip("127.0.0.1:4722".parse().unwrap())]);
        there.publish(&local);
        assert!(
            there.shared.active.read().unwrap().is_empty(),
            "publish before recovery must retain data without building listeners"
        );

        // Release the blocked port without touching interfaces or calling reconcile.
        drop(held);
        assert_eq!(finds(&here, id(12)).await, Some(local));
        assert_eq!(there.shared.active.read().unwrap().len(), 1);
    }
}
