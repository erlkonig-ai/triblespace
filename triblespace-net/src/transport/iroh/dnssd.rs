//! LAN peers through the operating system's DNS-SD daemon: Bonjour
//! (mDNSResponder, through `dns_sd.h` in libSystem) on macOS, Avahi (over the
//! system D-Bus) on Linux.
//!
//! The daemon owns UDP 5353, so nothing here opens a multicast socket. An
//! endpoint registers one service, `<endpoint id in z-base-32>._erlkonig._udp`,
//! whose SRV record names this host and the endpoint's IPv4 port. No addresses
//! are written into TXT: the daemon answers A records itself, on each
//! interface with that interface's own addresses. Resolution browses for the
//! target instance across all interfaces and resolves each interface separately
//! so multi-homed peers yield every local IPv4 address.
//!
//! Only IPv4 is advertised. iroh binds its IPv4 and IPv6 sockets separately,
//! each on port 0, so the two ports differ, and an SRV record carries one
//! port. Resolution therefore asks only for A records.
//!
//! When no daemon answers, this logs one warning and publishes and resolves
//! nothing; it keeps trying to register in the background, so a daemon that
//! starts or restarts later is picked up.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::stream::{BoxStream, StreamExt as _};
use iroh::address_lookup::{AddressLookup, EndpointData, EndpointInfo, Error, Item};
use iroh_base::EndpointId;
use tokio::sync::watch;
use tracing::{debug, warn};

/// The service type every endpoint registers under.
pub(super) const SERVICE: &str = "_erlkonig._udp";

/// The provenance of the items this lookup yields.
const NAME: &str = "dnssd";

/// How long one resolution keeps yielding, as iroh's mDNS lookup does.
const LOOKUP_DURATION: Duration = Duration::from_secs(10);

/// How long to wait before registering again after the daemon refused or
/// went away.
const RETRY: Duration = Duration::from_secs(30);

/// Address lookup through the OS DNS-SD daemon.
#[derive(Debug)]
pub(super) struct OsDnsSd {
    id: EndpointId,
    service: String,
    /// Whether the endpoint has an IPv4 address to be found at; read by the
    /// advertiser task, which registers while it is true.
    advertise: watch::Sender<bool>,
    advertiser: Option<tokio::task::JoinHandle<()>>,
    warned: Arc<AtomicBool>,
}

impl OsDnsSd {
    /// A lookup for the endpoint `id` bound on `sockets`.
    ///
    /// The endpoint is registered only if it has an IPv4 socket on the
    /// unspecified address: the daemon announces every interface's addresses,
    /// and only such a socket answers on all of them. Resolving works either way.
    pub(super) fn start(id: EndpointId, sockets: &[SocketAddr]) -> Self {
        Self::with_service(id, sockets, SERVICE)
    }

    pub(super) fn with_service(id: EndpointId, sockets: &[SocketAddr], service: &str) -> Self {
        let warned = Arc::new(AtomicBool::new(false));
        let (advertise, wanted) = watch::channel(false);
        let port = sockets.iter().find_map(|socket| match socket {
            SocketAddr::V4(v4) if v4.ip().is_unspecified() => Some(v4.port()),
            _ => None,
        });
        let advertiser = match port {
            Some(port) => Some(tokio::spawn(platform::advertise(
                service.to_owned(),
                id.to_z32(),
                port,
                wanted,
                warned.clone(),
            ))),
            None => {
                debug!(?sockets, "dnssd: no IPv4 wildcard socket; not advertising");
                None
            }
        };
        Self {
            id,
            service: service.to_owned(),
            advertise,
            advertiser,
            warned,
        }
    }
}

impl Drop for OsDnsSd {
    fn drop(&mut self) {
        if let Some(advertiser) = &self.advertiser {
            advertiser.abort();
        }
    }
}

impl AddressLookup for OsDnsSd {
    /// Registers while the endpoint publishes an IPv4 address. The addresses
    /// themselves are not used: the daemon announces its own.
    fn publish(&self, data: &EndpointData) {
        self.advertise
            .send_replace(data.ip_addrs().any(SocketAddr::is_ipv4));
    }

    fn resolve(&self, id: EndpointId) -> Option<BoxStream<'static, Result<Item, Error>>> {
        if id == self.id {
            return None;
        }
        let found = platform::resolve(self.service.clone(), id.to_z32(), self.warned.clone());
        Some(
            found
                .take_until(tokio::time::sleep(LOOKUP_DURATION))
                .map(move |addrs| {
                    debug!(%id, ?addrs, "dnssd: yielding addresses");
                    let data = EndpointData::from(addrs);
                    Ok(Item::new(EndpointInfo::from_parts(id, data), NAME, None))
                })
                .boxed(),
        )
    }
}

/// The first time the daemon cannot be reached, say so; after that, quietly.
fn unavailable(warned: &AtomicBool, what: &str, error: impl std::fmt::Display) {
    if warned.swap(true, Ordering::Relaxed) {
        debug!(%error, "dnssd: {what}");
    } else {
        warn!(%error, "dnssd: {what}; LAN peers are not found through the OS DNS-SD daemon");
    }
}

#[cfg(target_os = "macos")]
mod platform {
    //! Bonjour through `dns_sd.h`. Every reply arrives on a socket to
    //! mDNSResponder; the tokio reactor watches it and
    //! `DNSServiceProcessResult` runs the callbacks.

    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::{CStr, CString, c_char, c_void};
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::os::fd::{AsRawFd, RawFd};
    use std::ptr::null;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use futures::stream::{self, BoxStream, StreamExt as _};
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;
    use tokio::sync::watch;
    use tracing::{debug, info, warn};

    use super::{RETRY, unavailable};

    #[repr(C)]
    struct Opaque {
        _private: [u8; 0],
    }
    type DNSServiceRef = *mut Opaque;

    const NO_ERROR: i32 = 0;
    const SERVICE_NOT_RUNNING: i32 = -65563;
    const NAME_CONFLICT: i32 = -65548;
    const FLAGS_ADD: u32 = 0x2;
    const FLAGS_NO_AUTO_RENAME: u32 = 0x8;
    const FLAGS_SHARE_CONNECTION: u32 = 0x4000;
    const PROTOCOL_IPV4: u32 = 0x1;
    const ANY_INTERFACE: u32 = 0;

    type RegisterReply = extern "C" fn(
        DNSServiceRef,
        u32,
        i32,
        *const c_char,
        *const c_char,
        *const c_char,
        *mut c_void,
    );
    type BrowseReply = extern "C" fn(
        DNSServiceRef,
        u32,
        u32,
        i32,
        *const c_char,
        *const c_char,
        *const c_char,
        *mut c_void,
    );
    type ResolveReply = extern "C" fn(
        DNSServiceRef,
        u32,
        u32,
        i32,
        *const c_char,
        *const c_char,
        u16,
        u16,
        *const u8,
        *mut c_void,
    );
    type AddrInfoReply = extern "C" fn(
        DNSServiceRef,
        u32,
        u32,
        i32,
        *const c_char,
        *const libc::sockaddr,
        u32,
        *mut c_void,
    );

    // In libSystem (libsystem_dnssd), linked into every macOS binary.
    unsafe extern "C" {
        fn DNSServiceCreateConnection(sd: *mut DNSServiceRef) -> i32;
        fn DNSServiceRegister(
            sd: *mut DNSServiceRef,
            flags: u32,
            interface: u32,
            name: *const c_char,
            regtype: *const c_char,
            domain: *const c_char,
            host: *const c_char,
            port_be: u16,
            txt_len: u16,
            txt: *const c_void,
            reply: RegisterReply,
            context: *mut c_void,
        ) -> i32;
        fn DNSServiceBrowse(
            sd: *mut DNSServiceRef,
            flags: u32,
            interface: u32,
            regtype: *const c_char,
            domain: *const c_char,
            reply: BrowseReply,
            context: *mut c_void,
        ) -> i32;
        fn DNSServiceResolve(
            sd: *mut DNSServiceRef,
            flags: u32,
            interface: u32,
            name: *const c_char,
            regtype: *const c_char,
            domain: *const c_char,
            reply: ResolveReply,
            context: *mut c_void,
        ) -> i32;
        fn DNSServiceGetAddrInfo(
            sd: *mut DNSServiceRef,
            flags: u32,
            interface: u32,
            protocol: u32,
            hostname: *const c_char,
            reply: AddrInfoReply,
            context: *mut c_void,
        ) -> i32;
        fn DNSServiceRefSockFD(sd: DNSServiceRef) -> i32;
        fn DNSServiceProcessResult(sd: DNSServiceRef) -> i32;
        fn DNSServiceRefDeallocate(sd: DNSServiceRef);
    }

    /// An owned top-level `DNSServiceRef`. Deallocating it closes its socket
    /// and ends every operation on it.
    struct Ref(DNSServiceRef);

    // A `DNSServiceRef` is not tied to a thread; this one is only ever used
    // through `&mut Daemon`, so from one thread at a time.
    unsafe impl Send for Ref {}

    impl Drop for Ref {
        fn drop(&mut self) {
            unsafe { DNSServiceRefDeallocate(self.0) }
        }
    }

    struct Fd(RawFd);

    impl AsRawFd for Fd {
        fn as_raw_fd(&self) -> RawFd {
            self.0
        }
    }

    /// Heap-allocated callback state owned through a raw pointer rather than
    /// `Box<C>`, so moving `Daemon<C>` or holding `&mut Daemon<C>` across
    /// `DNSServiceProcessResult` never asserts `Box`'s `noalias` uniqueness
    /// over a pointer live inside `libsystem_dnssd`.
    struct Context<C>(*mut C);

    // Owned exclusively by `Daemon<C>` and only accessed under `&mut Daemon<C>`
    // (either directly between calls or synchronously inside a C callback).
    unsafe impl<C: Send> Send for Context<C> {}

    impl<C> Context<C> {
        fn new(value: C) -> Self {
            Self(Box::into_raw(Box::new(value)))
        }

        fn as_void(&self) -> *mut c_void {
            self.0.cast()
        }
    }

    impl<C> Drop for Context<C> {
        fn drop(&mut self) {
            unsafe {
                drop(Box::from_raw(self.0));
            }
        }
    }

    /// One connection to mDNSResponder and the state its callbacks write to.
    ///
    /// Fields drop in order: the reactor lets go of the socket before the
    /// `Ref` closes it, and the context outlives every callback.
    struct Daemon<C> {
        fd: AsyncFd<Fd>,
        main: Ref,
        context: Context<C>,
    }

    impl<C> Daemon<C> {
        /// Open a connection with `start`, which is given the out-pointer
        /// for the `DNSServiceRef` and the callback context.
        fn connect(
            context: C,
            start: impl FnOnce(*mut DNSServiceRef, *mut c_void) -> i32,
        ) -> Result<Self, i32> {
            let context = Context::new(context);
            let mut sd: DNSServiceRef = std::ptr::null_mut();
            let err = start(&mut sd, context.as_void());
            if err != NO_ERROR {
                return Err(err);
            }
            let main = Ref(sd);
            let fd = unsafe { DNSServiceRefSockFD(main.0) };
            // Deprecated from tokio 1.54 for want of I/O safety; production is
            // on 1.53, which lacks the replacement. Sound here: `main` keeps
            // the descriptor open until after `fd` is dropped.
            #[allow(deprecated)]
            let fd = AsyncFd::with_interest(Fd(fd), Interest::READABLE).map_err(|error| {
                debug!(%error, "dnssd: cannot watch the mDNSResponder socket");
                SERVICE_NOT_RUNNING
            })?;
            Ok(Self { fd, main, context })
        }

        /// Borrow the callback state between `process` calls (no C callback
        /// can run while the caller holds `&self`).
        fn context(&self) -> &C {
            unsafe { &*self.context.0 }
        }

        /// Mutably borrow the callback state between `process` calls (no C
        /// callback can run while the caller holds `&mut self`).
        fn context_mut(&mut self) -> &mut C {
            unsafe { &mut *self.context.0 }
        }

        /// Start another operation on this connection: `op` gets a copy of
        /// the main ref to share and the callback context.
        fn share(&mut self, op: impl FnOnce(*mut DNSServiceRef, *mut c_void) -> i32) -> i32 {
            let mut sd = self.main.0;
            op(&mut sd, self.context.as_void())
        }

        /// Wait for replies and run their callbacks. A non-zero result means
        /// the connection is gone (for one, mDNSResponder restarted).
        async fn process(&mut self) -> i32 {
            let mut ready = match self.fd.readable().await {
                Ok(ready) => ready,
                Err(_) => return SERVICE_NOT_RUNNING,
            };
            // `DNSServiceProcessResult` reads one reply and blocks when there
            // is none, so read exactly as many as are waiting.
            loop {
                let err = unsafe { DNSServiceProcessResult(self.main.0) };
                if err != NO_ERROR {
                    return err;
                }
                let mut poll = libc::pollfd {
                    fd: self.fd.get_ref().0,
                    events: libc::POLLIN,
                    revents: 0,
                };
                if unsafe { libc::poll(&mut poll, 1, 0) } <= 0 {
                    break;
                }
            }
            ready.clear_ready();
            NO_ERROR
        }
    }

    /// The outcome of a registration, as its callback reports it.
    #[derive(Default)]
    struct Registered(Option<i32>);

    extern "C" fn registered(
        _: DNSServiceRef,
        _flags: u32,
        err: i32,
        _name: *const c_char,
        _regtype: *const c_char,
        _domain: *const c_char,
        context: *mut c_void,
    ) {
        let registered = unsafe { &mut *(context as *mut Registered) };
        registered.0 = Some(err);
    }

    fn register(service: &str, name: &str, port: u16) -> Result<Daemon<Registered>, i32> {
        let (service, name) = (cstring(service), cstring(name));
        Daemon::connect(Registered::default(), |sd, context| unsafe {
            DNSServiceRegister(
                sd,
                FLAGS_NO_AUTO_RENAME,
                ANY_INTERFACE,
                name.as_ptr(),
                service.as_ptr(),
                null(),
                null(),
                port.to_be(),
                0,
                null(),
                registered,
                context,
            )
        })
    }

    /// Keep the service registered while `wanted` holds.
    pub(super) async fn advertise(
        service: String,
        name: String,
        port: u16,
        mut wanted: watch::Receiver<bool>,
        warned: Arc<AtomicBool>,
    ) {
        loop {
            if wanted.wait_for(|wanted| *wanted).await.is_err() {
                return;
            }
            match register(&service, &name, port) {
                Err(err) => unavailable(&warned, "cannot register with mDNSResponder", err),
                Ok(mut daemon) => loop {
                    tokio::select! {
                        unwanted = wanted.wait_for(|wanted| !*wanted) => {
                            if unwanted.is_err() {
                                return;
                            }
                            debug!(%name, "dnssd: no IPv4 address to publish; deregistered");
                            break;
                        }
                        err = daemon.process() => {
                            if err != NO_ERROR {
                                unavailable(&warned, "lost mDNSResponder", err);
                                break;
                            }
                            match daemon.context_mut().0.take() {
                                Some(NO_ERROR) => info!(%name, %service, port, "dnssd: registered"),
                                Some(NAME_CONFLICT) => {
                                    warn!(%name, %service, "dnssd: another host registered this endpoint id");
                                    break;
                                }
                                Some(err) => {
                                    warn!(%name, %service, err, "dnssd: registration failed");
                                    break;
                                }
                                None => {}
                            }
                        }
                    }
                },
            }
            // Wait before registering again; a change of wish starts at once.
            let _ = tokio::time::timeout(RETRY, wanted.changed()).await;
        }
    }

    /// What browsing and resolving one instance across interfaces has found:
    /// which interfaces advertise it, where each resolves, and the IPv4
    /// socket addresses learned across all of them.
    struct Found {
        target: String,
        seen_interfaces: BTreeSet<u32>,
        pending_resolves: Vec<(u32, CString, CString, CString)>,
        ports: BTreeMap<u32, u16>,
        fallback_port: Option<u16>,
        /// Each (host, interface) the instance was found on; the first
        /// `asked` of them are being looked up.
        hosts: Vec<(CString, u32)>,
        asked: usize,
        addrs: BTreeSet<SocketAddr>,
    }

    impl Found {
        fn new(target: String) -> Self {
            Self {
                target,
                seen_interfaces: BTreeSet::new(),
                pending_resolves: Vec::new(),
                ports: BTreeMap::new(),
                fallback_port: None,
                hosts: Vec::new(),
                asked: 0,
                addrs: BTreeSet::new(),
            }
        }
    }

    extern "C" fn browsed(
        _: DNSServiceRef,
        flags: u32,
        interface: u32,
        err: i32,
        name: *const c_char,
        regtype: *const c_char,
        domain: *const c_char,
        context: *mut c_void,
    ) {
        if err != NO_ERROR
            || flags & FLAGS_ADD == 0
            || name.is_null()
            || regtype.is_null()
            || domain.is_null()
        {
            return;
        }
        let found = unsafe { &mut *(context as *mut Found) };
        let name_cstr = unsafe { CStr::from_ptr(name) };
        if name_cstr
            .to_str()
            .is_ok_and(|s| s.eq_ignore_ascii_case(&found.target))
            && found.seen_interfaces.insert(interface)
        {
            found.pending_resolves.push((
                interface,
                name_cstr.to_owned(),
                unsafe { CStr::from_ptr(regtype) }.to_owned(),
                unsafe { CStr::from_ptr(domain) }.to_owned(),
            ));
        }
    }

    extern "C" fn resolved(
        _: DNSServiceRef,
        _flags: u32,
        interface: u32,
        err: i32,
        _fullname: *const c_char,
        host: *const c_char,
        port_be: u16,
        _txt_len: u16,
        _txt: *const u8,
        context: *mut c_void,
    ) {
        if err != NO_ERROR || host.is_null() {
            return;
        }
        let found = unsafe { &mut *(context as *mut Found) };
        let port = u16::from_be(port_be);
        found.ports.insert(interface, port);
        found.fallback_port = Some(port);
        let host = (unsafe { CStr::from_ptr(host) }.to_owned(), interface);
        if !found.hosts.contains(&host) {
            found.hosts.push(host);
        }
    }

    extern "C" fn address(
        _: DNSServiceRef,
        flags: u32,
        interface: u32,
        err: i32,
        _host: *const c_char,
        addr: *const libc::sockaddr,
        _ttl: u32,
        context: *mut c_void,
    ) {
        if err != NO_ERROR || addr.is_null() {
            return;
        }
        if i32::from(unsafe { (*addr).sa_family }) != libc::AF_INET {
            return;
        }
        let found = unsafe { &mut *(context as *mut Found) };
        let Some(port) = found.ports.get(&interface).copied().or(found.fallback_port) else {
            return;
        };
        let v4 = unsafe { &*(addr as *const libc::sockaddr_in) };
        let ip = Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr));
        let sock = SocketAddr::V4(SocketAddrV4::new(ip, port));
        if flags & FLAGS_ADD != 0 {
            found.addrs.insert(sock);
        } else {
            found.addrs.remove(&sock);
        }
    }

    impl Daemon<Found> {
        /// Start a per-interface `DNSServiceResolve` for each interface newly
        /// reported by `DNSServiceBrowse`.
        fn ask_resolves(&mut self) {
            let pending = std::mem::take(&mut self.context_mut().pending_resolves);
            for (interface, name, regtype, domain) in pending {
                debug!(
                    ?name,
                    interface, "dnssd: Bonjour resolving instance on interface"
                );
                let err = self.share(|sd, context| unsafe {
                    DNSServiceResolve(
                        sd,
                        FLAGS_SHARE_CONNECTION,
                        interface,
                        name.as_ptr(),
                        regtype.as_ptr(),
                        domain.as_ptr(),
                        resolved,
                        context,
                    )
                });
                if err != NO_ERROR {
                    debug!(?name, interface, err, "dnssd: cannot resolve on interface");
                }
            }
        }

        /// Look up the addresses of hosts the instance was newly found on.
        fn ask_hosts(&mut self) {
            while let Some((host, interface)) = {
                let found = self.context_mut();
                if found.asked < found.hosts.len() {
                    let pair = found.hosts[found.asked].clone();
                    found.asked += 1;
                    Some(pair)
                } else {
                    None
                }
            } {
                let err = self.share(|sd, context| unsafe {
                    DNSServiceGetAddrInfo(
                        sd,
                        FLAGS_SHARE_CONNECTION,
                        interface,
                        PROTOCOL_IPV4,
                        host.as_ptr(),
                        address,
                        context,
                    )
                });
                if err != NO_ERROR {
                    debug!(?host, interface, err, "dnssd: cannot look up host");
                }
            }
        }
    }

    /// Every growing set of addresses `name` is found at across interfaces,
    /// until dropped.
    pub(super) fn resolve(
        service: String,
        name: String,
        warned: Arc<AtomicBool>,
    ) -> BoxStream<'static, BTreeSet<SocketAddr>> {
        let started = Daemon::connect(Found::new(name), |sd, _| unsafe {
            DNSServiceCreateConnection(sd)
        })
        .and_then(|mut daemon| {
            let (service, domain) = (cstring(&service), cstring("local."));
            let err = daemon.share(|sd, context| unsafe {
                DNSServiceBrowse(
                    sd,
                    FLAGS_SHARE_CONNECTION,
                    ANY_INTERFACE,
                    service.as_ptr(),
                    domain.as_ptr(),
                    browsed,
                    context,
                )
            });
            if err == NO_ERROR {
                Ok(daemon)
            } else {
                Err(err)
            }
        });
        let daemon = match started {
            Ok(daemon) => daemon,
            Err(err) => {
                unavailable(&warned, "cannot browse through mDNSResponder", err);
                return stream::empty().boxed();
            }
        };
        stream::unfold(
            (daemon, BTreeSet::new()),
            |(mut daemon, mut sent)| async move {
                loop {
                    let err = daemon.process().await;
                    if err != NO_ERROR {
                        debug!(err, "dnssd: resolution ended");
                        return None;
                    }
                    daemon.ask_resolves();
                    daemon.ask_hosts();
                    let found = daemon.context().addrs.clone();
                    if !found.is_empty() && found != sent {
                        sent = found.clone();
                        return Some((found, (daemon, sent)));
                    }
                }
            },
        )
        .boxed()
    }

    /// Names here are z-base-32 and service types are constants, so they
    /// have no interior NUL.
    fn cstring(s: &str) -> CString {
        CString::new(s).expect("no NUL in a DNS-SD name")
    }
}

#[cfg(target_os = "linux")]
mod platform {
    //! Avahi over the system D-Bus.

    use std::collections::BTreeSet;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use futures::stream::{self, BoxStream, StreamExt as _};
    use tokio::sync::watch;
    use tracing::{debug, info, warn};
    use zbus::message::Type as MessageType;
    use zbus::zvariant::OwnedObjectPath;
    use zbus::{Connection, MatchRule, Message, MessageStream};

    use super::{RETRY, unavailable};

    const AVAHI: &str = "org.freedesktop.Avahi";
    const SERVER: &str = "org.freedesktop.Avahi.Server";
    const ENTRY_GROUP: &str = "org.freedesktop.Avahi.EntryGroup";
    const SERVICE_BROWSER: &str = "org.freedesktop.Avahi.ServiceBrowser";
    const SERVICE_RESOLVER: &str = "org.freedesktop.Avahi.ServiceResolver";
    const IF_UNSPEC: i32 = -1;
    const PROTO_UNSPEC: i32 = -1;
    const PROTO_INET: i32 = 0;
    // AvahiEntryGroupState
    const GROUP_ESTABLISHED: i32 = 2;
    const GROUP_COLLISION: i32 = 3;
    const GROUP_FAILURE: i32 = 4;

    /// The signals of `interface` from `sender`, subscribed before anything
    /// can send them.
    async fn signals(
        conn: &Connection,
        sender: &'static str,
        interface: &'static str,
        arg0: Option<&'static str>,
    ) -> zbus::Result<MessageStream> {
        let mut rule = MatchRule::builder()
            .msg_type(MessageType::Signal)
            .sender(sender)?
            .interface(interface)?;
        if let Some(arg0) = arg0 {
            rule = rule.arg(0, arg0)?;
        }
        MessageStream::for_match_rule(rule.build(), conn, Some(256)).await
    }

    /// Signals sent from `path` only.
    fn from(
        signals: MessageStream,
        path: OwnedObjectPath,
    ) -> BoxStream<'static, zbus::Result<Message>> {
        signals
            .filter(move |msg| {
                std::future::ready(msg.as_ref().is_ok_and(|msg| {
                    msg.header()
                        .path()
                        .is_some_and(|p| p.as_str() == path.as_str())
                }))
            })
            .boxed()
    }

    /// A registered service: the connection that owns its entry group (its
    /// end frees the group), and the signals that say what becomes of it.
    struct Registration {
        _conn: Connection,
        states: BoxStream<'static, zbus::Result<Message>>,
        avahi_owner: MessageStream,
    }

    async fn register(service: &str, name: &str, port: u16) -> zbus::Result<Registration> {
        let conn = Connection::system().await?;
        let avahi_owner = signals(
            &conn,
            "org.freedesktop.DBus",
            "org.freedesktop.DBus",
            Some(AVAHI),
        )
        .await?;
        let states = signals(&conn, AVAHI, ENTRY_GROUP, None).await?;
        let group: OwnedObjectPath = conn
            .call_method(Some(AVAHI), "/", Some(SERVER), "EntryGroupNew", &())
            .await?
            .body()
            .deserialize()?;
        let txt: Vec<Vec<u8>> = Vec::new();
        conn.call_method(
            Some(AVAHI),
            &group,
            Some(ENTRY_GROUP),
            "AddService",
            &(
                IF_UNSPEC,
                PROTO_UNSPEC,
                0u32,
                name,
                service,
                "",
                "",
                port,
                txt,
            ),
        )
        .await?;
        conn.call_method(Some(AVAHI), &group, Some(ENTRY_GROUP), "Commit", &())
            .await?;
        debug!(%name, %service, port, group = %group.as_str(), "dnssd: Avahi entry group committed");
        Ok(Registration {
            _conn: conn,
            states: from(states, group),
            avahi_owner,
        })
    }

    /// Keep the service registered while `wanted` holds.
    pub(super) async fn advertise(
        service: String,
        name: String,
        port: u16,
        mut wanted: watch::Receiver<bool>,
        warned: Arc<AtomicBool>,
    ) {
        loop {
            if wanted.wait_for(|wanted| *wanted).await.is_err() {
                return;
            }
            match register(&service, &name, port).await {
                Err(error) => unavailable(&warned, "cannot register with Avahi", error),
                Ok(mut registration) => loop {
                    tokio::select! {
                        unwanted = wanted.wait_for(|wanted| !*wanted) => {
                            if unwanted.is_err() {
                                return;
                            }
                            debug!(%name, "dnssd: no IPv4 address to publish; deregistered");
                            break;
                        }
                        _ = registration.avahi_owner.next() => {
                            // Avahi stopped or restarted: its registrations are gone.
                            unavailable(&warned, "Avahi went away", "its bus name changed owner");
                            break;
                        }
                        state = registration.states.next() => {
                            let Some(Ok(msg)) = state else {
                                unavailable(&warned, "lost the system bus", "signal stream ended");
                                break;
                            };
                            match msg.body().deserialize::<(i32, String)>() {
                                Ok((GROUP_ESTABLISHED, _)) => {
                                    info!(%name, %service, port, "dnssd: registered");
                                }
                                Ok((GROUP_COLLISION, _)) => {
                                    warn!(%name, %service, "dnssd: another host registered this endpoint id");
                                    break;
                                }
                                Ok((GROUP_FAILURE, error)) => {
                                    warn!(%name, %service, %error, "dnssd: registration failed");
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                },
            }
            // Wait before registering again; a change of wish starts at once.
            let _ = tokio::time::timeout(RETRY, wanted.changed()).await;
        }
    }

    /// Browse `service` over IPv4 mDNS across all interfaces, with both
    /// browser and resolver signals subscribed first so none is missed. The
    /// connection's end frees the browser and every per-interface resolver.
    async fn browser(
        service: &str,
    ) -> zbus::Result<(
        Connection,
        BoxStream<'static, zbus::Result<Message>>,
        MessageStream,
    )> {
        let conn = Connection::system().await?;
        let browser_signals = signals(&conn, AVAHI, SERVICE_BROWSER, None).await?;
        let resolver_signals = signals(&conn, AVAHI, SERVICE_RESOLVER, None).await?;
        let path: OwnedObjectPath = conn
            .call_method(
                Some(AVAHI),
                "/",
                Some(SERVER),
                "ServiceBrowserNew",
                // Asked over IPv4 mDNS: Avahi publishes no A records over IPv6
                // (publish-a-on-ipv6=no by default), and a resolver that hears
                // the SRV over IPv6 first waits there for them until it times out.
                &(IF_UNSPEC, PROTO_INET, service, "local", 0u32),
            )
            .await?
            .body()
            .deserialize()?;
        debug!(%service, browser = %path.as_str(), "dnssd: Avahi browsing");
        Ok((conn, from(browser_signals, path), resolver_signals))
    }

    /// The fields of `ServiceBrowser.ItemNew`: interface, protocol, name,
    /// type, domain, flags.
    type ItemNew = (i32, i32, String, String, String, u32);

    /// The fields of `ServiceResolver.Found`: interface, protocol, name,
    /// type, domain, host, address protocol, address, port, txt, flags.
    type Found = (
        i32,
        i32,
        String,
        String,
        String,
        String,
        i32,
        String,
        u16,
        Vec<Vec<u8>>,
        u32,
    );

    struct ResolveState {
        conn: Connection,
        browser: BoxStream<'static, zbus::Result<Message>>,
        resolvers: MessageStream,
        target: String,
        seen_interfaces: BTreeSet<i32>,
        resolver_paths: BTreeSet<String>,
        addrs: BTreeSet<SocketAddr>,
        browser_done: bool,
    }

    /// Every growing set of addresses `name` is found at across interfaces,
    /// until dropped or Avahi gives up.
    pub(super) fn resolve(
        service: String,
        name: String,
        warned: Arc<AtomicBool>,
    ) -> BoxStream<'static, BTreeSet<SocketAddr>> {
        stream::once(async move {
            browser(&service)
                .await
                .map_err(|error| unavailable(&warned, "cannot browse through Avahi", error))
                .ok()
                .map(|(conn, browser, resolvers)| ResolveState {
                    conn,
                    browser,
                    resolvers,
                    target: name,
                    seen_interfaces: BTreeSet::new(),
                    resolver_paths: BTreeSet::new(),
                    addrs: BTreeSet::new(),
                    browser_done: false,
                })
        })
        .filter_map(std::future::ready)
        .flat_map(|state| {
            stream::unfold(state, |mut state| async move {
                loop {
                    if state.browser_done && state.resolver_paths.is_empty() {
                        return None;
                    }
                    tokio::select! {
                        msg = state.browser.next(), if !state.browser_done => {
                            let Some(Ok(msg)) = msg else {
                                state.browser_done = true;
                                continue;
                            };
                            match msg.header().member().map(|member| member.as_str()) {
                                Some("ItemNew") => {
                                    let item = match msg.body().deserialize::<ItemNew>() {
                                        Ok(item) => item,
                                        Err(error) => {
                                            debug!(%error, "dnssd: unreadable Avahi ItemNew signal");
                                            continue;
                                        }
                                    };
                                    let (interface, _proto, item_name, item_type, domain, _flags) = item;
                                    if !item_name.eq_ignore_ascii_case(&state.target)
                                        || !state.seen_interfaces.insert(interface)
                                    {
                                        continue;
                                    }
                                    match state.conn.call_method(
                                        Some(AVAHI),
                                        "/",
                                        Some(SERVER),
                                        "ServiceResolverNew",
                                        &(
                                            interface,
                                            PROTO_INET,
                                            item_name.as_str(),
                                            item_type.as_str(),
                                            domain.as_str(),
                                            PROTO_INET,
                                            0u32,
                                        ),
                                    ).await {
                                        Ok(reply) => match reply.body().deserialize::<OwnedObjectPath>() {
                                            Ok(path) => {
                                                debug!(
                                                    name = %item_name,
                                                    interface,
                                                    resolver = %path.as_str(),
                                                    "dnssd: Avahi resolving on interface"
                                                );
                                                state.resolver_paths.insert(path.as_str().to_owned());
                                            }
                                            Err(error) => {
                                                debug!(%error, interface, "dnssd: unreadable Avahi resolver path");
                                            }
                                        },
                                        Err(error) => {
                                            debug!(%error, interface, "dnssd: Avahi per-interface resolve failed");
                                        }
                                    }
                                }
                                Some("Failure") => {
                                    let error = msg.body().deserialize::<String>().unwrap_or_default();
                                    debug!(%error, "dnssd: Avahi browser ended");
                                    state.browser_done = true;
                                }
                                _ => {}
                            }
                        }
                        msg = state.resolvers.next() => {
                            let Some(Ok(msg)) = msg else {
                                return None;
                            };
                            let Some(path) = msg.header().path().map(|p| p.as_str().to_owned()) else {
                                continue;
                            };
                            if !state.resolver_paths.contains(&path) {
                                continue;
                            }
                            debug!(signal = ?msg.header().member(), %path, "dnssd: Avahi resolver signal");
                            match msg.header().member().map(|member| member.as_str()) {
                                Some("Found") => {
                                    let found = match msg.body().deserialize::<Found>() {
                                        Ok(found) => found,
                                        Err(error) => {
                                            debug!(%error, "dnssd: unreadable Avahi Found signal");
                                            continue;
                                        }
                                    };
                                    let (Ok(ip), port) = (found.7.parse::<Ipv4Addr>(), found.8) else {
                                        continue;
                                    };
                                    debug!(interface = found.0, %ip, port, "dnssd: Avahi resolved address");
                                    if state.addrs.insert(SocketAddr::V4(SocketAddrV4::new(ip, port))) {
                                        let found = state.addrs.clone();
                                        return Some((found, state));
                                    }
                                }
                                Some("Failure") => {
                                    let error = msg.body().deserialize::<String>().unwrap_or_default();
                                    debug!(%error, %path, "dnssd: Avahi per-interface resolution ended");
                                    state.resolver_paths.remove(&path);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            })
        })
        .boxed()
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod platform {
    //! No DNS-SD daemon is spoken to on this platform.

    use std::collections::BTreeSet;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use futures::stream::{self, BoxStream, StreamExt as _};
    use tokio::sync::watch;

    pub(super) async fn advertise(
        _service: String,
        _name: String,
        _port: u16,
        _wanted: watch::Receiver<bool>,
        warned: Arc<AtomicBool>,
    ) {
        super::unavailable(&warned, "no DNS-SD daemon on this platform", "unsupported");
    }

    pub(super) fn resolve(
        _service: String,
        _name: String,
        _warned: Arc<AtomicBool>,
    ) -> BoxStream<'static, BTreeSet<SocketAddr>> {
        stream::empty().boxed()
    }
}

#[cfg(test)]
mod tests {
    use iroh_base::{SecretKey, TransportAddr};

    use super::*;

    /// A service type of its own, so a test never answers for a real node.
    const TEST_SERVICE: &str = "_erlkonigtest._udp";

    fn random_id() -> EndpointId {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        SecretKey::from_bytes(&seed).endpoint_id()
    }

    fn wildcard(port: u16) -> Vec<SocketAddr> {
        vec![SocketAddr::from(([0, 0, 0, 0], port))]
    }

    /// One endpoint registers with the real daemon, the other resolves it by
    /// id alone: every address found is IPv4, at the registered port.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_endpoint_is_resolved_by_id_through_the_os_daemon() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("triblespace_net::transport::iroh::dnssd=debug")
            .with_test_writer()
            .try_init();
        let (there_id, here_id) = (random_id(), random_id());
        let port = 40_000 + (std::process::id() % 20_000) as u16;
        let there = OsDnsSd::with_service(there_id, &wildcard(port), TEST_SERVICE);
        let here = OsDnsSd::with_service(here_id, &wildcard(port + 1), TEST_SERVICE);
        there.publish(&EndpointData::from_iter([TransportAddr::Ip(
            "192.0.2.1:1".parse().unwrap(),
        )]));
        // The registration is asynchronous; resolve until it is answered.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let item = loop {
            let mut found = here.resolve(there_id).expect("resolves other ids");
            if let Some(item) = found.next().await {
                break item.expect("items are not errors");
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "not resolved through the daemon within 30 s"
            );
        };
        assert_eq!(item.endpoint_id(), there_id);
        assert_eq!(item.provenance(), NAME);
        let addrs: Vec<_> = item.endpoint_info().data.ip_addrs().copied().collect();
        assert!(!addrs.is_empty());
        assert!(
            addrs
                .iter()
                .all(|addr| addr.is_ipv4() && addr.port() == port),
            "{addrs:?}"
        );
        // The published address is not what is announced: the daemon's are.
        assert!(!addrs.contains(&"192.0.2.1:1".parse().unwrap()));
        assert!(here.resolve(here_id).is_none());
    }

    /// Without an IPv4 wildcard socket there is nothing to register.
    #[tokio::test]
    async fn a_loopback_bound_endpoint_is_not_advertised() {
        let id = random_id();
        let lookup = OsDnsSd::with_service(id, &["127.0.0.1:7000".parse().unwrap()], TEST_SERVICE);
        assert!(lookup.advertiser.is_none());
        let both = OsDnsSd::with_service(
            id,
            &[
                "[::]:7001".parse().unwrap(),
                "0.0.0.0:7002".parse().unwrap(),
            ],
            TEST_SERVICE,
        );
        assert!(both.advertiser.is_some());
    }
}
