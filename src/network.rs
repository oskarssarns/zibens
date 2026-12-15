mod mapping;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use if_addrs::{IfAddr, Interface, get_if_addrs};
use igd_next::{GatewayIpVersion, PortMappingProtocol::TCP, SearchOptions, search_gateway};

use crate::invite::MAX_ENDPOINTS;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Network {
    #[default]
    Automatic,
    Local(String, IpAddr),
    Specific(String, IpAddr),
}

pub fn addresses() -> io::Result<Vec<(String, IpAddr)>> {
    Ok(get_if_addrs()?
        .into_iter()
        .filter(|i| usable(i.ip()))
        .map(|i| (i.name.clone(), i.ip()))
        .collect())
}

fn usable(ip: IpAddr) -> bool {
    valid_endpoint(SocketAddr::new(ip, 1))
}

fn route_to(target: IpAddr) -> io::Result<IpAddr> {
    let source = if target.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let socket = UdpSocket::bind((source, 0))?;
    socket.connect((target, 443))?;
    Ok(socket.local_addr()?.ip())
}

const IPV6_TARGET: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));

fn automatic(route: impl Fn(IpAddr) -> io::Result<IpAddr>) -> io::Result<IpAddr> {
    // Never combine a VPN's IPv4 address with another adapter's public IPv6.
    let v4 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

    let ip = match route(v4) {
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NetworkUnreachable | io::ErrorKind::AddrNotAvailable
            ) =>
        {
            route(IPV6_TARGET)?
        }
        result => result?,
    };
    if !usable(ip) {
        return Err(io::Error::other("Choose a network in Advanced"));
    }
    Ok(ip)
}

fn companion_allowed(primary: &Interface, ip: IpAddr, interfaces: &[Interface]) -> bool {
    let mut matching = interfaces.iter().filter(|i| i.ip() == ip);
    matches!(ip, IpAddr::V6(v) if public_v6(v))
        && matching
            .next()
            .is_some_and(|i| i.name == primary.name && i.index == primary.index)
        && matching.next().is_none()
}

fn selected(name: &str, ip: IpAddr) -> io::Result<Interface> {
    let mut matches = get_if_addrs()?.into_iter().filter(|i| i.ip() == ip);
    if let Some(i) = matches.next()
        && matches.next().is_none()
        && i.name == name
        && usable(ip)
    {
        return Ok(i);
    }
    Err(io::Error::other(
        "Selected network unavailable or ambiguous",
    ))
}

pub(crate) struct Listener {
    sockets: Vec<TcpListener>,
    endpoints: Vec<SocketAddr>,
    local_only: bool,
    pinned: Option<(String, IpAddr)>,
    _lease: Option<GatewayLease>,
}

impl Listener {
    pub(crate) fn bind(
        cancelled: &AtomicBool,
        network: Network,
        port_mapping: bool,
    ) -> io::Result<Self> {
        let local_only = matches!(&network, Network::Local(..));
        let auto = network == Network::Automatic;
        let mut mapping = None;
        let mut pinned = None;
        let ip = match network {
            Network::Automatic => automatic(route_to)?,
            Network::Local(name, ip) => {
                if is_public(ip) {
                    return Err(io::Error::other("Choose a private local address"));
                }
                selected(&name, ip)?;
                pinned = Some((name, ip));
                ip
            }
            Network::Specific(name, ip) => {
                let interface = selected(&name, ip)?;
                if port_mapping && matches!(ip, IpAddr::V4(v4) if v4.is_private()) {
                    mapping = Some(interface);
                }
                pinned = Some((name, ip));
                ip
            }
        };
        let socket = TcpListener::bind((ip, 0))?;
        socket.set_nonblocking(true)?;
        let address = socket.local_addr()?;
        let mut sockets = vec![socket];
        let mut endpoints = vec![address];
        if auto
            && ip.is_ipv4()
            && let Ok(interfaces) = get_if_addrs()
        {
            let mut candidates = interfaces.iter().filter(|i| i.ip() == ip);
            if let (Some(primary), None) = (candidates.next(), candidates.next()) {
                if port_mapping && matches!(ip, IpAddr::V4(v) if v.is_private()) {
                    mapping = Some(primary.clone());
                }
                if let Ok(v6) = route_to(IPV6_TARGET)
                    && companion_allowed(primary, v6, &interfaces)
                    && let Ok(extra) = TcpListener::bind((v6, 0))
                    && extra.set_nonblocking(true).is_ok()
                    && let Ok(endpoint) = extra.local_addr()
                {
                    endpoints.push(endpoint);
                    sockets.push(extra);
                }
            }
        }
        let lease = mapping.and_then(|i| start_mapping(address.port(), i, cancelled));
        if cancelled.load(Ordering::Acquire) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if let Some(mapping) = &lease {
            endpoints.push(mapping.external);
        }
        Ok(Self {
            sockets,
            endpoints,
            local_only,
            pinned,
            _lease: lease,
        })
    }

    pub(crate) fn check_network(&self, peer: IpAddr) -> io::Result<()> {
        if let Some((name, ip)) = &self.pinned {
            let current = selected(name, *ip)?;
            if route_to(peer).ok() != Some(*ip)
                || (self.local_only && !on_local_subnet(peer, &[current]))
            {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
        }
        Ok(())
    }

    pub(crate) fn endpoints(&self) -> &[SocketAddr] {
        &self.endpoints
    }

    pub(crate) fn is_local_only(&self) -> bool {
        self.endpoints
            .iter()
            .all(|candidate| !is_public(candidate.ip()))
    }

    pub(crate) fn accept(&self) -> io::Result<TcpStream> {
        for socket in &self.sockets {
            match socket.accept() {
                Ok((stream, peer)) => {
                    self.check_network(peer.ip())?;
                    stream.set_nonblocking(false)?;
                    stream.set_nodelay(true)?;
                    return Ok(stream);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::ErrorKind::WouldBlock.into())
    }

    pub(crate) fn close_listener(&mut self) {
        self.sockets.clear();
    }
}

pub(crate) fn dial<T>(
    endpoints: &[SocketAddr],
    cancelled: &AtomicBool,
    routed: bool,
    mut authenticate: impl FnMut(TcpStream) -> io::Result<T>,
) -> io::Result<T> {
    let deadline = Instant::now() + Duration::from_secs(24);
    for endpoint in endpoints.iter().take(MAX_ENDPOINTS) {
        if cancelled.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Connection cancelled",
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        if !valid_endpoint(*endpoint) || !reachable_route(endpoint.ip(), routed) {
            continue;
        }
        let Ok(socket) =
            TcpStream::connect_timeout(endpoint, remaining.min(Duration::from_secs(3)))
        else {
            continue;
        };
        socket.set_nodelay(true)?;
        // Different LANs can use the same private addresses. Only a peer that
        // authenticates the invitation ends the search.
        if let Ok(peer) = authenticate(socket) {
            return Ok(peer);
        }
    }
    if cancelled.load(Ordering::Acquire) {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Connection cancelled",
        ))
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "No verified direct connection. Check the link is still open. If a firewall or carrier NAT blocks incoming connections, try a shared VPN.",
        ))
    }
}

pub(crate) fn valid_endpoint(endpoint: SocketAddr) -> bool {
    if endpoint.port() == 0 {
        return false;
    }
    if let SocketAddr::V6(address) = endpoint
        && (address.scope_id() != 0 || address.flowinfo() != 0)
    {
        return false;
    }
    match endpoint.ip() {
        IpAddr::V4(ip) => ip.is_private() || shared_v4(ip) || public_v4(ip),
        IpAddr::V6(ip) => ip.is_unique_local() || public_v6(ip),
    }
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => public_v6(v6),
    }
}

fn shared_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && (64..128).contains(&b)
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a != 0
        && a < 224
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_private()
        && !shared_v4(ip)
        && !ip.is_documentation()
        && !matches!((a, b, c), (192, 0, 0) | (192, 88, 99) | (198, 18..=19, _))
}

fn public_v6(ip: Ipv6Addr) -> bool {
    let [a, b, ..] = ip.segments();
    // Native global unicast. Exclude documentation, tunneling and special
    // protocol ranges rather than treating embedded IPv4 as global IPv6.
    a & 0xe000 == 0x2000
        && a != 0x2002
        && a != 0x3fff
        && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
}

fn reachable_route(ip: IpAddr, routed: bool) -> bool {
    if is_public(ip) {
        return true;
    }
    let Ok(source) = route_to(ip) else {
        return false;
    };
    if !usable(source) || is_public(source) {
        return false;
    }
    routed
        || get_if_addrs().is_ok_and(|interfaces| {
            interfaces
                .iter()
                .any(|i| i.ip() == source && on_local_subnet(ip, std::slice::from_ref(i)))
        })
}

fn on_local_subnet(ip: IpAddr, interfaces: &[Interface]) -> bool {
    interfaces
        .iter()
        .any(|interface| match (&interface.addr, ip) {
            (IfAddr::V4(local), IpAddr::V4(peer)) => {
                let mask = u32::from(local.netmask);
                let remote = u32::from(peer);
                mask != 0
                    && (u32::from(local.ip) & mask) == (remote & mask)
                    && (local.prefixlen >= 31 || (remote & !mask != 0 && remote | mask != u32::MAX))
            }
            (IfAddr::V6(local), IpAddr::V6(peer)) => {
                let mask = u128::from(local.netmask);
                mask != 0 && (u128::from(local.ip) & mask) == (u128::from(peer) & mask)
            }
            _ => false,
        })
}

// Discovery and gateway HTTP calls are synchronous. Limit both the wait on the
// offer and the number of live mapping workers, even if a gateway stops replying.
static MAPPING_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

struct GatewayLease {
    external: SocketAddr,
    stop: mpsc::Sender<()>,
    finished: mpsc::Receiver<()>,
}

impl Drop for GatewayLease {
    fn drop(&mut self) {
        // Runs on the offer worker. Give the gateway time to delete the mapping
        // on ordinary shutdown. Its finite lease covers an unresponsive router.
        let _ = self.stop.send(());
        let _ = self.finished.recv_timeout(Duration::from_millis(750));
    }
}

fn start_mapping(port: u16, interface: Interface, cancelled: &AtomicBool) -> Option<GatewayLease> {
    if cancelled.load(Ordering::Acquire)
        || MAPPING_IN_PROGRESS
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return None;
    }
    let (ready, result) = mpsc::sync_channel(0);
    let (stop, stopped) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    let worker = thread::Builder::new()
        .name("zibens-gateway".into())
        .spawn(move || {
            mapping_worker(port, &interface, ready, stopped);
            MAPPING_IN_PROGRESS.store(false, Ordering::Release);
            let _ = done.send(());
        });
    if worker.is_err() {
        MAPPING_IN_PROGRESS.store(false, Ordering::Release);
        return None;
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cancelled.load(Ordering::Acquire) {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        match result.recv_timeout(remaining.min(Duration::from_millis(100))) {
            Ok(external) => {
                return Some(GatewayLease {
                    external,
                    stop,
                    finished,
                });
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    // Disconnecting both channels prevents a late discovery from publishing
    // the mapping. The worker removes one that was already being created.
    None
}

fn upnp_options(source: IpAddr, router: IpAddr, direct: Option<SocketAddr>) -> SearchOptions {
    let mut options = SearchOptions::default();
    options.expected_gateway = Some(router);
    options.bind_addr = SocketAddr::new(source, 0);
    options.gateway_ip_version = GatewayIpVersion::V4;
    options.timeout = Some(Duration::from_millis(1500));
    options.single_search_timeout = Some(Duration::from_millis(700));
    if let Some(destination) = direct {
        options.broadcast_address = destination;
    }
    options
}

fn mapping_worker(
    port: u16,
    interface: &Interface,
    ready: mpsc::SyncSender<SocketAddr>,
    stopped: mpsc::Receiver<()>,
) {
    use mapping::LIFETIME as LEASE_SECONDS;
    const DESCRIPTION: &str = "Zibens file transfer";
    let source = interface.ip();
    let Some(router) = mapping::gateway(interface) else {
        return;
    };
    let active = || {
        stopped.try_recv() == Err(mpsc::TryRecvError::Empty)
            && route_to(router).ok() == Some(source)
    };
    if !active() || mapping::serve(source, router, port, &ready, &stopped) {
        return;
    }
    let Some(gateway) = [None, Some(SocketAddr::new(router, 1900))]
        .into_iter()
        .take_while(|_| active())
        .find_map(|destination| search_gateway(upnp_options(source, router, destination)).ok())
    else {
        return;
    };
    if gateway.addr.ip() != router || !active() {
        return;
    }
    let local = SocketAddr::new(source, port);
    let Ok(external_ip) = gateway.get_external_ip() else {
        return;
    };
    if !is_public(external_ip) || !active() {
        return;
    }
    let Ok(external_port) = gateway.add_any_port(TCP, local, LEASE_SECONDS, DESCRIPTION) else {
        return;
    };
    let external = SocketAddr::new(external_ip, external_port);
    let lease = Duration::from_secs(u64::from(LEASE_SECONDS));
    let mut expires = Instant::now() + lease;
    if valid_endpoint(external) && ready.send(external).is_ok() {
        let mut delay = lease / 2;
        while stopped.recv_timeout(delay) == Err(mpsc::RecvTimeoutError::Timeout) {
            if Instant::now() >= expires || route_to(router).ok() != Some(source) {
                break;
            }
            if gateway
                .add_port(TCP, external_port, local, LEASE_SECONDS, DESCRIPTION)
                .is_ok()
            {
                expires = Instant::now() + lease;
                delay = lease / 2;
            } else {
                delay = Duration::from_secs(15);
            }
        }
    }
    if Instant::now() < expires && route_to(router).ok() == Some(source) {
        let _ = gateway.remove_port(TCP, external_port);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::invite::Invitation;

    #[test]
    fn only_selected_gateway_can_answer_either_search() {
        let source = IpAddr::from([192, 168, 0, 106]);
        let router = IpAddr::from([192, 168, 0, 1]);
        for target in [None, Some(SocketAddr::new(router, 1900))] {
            let options = upnp_options(source, router, target);
            assert!(options.accepts_source(router));
            assert!(!options.accepts_source(IpAddr::from([192, 168, 0, 2])));
        }
    }

    #[test]
    fn loopback_invalidates_the_entire_invitation() {
        for address in ["127.0.0.1:8080", "127.1.2.3:8080", "[::1]:8080"] {
            let endpoints = vec![
                "192.168.0.1:4321".parse().unwrap(),
                address.parse().unwrap(),
            ];
            assert!(Invitation::new(endpoints, [1; 32]).is_err());
        }
    }

    #[test]
    #[ignore = "reads the default router's UPnP status without requesting a mapping"]
    fn direct_gateway_status() {
        let source = automatic(route_to).unwrap();
        let interface = get_if_addrs()
            .unwrap()
            .into_iter()
            .find(|i| i.ip() == source)
            .unwrap();
        let router = mapping::gateway(&interface).unwrap();
        let gateway = search_gateway(upnp_options(
            source,
            router,
            Some(SocketAddr::new(router, 1900)),
        ))
        .unwrap();
        assert_eq!(gateway.addr.ip(), router);
        assert!(is_public(gateway.get_external_ip().unwrap()));
    }

    #[test]
    fn direct_ssdp_keeps_multicast_host_header() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut options = upnp_options(
            Ipv4Addr::LOCALHOST.into(),
            Ipv4Addr::LOCALHOST.into(),
            Some(socket.local_addr().unwrap()),
        );
        options.timeout = Some(Duration::from_millis(100));
        let worker = thread::spawn(move || search_gateway(options));
        let mut buf = [0; 1024];
        let (n, peer) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
        let request = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(
            request
                .lines()
                .any(|line| line == "Host:239.255.255.250:1900")
        );
        assert!(worker.join().unwrap().is_err());
    }

    #[test]
    #[ignore = "requires a local UPnP gateway and temporarily maps a TCP port"]
    fn automatic_offer_publishes_a_public_mapping() {
        let listener = Listener::bind(&AtomicBool::new(false), Network::Automatic, true).unwrap();
        let lease = listener._lease.as_ref().expect("no temporary mapping");
        assert!(is_public(lease.external.ip()));
        assert!(listener.endpoints().contains(&lease.external));
    }

    #[test]
    fn public_ipv6_must_belong_to_the_same_unambiguous_adapter() {
        let v6 = Interface {
            name: "eth".into(),
            index: Some(1),
            oper_status: if_addrs::IfOperStatus::Up,
            #[cfg(windows)]
            adapter_name: "adapter".into(),
            addr: IfAddr::V6(if_addrs::Ifv6Addr {
                ip: "2606:4700::1".parse().unwrap(),
                prefixlen: 64,
                netmask: "ffff:ffff:ffff:ffff::".parse().unwrap(),
                broadcast: None,
            }),
        };
        let mut primary = v6.clone();
        let candidates = std::slice::from_ref(&v6);
        assert!(companion_allowed(&primary, v6.ip(), candidates));
        assert!(!companion_allowed(
            &primary,
            v6.ip(),
            &[v6.clone(), v6.clone()]
        ));
        primary.name = "vpn".into();
        assert!(!companion_allowed(&primary, v6.ip(), candidates));
    }

    #[test]
    fn invitation_preserves_lan_ipv6_and_mapped_tcp_addresses_in_order() {
        let endpoints = ["192.168.0.106:4321", "[2606:4700::1]:4322", "8.8.8.8:5000"]
            .map(|s| s.parse().unwrap());
        let link = Invitation::new(endpoints.to_vec(), [7; 32])
            .unwrap()
            .encode();
        assert_eq!(Invitation::parse(&link).unwrap().endpoints, endpoints);
    }
}
