//! TCP mappings on the local gateway (RFC 6887 MAP and RFC 6886).
use super::{Interface, on_local_subnet, public_v4, route_to};
use ring::rand::{SecureRandom, SystemRandom};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::time::Duration;

const LIFETIME: u32 = 600;

#[cfg(target_os = "linux")]
fn linux_gateway(routes: &str, name: &str) -> Option<Ipv4Addr> {
    routes
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != name || fields.next()? != "00000000" {
                return None;
            }
            let ip = u32::from_str_radix(fields.next()?, 16).ok()?;
            let flags = u32::from_str_radix(fields.next()?, 16).ok()?;
            let metric = fields.nth(2)?.parse::<u32>().ok()?;
            (flags & 3 == 3 && fields.next()? == "00000000")
                .then_some((metric, Ipv4Addr::from(ip.to_ne_bytes())))
        })
        .min()
        .map(|(_, ip)| ip)
}

pub(super) fn gateway(interface: &Interface) -> Option<IpAddr> {
    #[cfg(target_os = "linux")]
    let ip = IpAddr::V4(linux_gateway(
        &std::fs::read_to_string("/proc/net/route").ok()?,
        &interface.name,
    )?);
    #[cfg(not(target_os = "linux"))]
    let ip = default_net::get_default_gateway().ok()?.ip_addr;
    (ip != interface.ip()
        && ip.is_ipv4()
        && on_local_subnet(ip, std::slice::from_ref(interface))
        && route_to(ip).ok()? == interface.ip())
    .then_some(ip)
}

struct Client {
    socket: UdpSocket,
    source: Ipv4Addr,
    port: u16,
}

enum Protocol {
    Pcp([u8; 12]),
    Pmp(Ipv4Addr),
}

impl Client {
    fn exchange(&self, request: &[u8]) -> Option<Vec<u8>> {
        self.socket.send(request).ok()?;
        let mut buf = [0; 1101];
        let n = self.socket.recv(&mut buf).ok()?;
        (buf[0] == request[0] && buf[1] == request[1] | 128 && buf[2..4] == [0, 0])
            .then(|| buf[..n].to_vec())
    }

    fn map(&self, protocol: &Protocol, external: u16, lifetime: u32) -> Option<(SocketAddr, u32)> {
        let (ip, port, ttl) = match protocol {
            Protocol::Pcp(nonce) => {
                let mut req = [0; 60];
                req[0..2].copy_from_slice(&[2, 1]);
                req[4..8].copy_from_slice(&lifetime.to_be_bytes());
                req[8..24].copy_from_slice(&self.source.to_ipv6_mapped().octets());
                req[24..36].copy_from_slice(nonce);
                req[36] = 6; // TCP
                req[40..42].copy_from_slice(&self.port.to_be_bytes());
                req[42..44].copy_from_slice(&external.to_be_bytes());
                let reply = self.exchange(&req)?;
                if !(60..=1100).contains(&reply.len())
                    || reply[24..42] != req[24..42]
                    || reply[44..56] != Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets()[..12]
                {
                    return None;
                }
                (
                    Ipv4Addr::new(reply[56], reply[57], reply[58], reply[59]),
                    u16::from_be_bytes(reply[42..44].try_into().ok()?),
                    u32::from_be_bytes(reply[4..8].try_into().ok()?),
                )
            }
            Protocol::Pmp(ip) => {
                let mut req = [0; 12];
                req[1] = 2;
                req[4..6].copy_from_slice(&self.port.to_be_bytes());
                req[6..8].copy_from_slice(&external.to_be_bytes());
                req[8..12].copy_from_slice(&lifetime.to_be_bytes());
                let reply = self.exchange(&req)?;
                if reply.len() != 16 || reply[8..10] != req[4..6] {
                    return None;
                }
                (
                    *ip,
                    u16::from_be_bytes(reply[10..12].try_into().ok()?),
                    u32::from_be_bytes(reply[12..16].try_into().ok()?),
                )
            }
        };
        Some((SocketAddr::new(ip.into(), port), ttl))
    }

    fn discover(&self) -> Option<(Protocol, SocketAddr, u32)> {
        let mut nonce = [0; 12];
        SystemRandom::new().fill(&mut nonce).ok()?;
        let pcp = Protocol::Pcp(nonce);
        if let Some((addr, ttl)) = self.map(&pcp, 0, LIFETIME) {
            if super::is_public(addr.ip()) && addr.port() != 0 && ttl > 0 {
                return Some((pcp, addr, ttl));
            }
            let _ = self.map(&pcp, addr.port(), 0);
        }
        let reply = self.exchange(&[0, 0])?;
        if reply.len() != 12 {
            return None;
        }
        let ip = Ipv4Addr::new(reply[8], reply[9], reply[10], reply[11]);
        if !public_v4(ip) {
            return None;
        }
        let pmp = Protocol::Pmp(ip);
        let (addr, ttl) = self.map(&pmp, 0, LIFETIME)?;
        (addr.port() != 0 && ttl > 0).then_some((pmp, addr, ttl))
    }
}

pub(super) fn serve(
    interface: &Interface,
    port: u16,
    ready: &SyncSender<SocketAddr>,
    stopped: &Receiver<()>,
) -> bool {
    let IpAddr::V4(source) = interface.ip() else {
        return false;
    };
    let Some(router) = gateway(interface) else {
        return false;
    };
    let Ok(socket) = UdpSocket::bind((source, 0)) else {
        return false;
    };
    if socket.connect((router, 5351)).is_err()
        || socket
            .set_read_timeout(Some(Duration::from_millis(400)))
            .is_err()
        || stopped.try_recv() != Err(TryRecvError::Empty)
    {
        return false;
    }
    let client = Client {
        socket,
        source,
        port,
    };
    client.maintain(ready, stopped, || {
        route_to(router).ok() == Some(interface.ip())
    })
}

impl Client {
    fn maintain(
        &self,
        ready: &SyncSender<SocketAddr>,
        stopped: &Receiver<()>,
        same_route: impl Fn() -> bool,
    ) -> bool {
        let Some((protocol, addr, mut ttl)) = self.discover() else {
            return false;
        };
        let mut external = addr.port();
        if ready.send(addr).is_ok() {
            while stopped.recv_timeout(Duration::from_secs(ttl.into()) / 2)
                == Err(RecvTimeoutError::Timeout)
                && same_route()
            {
                let Some((new_addr, new_ttl)) = self.map(&protocol, external, LIFETIME) else {
                    break;
                };
                external = new_addr.port();
                if new_addr != addr || new_ttl == 0 {
                    break;
                }
                ttl = new_ttl;
            }
        }
        if same_route() {
            let _ = self.map(
                &protocol,
                if matches!(protocol, Protocol::Pmp(_)) {
                    0
                } else {
                    external
                },
                0,
            );
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread};

    #[cfg(target_os = "linux")]
    #[test]
    fn gateway_requires_an_active_default_route_on_the_selected_interface() {
        let routes = "vpn 00000000 0100000A 3 0 0 1 00000000
eth 00000000 0200000A 3 0 0 50 00000000
eth 00000000 0300000A 2 0 0 1 00000000
eth 00000000 0400000A 3 0 0 20 00000000
eth 00000000 0500000A 3 0 0 1 00000080";
        assert_eq!(
            linux_gateway(routes, "eth"),
            Some(Ipv4Addr::from(0x0400000au32.to_ne_bytes()))
        );
        assert_eq!(linux_gateway(routes, "wifi"), None);
    }

    fn pair() -> (Client, UdpSocket) {
        let source = Ipv4Addr::LOCALHOST;
        let socket = UdpSocket::bind((source, 0)).unwrap();
        let router = UdpSocket::bind((source, 0)).unwrap();
        socket.connect(router.local_addr().unwrap()).unwrap();
        router.connect(socket.local_addr().unwrap()).unwrap();
        for s in [&socket, &router] {
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        }
        (
            Client {
                socket,
                source,
                port: 4321,
            },
            router,
        )
    }

    #[test]
    fn pcp_renews_and_removes_the_same_mapping() {
        let (client, router) = pair();
        let (ready, result) = mpsc::sync_channel(0);
        let (stop, stopped) = mpsc::channel();
        let worker = thread::spawn(move || client.maintain(&ready, &stopped, || true));
        let mut nonce = [0; 12];
        for step in 0..3 {
            let mut msg = [0; 60];
            assert_eq!(router.recv(&mut msg).unwrap(), 60);
            assert_eq!(&msg[..2], &[2, 1]);
            assert_eq!(msg[36], 6);
            assert_eq!(&msg[40..42], &4321u16.to_be_bytes());
            assert_eq!(
                &msg[4..8],
                &if step == 2 { 0 } else { LIFETIME }.to_be_bytes()
            );
            if step == 0 {
                nonce.copy_from_slice(&msg[24..36]);
            } else {
                assert_eq!(&msg[24..36], &nonce);
                assert_eq!(&msg[42..44], &5000u16.to_be_bytes());
            }
            msg[1] = 129;
            msg[4..8].copy_from_slice(&1u32.to_be_bytes());
            msg[42..44].copy_from_slice(&5000u16.to_be_bytes());
            msg[44..].copy_from_slice(&Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped().octets());
            router.send(&msg).unwrap();
            if step == 0 {
                assert_eq!(
                    result.recv_timeout(Duration::from_secs(2)).unwrap(),
                    "8.8.8.8:5000".parse().unwrap()
                );
            }
            if step == 1 {
                stop.send(()).unwrap();
            }
        }
        assert!(worker.join().unwrap());
    }

    #[test]
    fn mismatched_pcp_nonce_falls_back_to_pmp_and_cleans_up_cancelled_offer() {
        let (client, router) = pair();
        let (ready, result) = mpsc::sync_channel(0);
        drop(result);
        let (_stop, stopped) = mpsc::channel();
        let worker = thread::spawn(move || client.maintain(&ready, &stopped, || true));
        let mut msg = [0; 60];
        assert_eq!(router.recv(&mut msg).unwrap(), 60);
        msg[1] = 129;
        msg[24] ^= 1;
        msg[42..44].copy_from_slice(&5000u16.to_be_bytes());
        msg[44..].copy_from_slice(&Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped().octets());
        router.send(&msg).unwrap();
        assert_eq!(router.recv(&mut msg).unwrap(), 2);
        assert_eq!(&msg[..2], &[0, 0]);
        router
            .send(&[0, 128, 0, 0, 0, 0, 0, 1, 8, 8, 8, 8])
            .unwrap();
        for lifetime in [LIFETIME, 0] {
            assert_eq!(router.recv(&mut msg).unwrap(), 12);
            assert_eq!(&msg[..2], &[0, 2]);
            assert_eq!(&msg[4..6], &4321u16.to_be_bytes());
            assert_eq!(&msg[8..12], &lifetime.to_be_bytes());
            router
                .send(&[0, 130, 0, 0, 0, 0, 0, 1, 16, 225, 19, 136, 0, 0, 2, 88])
                .unwrap();
        }
        assert!(worker.join().unwrap());
    }
}
