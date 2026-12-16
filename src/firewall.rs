use std::{io, net::SocketAddr, time::Duration};
use zbus::{
    blocking::{Proxy, connection::Builder},
    proxy::MethodFlags,
};

pub(crate) struct Rule {
    proxy: Proxy<'static>,
    zone: String,
    rule: String,
}

fn request(addr: SocketAddr, lifetime: Duration) -> Option<(String, i32)> {
    let seconds = lifetime.as_secs();
    if !addr.is_ipv4() || addr.port() == 0 || !(1..=900).contains(&seconds) {
        return None;
    }
    Some((
        format!(
            r#"rule family="ipv4" destination address="{}" port port="{}" protocol="tcp" accept"#,
            addr.ip(),
            addr.port()
        ),
        seconds as i32,
    ))
}

pub(crate) fn open(addr: SocketAddr, lifetime: Duration) -> io::Result<Rule> {
    let unavailable = || {
        io::Error::other(
            "Couldn’t open this port in firewalld. Approve the system prompt or uncheck temporary firewall access and try again.",
        )
    };
    let (rule, seconds) = request(addr, lifetime).ok_or_else(unavailable)?;
    let mut interfaces = if_addrs::get_if_addrs()?
        .into_iter()
        .filter(|i| i.ip() == addr.ip());
    let interface = interfaces.next().ok_or_else(unavailable)?;
    if interfaces.next().is_some() {
        return Err(unavailable());
    }
    let proxy = (|| -> zbus::Result<_> {
        let connection = Builder::system()?
            .method_timeout(Duration::from_secs(45))
            .build()?;
        Proxy::new_owned(
            connection,
            "org.fedoraproject.FirewallD1",
            "/org/fedoraproject/FirewallD1",
            "org.fedoraproject.FirewallD1.zone",
        )
    })()
    .map_err(|_| unavailable())?;
    let zone: String = proxy
        .call_with_flags(
            "getZoneOfInterface",
            MethodFlags::NoAutoStart.into(),
            &(interface.name,),
        )
        .ok()
        .flatten()
        .ok_or_else(unavailable)?;
    if zone.is_empty() {
        return Err(unavailable());
    }
    let _: String = proxy
        .call_with_flags(
            "addRichRule",
            MethodFlags::NoAutoStart | MethodFlags::AllowInteractiveAuth,
            &(&zone, &rule, seconds),
        )
        .ok()
        .flatten()
        .ok_or_else(unavailable)?;
    Ok(Rule { proxy, zone, rule })
}

impl Drop for Rule {
    fn drop(&mut self) {
        // Keep the D-Bus sender alive for authorization without delaying file I/O.
        // If cleanup fails, firewalld still expires the rule.
        let (proxy, zone, rule) = (self.proxy.clone(), self.zone.clone(), self.rule.clone());
        let _ = std::thread::Builder::new().spawn(move || {
            let _: zbus::Result<Option<String>> = proxy.call_with_flags(
                "removeRichRule",
                MethodFlags::NoAutoStart.into(),
                &(zone, rule),
            );
        });
    }
}

#[test]
fn only_one_timed_ipv4_socket() {
    let addr = "192.168.0.106:40411".parse().unwrap();
    let ttl = Duration::from_secs(900);
    assert_eq!(request(addr, ttl).unwrap(), (r#"rule family="ipv4" destination address="192.168.0.106" port port="40411" protocol="tcp" accept"#.into(), 900));
    assert!(request(addr, Duration::ZERO).is_none());
    assert!(request(addr, Duration::from_secs(901)).is_none());
    assert!(request("[::1]:40411".parse().unwrap(), ttl).is_none());
}
