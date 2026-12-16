use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};

use crate::network::valid_endpoint;

pub(crate) const MAX_ENDPOINTS: usize = 8;
pub(crate) const MAX_LINK_BYTES: usize = 1024;
const PREFIX: &str = "zibens:";
const RECEIVE_PREFIX: &str = "zibens-receive:";
const VERSION: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkKind {
    Share,
    Receive,
}

impl LinkKind {
    pub(crate) fn alpn(self) -> &'static [u8] {
        match self {
            Self::Share => b"zibens/1",
            Self::Receive => b"zibens/receive/1",
        }
    }
}

// No Debug or Display implementation: both the secret and the encoded link are credentials.
pub(crate) struct Invitation {
    pub(crate) kind: LinkKind,
    pub(crate) endpoints: Vec<SocketAddr>,
    pub(crate) fingerprint: [u8; 32],
    pub(crate) secret: [u8; 32],
}

impl Invitation {
    pub(crate) fn new(endpoints: Vec<SocketAddr>, fingerprint: [u8; 32]) -> io::Result<Self> {
        validate(&endpoints)?;
        let mut secret = [0; 32];
        SystemRandom::new()
            .fill(&mut secret)
            .map_err(|_| io::Error::other("Could not generate a secure invitation"))?;
        Ok(Self {
            kind: LinkKind::Share,
            endpoints,
            fingerprint,
            secret,
        })
    }

    pub(crate) fn encode(&self) -> String {
        // v2: version, endpoint count, fingerprint, secret, then each
        // address family (4 or 6), IP octets and big-endian TCP port.
        let mut bytes = vec![VERSION, self.endpoints.len() as u8];
        bytes.extend_from_slice(&self.fingerprint);
        bytes.extend_from_slice(&self.secret);
        for endpoint in &self.endpoints {
            match endpoint.ip() {
                IpAddr::V4(ip) => {
                    bytes.push(4);
                    bytes.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    bytes.push(6);
                    bytes.extend_from_slice(&ip.octets());
                }
            }
            bytes.extend_from_slice(&endpoint.port().to_be_bytes());
        }
        let prefix = match self.kind {
            LinkKind::Share => PREFIX,
            LinkKind::Receive => RECEIVE_PREFIX,
        };
        format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
    }

    pub(crate) fn parse(input: &str) -> io::Result<Self> {
        if input.len() > MAX_LINK_BYTES {
            return Err(invalid());
        }
        let link = input.trim();
        let (kind, body) = if let Some(body) = link.strip_prefix(RECEIVE_PREFIX) {
            (LinkKind::Receive, body)
        } else {
            (
                LinkKind::Share,
                link.strip_prefix(PREFIX).ok_or_else(invalid)?,
            )
        };

        let bytes = URL_SAFE_NO_PAD.decode(body).map_err(|_| invalid())?;
        let mut data = bytes.as_slice();
        let [version, count] = take(&mut data)?;
        let count = usize::from(count);
        if version != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "This link uses a different invitation format. Update Zibens on both devices and create a new link.",
            ));
        }
        if !(1..=MAX_ENDPOINTS).contains(&count) {
            return Err(invalid());
        }
        let fingerprint = take(&mut data)?;
        let secret = take(&mut data)?;
        let mut endpoints = Vec::with_capacity(count);
        for _ in 0..count {
            let ip = match take::<1>(&mut data)? {
                [4] => IpAddr::from(take::<4>(&mut data)?),
                [6] => IpAddr::from(take::<16>(&mut data)?),
                _ => return Err(invalid()),
            };
            let port = u16::from_be_bytes(take(&mut data)?);
            endpoints.push(SocketAddr::new(ip, port));
        }
        if !data.is_empty() {
            return Err(invalid());
        }
        validate(&endpoints)?;
        Ok(Self {
            kind,
            endpoints,
            fingerprint,
            secret,
        })
    }
}

fn take<const N: usize>(data: &mut &[u8]) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    data.read_exact(&mut bytes).map_err(|_| invalid())?;
    Ok(bytes)
}

fn validate(endpoints: &[SocketAddr]) -> io::Result<()> {
    if endpoints.is_empty() || endpoints.len() > MAX_ENDPOINTS {
        return Err(invalid());
    }
    for (index, address) in endpoints.iter().enumerate() {
        if !valid_endpoint(*address) || endpoints[..index].contains(address) {
            return Err(invalid());
        }
    }
    Ok(())
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "This link is incomplete or invalid. Copy the entire link from Zibens, including its prefix.",
    )
}

#[test]
fn invalid_and_incompatible_links_give_distinct_recovery_steps() {
    let bad_link = "zibens:invalid!";
    let error = Invitation::parse(bad_link).err().unwrap().to_string();
    assert!(error.contains("Copy the entire link"));
    assert!(!error.contains(bad_link));

    let invitation = Invitation::new(vec!["192.168.0.1:1234".parse().unwrap()], [1; 32]).unwrap();
    let mut bytes = URL_SAFE_NO_PAD
        .decode(invitation.encode().strip_prefix(PREFIX).unwrap())
        .unwrap();
    bytes[0] = VERSION + 1;
    let other = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes));
    let error = Invitation::parse(&other).err().unwrap().to_string();
    assert!(error.contains("Update Zibens"));
    assert!(!error.contains(&other));
}
