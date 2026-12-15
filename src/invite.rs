use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};

use crate::network::valid_endpoint;

pub(crate) const MAX_ENDPOINTS: usize = 8;
pub(crate) const MAX_LINK_BYTES: usize = 1024;
const PREFIX: &str = "zibens:";
const VERSION: u8 = 2;

// No Debug or Display implementation: both the secret and the encoded link are credentials.
pub(crate) struct Invitation {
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
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
    }

    pub(crate) fn parse(input: &str) -> io::Result<Self> {
        if input.len() > MAX_LINK_BYTES {
            return Err(invalid());
        }
        let body = input.trim().strip_prefix(PREFIX).ok_or_else(invalid)?;
        if let Some(legacy) = body.strip_prefix("1:") {
            return Self::parse_v1(legacy);
        }

        let bytes = URL_SAFE_NO_PAD.decode(body).map_err(|_| invalid())?;
        let mut data = bytes.as_slice();
        let [version, count] = take(&mut data)?;
        let count = usize::from(count);
        if version != VERSION || !(1..=MAX_ENDPOINTS).contains(&count) {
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
            endpoints,
            fingerprint,
            secret,
        })
    }

    fn parse_v1(body: &str) -> io::Result<Self> {
        let mut fields = body.splitn(3, '.');
        let fingerprint = credential(fields.next())?;
        let secret = credential(fields.next())?;
        let mut endpoints = Vec::new();
        for candidate in fields.next().ok_or_else(invalid)?.split(',') {
            if endpoints.len() == MAX_ENDPOINTS {
                return Err(invalid());
            }
            endpoints.push(candidate.parse().map_err(|_| invalid())?);
        }
        validate(&endpoints)?;
        Ok(Self {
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

fn credential(text: Option<&str>) -> io::Result<[u8; 32]> {
    let mut bytes = [0; 32];
    let encoded = text.filter(|s| s.len() == 43).ok_or_else(invalid)?;
    let len = URL_SAFE_NO_PAD
        .decode_slice(encoded, &mut bytes)
        .map_err(|_| invalid())?;
    if len != bytes.len() {
        return Err(invalid());
    }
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
    io::Error::new(io::ErrorKind::InvalidInput, "Malformed Zibens invitation")
}
