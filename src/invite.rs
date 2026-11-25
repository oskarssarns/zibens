use std::io;
use std::net::SocketAddr;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};

use crate::network::valid_endpoint;

pub(crate) const MAX_ENDPOINTS: usize = 8;
pub(crate) const MAX_LINK_BYTES: usize = 1024;
const PREFIX: &str = "zibens:1:";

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
        let candidates: Vec<_> = self.endpoints.iter().map(ToString::to_string).collect();
        format!(
            "{PREFIX}{}.{}.{}",
            URL_SAFE_NO_PAD.encode(self.fingerprint),
            URL_SAFE_NO_PAD.encode(self.secret),
            candidates.join(","),
        )
    }

    pub(crate) fn parse(input: &str) -> io::Result<Self> {
        if input.len() > MAX_LINK_BYTES {
            return Err(invalid());
        }
        let body = input.trim().strip_prefix(PREFIX).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected a Zibens v1 invitation",
            )
        })?;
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
