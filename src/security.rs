use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ring::digest::{SHA256, digest};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, ring::default_provider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, DigitallySignedStruct, Error, ServerConfig,
    ServerConnection, SignatureScheme, Stream, StreamOwned, version::TLS13,
};
use subtle::ConstantTimeEq;

use crate::invite::{Invitation, LinkKind};

const SERVER_NAME: &str = "zibens.invalid";
const EXPORT_LABEL: &[u8] = b"EXPORTER-Zibens-v1-verification";
const SECRET_ACCEPTED: u8 = 1;
const HANDSHAKE_LIMIT: Duration = Duration::from_secs(8);
const DATA_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) type ServerStream = StreamOwned<ServerConnection, TcpStream>;
pub(crate) type ClientStream = StreamOwned<ClientConnection, TcpStream>;

/// Six ordered symbols, each with its stable spoken name.
pub type VerificationCode = [&'static str; 6];

pub(crate) trait TlsIo: Read + Write {}
impl<T: Read + Write> TlsIo for T {}

/// Enforce one deadline across TLS fragments, then restore data timeouts.
pub(crate) fn exchange_until<T, S: rustls::SideData>(
    stream: &mut StreamOwned<impl std::ops::DerefMut<Target = ConnectionCommon<S>>, TcpStream>,
    deadline: Instant,
    exchange: impl FnOnce(&mut dyn TlsIo) -> io::Result<T>,
) -> io::Result<T> {
    DeadlineSocket::new(&stream.sock, deadline)
        .run(|socket| exchange(&mut Stream::new(&mut stream.conn, socket)))
}

#[derive(Clone)]
pub(crate) struct Credentials {
    config: Arc<ServerConfig>,
    fingerprint: [u8; 32],
}

impl Credentials {
    pub(crate) fn new(kind: LinkKind) -> io::Result<Self> {
        let identity = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
            .map_err(io::Error::other)?;
        let certificate = identity.cert.der().clone();
        let fingerprint = sha256(&certificate);
        let private_key = PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der());
        let mut config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&TLS13])
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key.into())
            .map_err(io::Error::other)?;
        config.alpn_protocols = vec![kind.alpn().to_vec()];
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.max_early_data_size = 0;
        Ok(Self {
            config: Arc::new(config),
            fingerprint,
        })
    }

    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    pub(crate) fn accept(
        &self,
        socket: TcpStream,
        secret: &[u8; 32],
    ) -> io::Result<(ServerStream, VerificationCode)> {
        let mut conn = ServerConnection::new(self.config.clone()).map_err(io::Error::other)?;
        let mut timed = DeadlineSocket::new(&socket, Instant::now() + HANDSHAKE_LIMIT);
        finish_handshake(&mut conn, &mut timed, &self.config.alpn_protocols[0])?;
        let mut tls = Stream::new(&mut conn, &mut timed);
        let mut presented = [0; 32];
        tls.read_exact(&mut presented)?;
        if !bool::from(secret.ct_eq(&presented)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Invalid invitation secret",
            ));
        }
        tls.write_all(&[SECRET_ACCEPTED])?;
        tls.flush()?;
        let code = verification_code(&conn)?;
        set_data_timeout(&socket)?;
        Ok((StreamOwned::new(conn, socket), code))
    }
}

pub(crate) fn connect(
    socket: TcpStream,
    invite: &Invitation,
) -> io::Result<(ClientStream, VerificationCode)> {
    let provider = Arc::new(default_provider());
    let verifier = PinnedCertificate {
        fingerprint: invite.fingerprint,
        algorithms: provider.signature_verification_algorithms,
    };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![invite.kind.alpn().to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    config.enable_sni = false;
    let name = ServerName::try_from(SERVER_NAME).map_err(io::Error::other)?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
    let mut timed = DeadlineSocket::new(&socket, Instant::now() + HANDSHAKE_LIMIT);
    finish_handshake(&mut conn, &mut timed, invite.kind.alpn())?;
    let mut tls = Stream::new(&mut conn, &mut timed);
    tls.write_all(&invite.secret)?;
    tls.flush()?;
    let mut response = [0];
    tls.read_exact(&mut response)?;
    if response != [SECRET_ACCEPTED] {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Invitation was declined",
        ));
    }
    let code = verification_code(&conn)?;
    set_data_timeout(&socket)?;
    Ok((StreamOwned::new(conn, socket), code))
}

// The trusted invitation identifies the exact DER certificate. Rustls still verifies
// CertificateVerify over the live handshake transcript with its public key.
#[derive(Debug)]
struct PinnedCertificate {
    fingerprint: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if self.fingerprint == sha256(end_entity) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::General(
                "Certificate does not match this invitation".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("Zibens requires TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, certificate, sig, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes.copy_from_slice(digest(&SHA256, data).as_ref());
    bytes
}

fn finish_handshake<S>(
    conn: &mut ConnectionCommon<S>,
    socket: &mut DeadlineSocket<'_>,
    protocol: &[u8],
) -> io::Result<()> {
    while conn.is_handshaking() {
        conn.complete_io(socket)?;
    }
    if conn.alpn_protocol() != Some(protocol) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Incompatible Zibens protocol",
        ));
    }
    Ok(())
}

fn verification_code<S>(conn: &ConnectionCommon<S>) -> io::Result<VerificationCode> {
    // Six independent five-bit indices give 30 displayed bits. Table order, names,
    // exporter label and context are part of the v1 wire protocol.
    const SYMBOLS: [&str; 32] = [
        "🍎 Apple",
        "⚓ Anchor",
        "🎈 Balloon",
        "🔔 Bell",
        "🚲 Bicycle",
        "📖 Book",
        "🦋 Butterfly",
        "🌵 Cactus",
        "📷 Camera",
        "🕯 Candle",
        "🥕 Carrot",
        "🐈 Cat",
        "☁ Cloud",
        "☕ Coffee",
        "🧭 Compass",
        "👑 Crown",
        "🐕 Dog",
        "🐟 Fish",
        "🌷 Flower",
        "🐸 Frog",
        "🎸 Guitar",
        "🔑 Key",
        "🍋 Lemon",
        "🌙 Moon",
        "⛰ Mountain",
        "🐼 Panda",
        "🚀 Rocket",
        "⛵ Sailboat",
        "⭐ Star",
        "☀ Sun",
        "🌳 Tree",
        "☂ Umbrella",
    ];
    let material = conn
        .export_keying_material([0; 6], EXPORT_LABEL, conn.alpn_protocol())
        .map_err(io::Error::other)?;
    Ok(material.map(|byte| SYMBOLS[usize::from(byte & 31)]))
}

fn set_data_timeout(socket: &TcpStream) -> io::Result<()> {
    socket.set_read_timeout(Some(DATA_TIMEOUT))?;
    socket.set_write_timeout(Some(DATA_TIMEOUT))
}

// Recompute the remaining budget inside rustls's read and write loops.
struct DeadlineSocket<'a> {
    socket: &'a TcpStream,
    expires: Instant,
}

impl<'a> DeadlineSocket<'a> {
    fn new(socket: &'a TcpStream, expires: Instant) -> Self {
        Self { socket, expires }
    }

    fn run<T>(mut self, operation: impl FnOnce(&mut Self) -> io::Result<T>) -> io::Result<T> {
        // Rustls can satisfy a read from buffered plaintext without touching the socket.
        self.remaining()?;
        let result = operation(&mut self)?;
        self.remaining()?;
        set_data_timeout(self.socket)?;
        Ok(result)
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.expires
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Secure connection deadline expired",
                )
            })
    }
}

impl Read for DeadlineSocket<'_> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(data)
    }
}

impl Write for DeadlineSocket<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};

    #[test]
    fn both_the_pinned_certificate_and_invitation_secret_are_required() {
        for (wrong_pin, wrong_secret, wrong_role) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let server = Credentials::new(LinkKind::Share).unwrap();
            let mut invite = Invitation::new(
                vec!["192.168.0.1:1234".parse().unwrap()],
                server.fingerprint(),
            )
            .unwrap();
            if wrong_role {
                invite.kind = LinkKind::Receive;
            }
            let secret = invite.secret;
            invite.fingerprint[0] ^= u8::from(wrong_pin);
            invite.secret[0] ^= u8::from(wrong_secret);
            let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let peer = thread::spawn(move || {
                server
                    .accept(listener.accept().unwrap().0, &secret)
                    .map(|(_, code)| code)
            });
            let client = connect(socket, &invite).map(|(_, code)| code);
            let sender = peer.join().unwrap();
            if wrong_pin || wrong_secret || wrong_role {
                assert!(client.is_err() && sender.is_err());
            } else {
                assert_eq!(client.unwrap(), sender.unwrap());
            }
        }
    }
}
