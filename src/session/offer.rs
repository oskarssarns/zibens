use super::{
    APPROVED, CONFIRM, CONFIRM_TIMEOUT, Command, DECLINED, Job, OFFER_LIFETIME, PRESENT, Peer,
    State, TRANSFER_IDLE_TIMEOUT, TrackedSocket, cancelled, read_byte, socket_timeouts, write_byte,
};
use super::{ListenOptions, Transfer};
use crate::invite::Invitation;
use crate::network::Listener;
use crate::security::{self, Credentials, ServerStream};
use ring::rand::{SecureRandom, SystemRandom};
use std::io;
use std::net::Shutdown;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

const MAX_HANDSHAKES: usize = 4;
const ACCEPT_INTERVAL: Duration = Duration::from_millis(120);

struct Candidate {
    stream: ServerStream,
    guard: TrackedSocket,
    code: security::VerificationCode,
}

impl Candidate {
    // While the code is displayed the connecting peer sends nothing until challenged.
    // EOF, a TLS alert, or unsolicited input retires this pending connection.
    fn still_waiting(&self) -> bool {
        matches!(self.stream.sock.peek(&mut [0]), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    }

    fn confirm(&mut self, expires_at: Instant) -> io::Result<bool> {
        self.stream.sock.set_nonblocking(false)?;
        let deadline = expires_at.min(Instant::now() + CONFIRM_TIMEOUT);
        let mut challenge = [0; super::CHALLENGE_LEN];
        SystemRandom::new().fill(&mut challenge).map_err(|_| {
            io::Error::other("Could not verify that the other person is still connected.")
        })?;
        security::exchange_until(&mut self.stream, deadline, |io| {
            io.write_all(&[CONFIRM])?;
            io.write_all(&challenge)?;
            io.flush()?;
            if read_byte(io)? != PRESENT {
                return Ok(false);
            }
            let mut response = [0; super::CHALLENGE_LEN];
            io.read_exact(&mut response)?;
            Ok(response == challenge)
        })
    }
}

struct Offer {
    credentials: Credentials,
    invitation: Invitation,
    link: Arc<str>,
    expires_at: Instant,
    local_only: bool,
}

impl Offer {
    fn new(listener: &Listener, kind: crate::invite::LinkKind) -> io::Result<Self> {
        let credentials = Credentials::new(kind)?;
        let mut invitation =
            Invitation::new(listener.endpoints().to_vec(), credentials.fingerprint())?;
        invitation.kind = kind;
        Ok(Self {
            credentials,
            link: invitation.encode().into(),
            invitation,
            expires_at: Instant::now() + OFFER_LIFETIME,
            local_only: listener.is_local_only(),
        })
    }

    fn show(&self, job: &Job, candidate: Option<&Candidate>) -> io::Result<()> {
        let peer = candidate.map(|c| Peer {
            id: c.guard.id,
            code: c.code,
        });
        job.publish(State::Offering {
            link: self.link.clone(),
            local_only: self.local_only,
            expires_at: self.expires_at,
            peer,
        })
    }

    fn check_expiry(&self) -> io::Result<()> {
        if Instant::now() >= self.expires_at {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "The invitation expired. Create a new link to try again.",
            ))
        } else {
            Ok(())
        }
    }

    // This transition is the authorization boundary. The same lock serializes
    // cancellation, the displayed peer, expiry at approval, and consumption.
    fn consume(&self, job: &Job, id: u64) -> io::Result<()> {
        let mut inner = job.inner();
        job.check_live()?;
        self.check_expiry()?;
        if !matches!(&inner.state, State::Offering { peer: Some(peer), .. } if peer.id == id) {
            return Err(io::Error::other(
                "This connection is no longer awaiting approval.",
            ));
        }
        inner.state = State::Transferring { progress: None };
        for (&other_id, socket) in &inner.sockets {
            if other_id != id {
                let _ = socket.shutdown(Shutdown::Both);
            }
        }
        drop(inner);
        (job.wake)();
        Ok(())
    }

    fn await_peer(
        &self,
        job: &Arc<Job>,
        listener: &Listener,
        commands: &Receiver<Command>,
    ) -> io::Result<Candidate> {
        let (ready, completed) = mpsc::sync_channel(MAX_HANDSHAKES);
        let mut handshaking = 0;
        let mut pending: Option<Candidate> = None;
        thread::scope(|scope| {
            let outcome = (|| loop {
                job.check_live()?;
                self.check_expiry()?;
                if pending
                    .as_ref()
                    .is_some_and(|candidate| !candidate.still_waiting())
                {
                    pending = None;
                    self.show(job, None)?;
                }
                while let Ok(result) = completed.try_recv() {
                    handshaking -= 1;
                    if let Some(candidate) = result
                        && pending.is_none()
                    {
                        self.show(job, Some(&candidate))?;
                        pending = Some(candidate);
                    }
                }
                let available = MAX_HANDSHAKES - handshaking;
                for _ in 0..available {
                    let socket = match listener.accept() {
                        Ok(socket) => socket,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                        Err(e) => return Err(e),
                    };
                    if pending.is_some() {
                        continue;
                    }
                    let guard = job.track(&socket)?;
                    let ready = ready.clone();
                    thread::Builder::new()
                        .name("zibens-handshake".into())
                        .spawn_scoped(scope, move || {
                            let peer = self
                                .credentials
                                .accept(socket, &self.invitation.secret)
                                .ok()
                                .and_then(|(stream, code)| {
                                    stream.sock.set_nonblocking(true).ok()?;
                                    Some(Candidate {
                                        stream,
                                        code,
                                        guard,
                                    })
                                });
                            let _ = ready.send(peer);
                        })?;
                    handshaking += 1;
                }
                match commands.recv_timeout(ACCEPT_INTERVAL) {
                    Ok(Command::Decide { id, approve })
                        if pending.as_ref().is_some_and(|c| c.guard.id == id) =>
                    {
                        if let Some(mut candidate) = pending.take() {
                            if approve && candidate.confirm(self.expires_at).unwrap_or(false) {
                                self.consume(job, id)?;
                                return Ok(candidate);
                            }
                            if !approve {
                                let _ = write_byte(&mut candidate.stream, DECLINED);
                            }
                            self.show(job, None)?;
                        }
                    }
                    Ok(Command::Cancel) | Err(RecvTimeoutError::Disconnected) => {
                        return Err(cancelled());
                    }
                    _ => {}
                }
            })();
            if outcome.is_err() {
                for socket in job.inner().sockets.values() {
                    let _ = socket.shutdown(Shutdown::Both);
                }
            }
            outcome
        })
    }
}

pub(super) fn host(
    job: &Arc<Job>,
    commands: Receiver<Command>,
    transfer: Transfer,
    options: ListenOptions,
) -> io::Result<String> {
    job.publish(State::Opening)?;
    let listener = Listener::bind(&job.cancelled, options.network, options.port_mapping)?;
    host_bound(
        job,
        commands,
        transfer,
        listener,
        options.temporary_firewall,
    )
}

pub(super) fn host_bound(
    job: &Arc<Job>,
    commands: Receiver<Command>,
    transfer: Transfer,
    mut listener: Listener,
    _temporary_firewall: bool,
) -> io::Result<String> {
    job.check_live()?;
    #[cfg(target_os = "linux")]
    let firewall = if _temporary_firewall {
        listener
            .mapped_address()
            .map(|addr| crate::firewall::open(addr, OFFER_LIFETIME))
            .transpose()?
    } else {
        None
    };
    let offer = Offer::new(&listener, transfer.host_kind())?;
    offer.show(job, None)?;
    let mut peer = offer.await_peer(job, &listener, &commands)?;
    listener.check_network(peer.stream.sock.peer_addr()?.ip())?;
    listener.close_listener();
    drop(offer);
    socket_timeouts(&peer.stream.sock, TRANSFER_IDLE_TIMEOUT)?;
    write_byte(&mut peer.stream, APPROVED)?;
    #[cfg(target_os = "linux")]
    drop(firewall);
    transfer.run(&mut peer.stream, job, commands)
}
