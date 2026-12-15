//! Window-independent session commands and observable transfer state.

mod offer;

use crate::invite::Invitation;
use crate::network;
pub use crate::network::{Network, addresses};
use crate::protocol::Manifest;
use crate::security;
pub use crate::security::VerificationCode;
pub use crate::transfer::Progress;
use crate::transfer::{self, Selection};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

const OFFER_LIFETIME: Duration = Duration::from_secs(15 * 60);
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(5);
const TRANSFER_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
// The sender is already waiting for the first file's Ready signal.
const RECEIVE_REVIEW_TIMEOUT: Duration = Duration::from_secs(90);
// These messages precede the file protocol. A confirmation round trip detects
// a receiver that disconnected while the sender was comparing the symbols.
const CONFIRM: u8 = 1;
const PRESENT: u8 = 2;
const APPROVED: u8 = 3;
const DECLINED: u8 = 4;
const CHALLENGE_LEN: usize = 16;

#[derive(Clone)]
pub struct Peer {
    pub id: u64,
    pub code: VerificationCode,
}

/// A snapshot contains only the data appropriate to the current screen.
#[derive(Clone)]
pub enum State {
    Idle,
    Preparing,
    Ready {
        files: Arc<[(String, u64)]>,
        total_bytes: u64,
    },
    Opening,
    Offering {
        link: Arc<str>,
        local_only: bool,
        expires_at: Instant,
        peer: Option<Peer>,
    },
    Connecting,
    Verifying {
        code: VerificationCode,
    },
    ReviewIncoming {
        files: Arc<[(String, u64)]>,
        total_bytes: u64,
        destination: PathBuf,
    },
    Transferring {
        progress: Option<Progress>,
    },
    Cancelling,
    Finished {
        message: String,
        success: bool,
    },
}

enum Command {
    Select(Vec<PathBuf>),
    Create(Network, bool),
    Decide { id: u64, approve: bool },
    AcceptIncoming,
    Cancel,
}

type Wake = Arc<dyn Fn() + Send + Sync>;

/// Owns one active operation. Commands return immediately to the UI thread.
pub struct Session {
    job: Arc<Job>,
    commands: Option<SyncSender<Command>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Session {
    pub fn new(wake: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            job: Arc::new(Job::new(Arc::new(wake), State::Idle)),
            commands: None,
            worker: None,
        }
    }

    pub fn snapshot(&self) -> State {
        self.job.inner().state.clone()
    }

    pub fn select(&mut self, paths: Vec<PathBuf>) {
        {
            let mut inner = self.job.inner();
            if matches!(inner.state, State::Ready { .. }) {
                if self.command(Command::Select(paths)) {
                    inner.state = State::Preparing;
                }
                return;
            }
        }
        self.start(State::Preparing, move |job, commands| {
            let mut paths = paths;
            loop {
                job.publish(State::Preparing)?;
                let selection = Selection::open(&paths)?;
                let files = selection
                    .files()
                    .map(|(name, size)| (name.to_owned(), size))
                    .collect();
                job.publish(State::Ready {
                    files,
                    total_bytes: selection.total_bytes(),
                })?;
                match commands.recv() {
                    Ok(Command::Create(network, port_mapping)) => {
                        return offer::send(job, commands, selection, network, port_mapping);
                    }
                    Ok(Command::Select(next)) => paths = next,
                    _ => return Err(cancelled()),
                }
            }
        });
    }

    pub fn create_offer(&mut self) {
        self.create_offer_on(Network::Automatic, true);
    }

    pub fn create_offer_on(&mut self, network: Network, port_mapping: bool) {
        let mut inner = self.job.inner();
        if matches!(inner.state, State::Ready { .. })
            && self.command(Command::Create(network, port_mapping))
        {
            inner.state = State::Opening;
        }
    }

    pub fn connect(&mut self, invitation: String, destination: PathBuf) {
        self.connect_routed(invitation, destination, false);
    }

    pub fn connect_routed(&mut self, invitation: String, destination: PathBuf, routed: bool) {
        self.start(State::Connecting, move |job, commands| {
            receive(job, commands, invitation, destination, routed)
        });
    }

    pub fn accept_incoming(&self) {
        if matches!(self.job.inner().state, State::ReviewIncoming { .. }) {
            self.command(Command::AcceptIncoming);
        }
    }

    /// The ID comes from the comparison screen that the user approved or rejected.
    pub fn decide(&self, id: u64, approve: bool) -> bool {
        matches!(&self.job.inner().state, State::Offering { peer: Some(peer), .. } if peer.id == id)
            && self.command(Command::Decide { id, approve })
    }

    pub fn cancel(&mut self) {
        self.job.cancel();
        self.command(Command::Cancel);
    }

    pub fn reset(&mut self) {
        if matches!(self.job.inner().state, State::Finished { .. }) {
            self.job = Arc::new(Job::new(self.job.wake.clone(), State::Idle));
            self.commands = None;
        }
    }

    fn command(&self, command: Command) -> bool {
        self.commands
            .as_ref()
            .is_some_and(|sender| sender.try_send(command).is_ok())
    }

    fn start<F>(&mut self, state: State, run: F)
    where
        F: FnOnce(&Arc<Job>, Receiver<Command>) -> io::Result<String> + Send + 'static,
    {
        if !matches!(self.job.inner().state, State::Idle) {
            return;
        }
        let job = Arc::new(Job::new(self.job.wake.clone(), state));
        let (sender, receiver) = mpsc::sync_channel(4);
        self.commands = Some(sender);
        self.job = job.clone();
        let spawned = thread::Builder::new()
            .name("zibens-session".to_owned())
            .spawn(move || {
                // Linux child threads inherit this restriction. The UI thread is unaffected.
                #[cfg(target_os = "linux")]
                if let Err(error) = rustix::thread::set_no_new_privs(true) {
                    job.finish(Err(error.into()));
                    return;
                }
                job.finish(run(&job, receiver));
            });
        match spawned {
            Ok(worker) => self.worker = Some(worker),
            Err(error) => self.job.finish(Err(error)),
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.cancel();
        self.commands.take();
        // Finish dropping temporary files and gateway leases before process exit.
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct Inner {
    state: State,
    sockets: HashMap<u64, TcpStream>,
}

struct Job {
    inner: Mutex<Inner>,
    cancelled: AtomicBool,
    wake: Wake,
}

impl Job {
    fn new(wake: Wake, state: State) -> Self {
        Self {
            inner: Mutex::new(Inner {
                state,
                sockets: HashMap::new(),
            }),
            cancelled: AtomicBool::new(false),
            wake,
        }
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn check_live(&self) -> io::Result<()> {
        if self.cancelled.load(Ordering::Acquire) {
            Err(cancelled())
        } else {
            Ok(())
        }
    }

    fn publish(&self, state: State) -> io::Result<()> {
        let mut inner = self.inner();
        self.check_live()?;
        inner.state = state;
        drop(inner);
        (self.wake)();
        Ok(())
    }

    fn progress(&self, progress: Progress) {
        let _ = self.publish(State::Transferring {
            progress: Some(progress),
        });
    }

    fn finish(&self, result: io::Result<String>) {
        let mut inner = self.inner();
        let success = result.is_ok();
        let message = match result {
            Ok(message) => message,
            Err(error)
                if matches!(inner.state, State::Cancelling)
                    && error.kind() != io::ErrorKind::Interrupted =>
            {
                format!("Cancelled. {error}")
            }
            Err(error) => error.to_string(),
        };
        inner.state = State::Finished { message, success };
        drop(inner);
        (self.wake)();
    }

    fn cancel(&self) {
        let mut inner = self.inner();
        if matches!(
            inner.state,
            State::Idle | State::Finished { .. } | State::Cancelling
        ) {
            return;
        }
        self.cancelled.store(true, Ordering::Release);
        inner.state = State::Cancelling;
        for socket in inner.sockets.values() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        drop(inner);
        (self.wake)();
    }

    fn track(self: &Arc<Self>, socket: &TcpStream) -> io::Result<TrackedSocket> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let mut inner = self.inner();
        self.check_live()?;
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        inner.sockets.insert(id, socket.try_clone()?);
        Ok(TrackedSocket {
            job: self.clone(),
            id,
        })
    }
}

// Keep a shutdown handle for precisely the lifetime of the TLS connection.
struct TrackedSocket {
    job: Arc<Job>,
    id: u64,
}

impl Drop for TrackedSocket {
    fn drop(&mut self) {
        self.job.inner().sockets.remove(&self.id);
    }
}

fn receive(
    job: &Arc<Job>,
    commands: Receiver<Command>,
    link: String,
    path: PathBuf,
    routed: bool,
) -> io::Result<String> {
    let invitation = Invitation::parse(&link)?;
    drop(link);
    let destination = transfer::Destination::open(&path).map_err(|error| {
        io::Error::new(
            error.kind(),
            "Couldn’t open the destination folder. Choose a folder you can access and try again.",
        )
    })?;
    let (mut stream, code, _guard) =
        network::dial(&invitation.endpoints, &job.cancelled, routed, |socket| {
            let guard = job.track(&socket)?;
            let (stream, code) = security::connect(socket, &invitation)?;
            Ok((stream, code, guard))
        })?;
    drop(invitation);
    job.publish(State::Verifying { code })?;
    let approval_error = |error: io::Error| {
        if job.cancelled.load(Ordering::Acquire) {
            return cancelled();
        }
        let message = match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                "Sender approval timed out. Ask for a new link and compare the symbols again."
            }
            _ => {
                "The connection closed before approval was confirmed. Ask the sender for a new link."
            }
        };
        io::Error::new(error.kind(), message)
    };
    let reply = security::exchange_until(&mut stream, Instant::now() + OFFER_LIFETIME, |io| {
        read_byte(io)
    })
    .map_err(approval_error)?;
    match reply {
        DECLINED => return Err(io::Error::other("The sender declined this connection.")),
        CONFIRM => {}
        _ => return Err(io::Error::other("Unexpected approval message.")),
    }
    let decision = security::exchange_until(&mut stream, Instant::now() + CONFIRM_TIMEOUT, |io| {
        let mut challenge = [0; CHALLENGE_LEN];
        io.read_exact(&mut challenge)?;
        io.write_all(&[PRESENT])?;
        io.write_all(&challenge)?;
        io.flush()?;
        read_byte(io)
    })
    .map_err(approval_error)?;
    if decision != APPROVED {
        return Err(io::Error::other(
            "The sender did not approve this connection.",
        ));
    }
    socket_timeouts(&stream.sock, TRANSFER_IDLE_TIMEOUT)?;
    job.publish(State::Transferring { progress: None })?;
    transfer::receive(
        &mut stream,
        &destination,
        &job.cancelled,
        |manifest| review_incoming(job, commands, &path, manifest),
        |p| job.progress(p),
    )
}

fn review_incoming(
    job: &Job,
    commands: Receiver<Command>,
    path: &Path,
    manifest: &Manifest,
) -> io::Result<()> {
    let expires_at = Instant::now() + RECEIVE_REVIEW_TIMEOUT;
    job.publish(State::ReviewIncoming {
        files: manifest
            .files
            .iter()
            .map(|file| (file.name.clone(), file.size))
            .collect(),
        total_bytes: manifest.total_size,
        destination: path.to_owned(),
    })?;
    match commands.recv_timeout(expires_at.saturating_duration_since(Instant::now())) {
        Ok(Command::AcceptIncoming) if Instant::now() < expires_at => {
            job.publish(State::Transferring { progress: None })
        }
        Ok(Command::AcceptIncoming) | Err(RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "The time to accept these files ran out.",
        )),
        _ => Err(cancelled()),
    }
}

fn socket_timeouts(socket: &TcpStream, duration: Duration) -> io::Result<()> {
    socket.set_read_timeout(Some(duration))?;
    socket.set_write_timeout(Some(duration))
}

fn read_byte(stream: &mut (impl Read + ?Sized)) -> io::Result<u8> {
    let mut byte = [0];
    stream.read_exact(&mut byte)?;
    Ok(byte[0])
}

fn write_byte(stream: &mut (impl Write + ?Sized), byte: u8) -> io::Result<()> {
    stream.write_all(&[byte])?;
    stream.flush()
}

fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "Transfer cancelled.")
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn session_children_inherit_no_new_privileges_without_changing_caller() {
    let before = rustix::thread::no_new_privs().unwrap();
    let mut session = Session::new(|| {});
    session.start(State::Opening, |_, _| {
        assert!(rustix::thread::no_new_privs().unwrap());
        assert!(
            thread::spawn(rustix::thread::no_new_privs)
                .join()
                .unwrap()
                .unwrap()
        );
        Ok(String::new())
    });
    session.worker.take().unwrap().join().unwrap();
    assert!(matches!(
        session.snapshot(),
        State::Finished { success: true, .. }
    ));
    assert_eq!(rustix::thread::no_new_privs().unwrap(), before);
}
