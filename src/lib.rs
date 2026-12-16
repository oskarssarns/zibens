//! Direct file sharing with a single-use, sender-approved encrypted connection.
#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
mod firewall;
mod invite;
mod network;
mod protocol;
mod security;
pub mod session;
mod transfer;
