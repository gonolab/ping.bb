//! Types shared by the ping.bb probe, API and CLI.
//!
//! Everything here is part of the wire format, so field names and limits are
//! a compatibility contract between components.

pub mod blocklist;
pub mod dns;
pub mod http;
pub mod location;
pub mod measurement;
pub mod mtr;
pub mod ping;
pub mod rate;
pub mod target;
pub mod traceroute;
pub mod version;
pub mod wire;
