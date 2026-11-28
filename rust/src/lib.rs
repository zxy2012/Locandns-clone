//! LocalDNS clone (Rust port of localdns.py).
//!
//! Behavior parity with the Python version:
//! - Listed clients: realip match -> foreign DoH (real IPs); else -> proxy upstream (FakeIP).
//! - Unlisted clients: direct upstreams (unless listed_proxy_only is off).
//! - PCDN: name in PCDN list AND matching PCDN IPv4 rule -> A empty; IPv6 rule -> AAAA empty.
//! - Ad subscriptions: matched names return empty (separate from manual PCDN list).
//! - Panel edits hot-reload without restart.

pub mod config;
pub mod dns;
pub mod panel;
pub mod rules;
pub mod server;
pub mod util;

pub use config::Config;
pub use server::Server;
