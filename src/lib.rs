#![deny(unsafe_code)]
#![deny(clippy::undocumented_unsafe_blocks)]

pub(crate) mod binding;
pub mod cli;
pub mod daemon;
pub(crate) mod ip_guard;
pub mod ipc;
pub mod json_strict;
#[allow(unsafe_code)]
pub mod os;
pub(crate) mod policy_core;
pub(crate) mod route;
pub(crate) mod service;
pub mod storage;
pub(crate) mod traffic;
pub(crate) mod traffic_core;
pub(crate) mod transport;
pub(crate) mod work;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
