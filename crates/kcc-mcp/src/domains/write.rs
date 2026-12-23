//! `kcc_<area>_write`: typed writes through the curated domain planners and `ChangeSet`.

mod apps;
mod clients;
mod common;
pub(crate) mod dispatch;
mod dns;
mod dyndns;
pub(super) mod entware;
pub(super) mod entware_ssh;
mod filtering;
mod housekeeping;
mod interfaces;
mod jobs;
mod keendns_access;
mod monitor;
mod nat;
mod ntce;
mod nvox;
mod routing;
mod segments;
mod services;
mod speed;
mod storage;
mod system;
mod vpn;
mod vpn_servers;
mod wan;
mod wifi;
