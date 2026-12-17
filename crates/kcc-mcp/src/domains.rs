//! Curated domain tools: `kcc_<area>_read` and `kcc_<area>_write` for every area.

pub(crate) mod entware;
pub(crate) mod entware_ssh;
pub(crate) mod inventory;
pub(crate) mod read;
mod read_areas;
mod read_files;
mod read_monitor;
mod read_ntce;
mod read_nvox;
mod read_page;
pub(crate) mod routes;
pub(crate) mod table;
pub(crate) mod write;
