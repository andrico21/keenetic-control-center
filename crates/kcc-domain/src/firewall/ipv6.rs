//! IPv6 access lists and their bindings.
//!
//! The router's `ipv6 access-list` and `interface ipv6 access-group` lines are read from the
//! running configuration and changed through the catalog-validated planners of [`change`].

pub mod change;
pub(crate) mod line;
pub mod model;
pub mod read;
