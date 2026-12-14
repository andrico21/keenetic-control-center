//! IPv6 pinholes: the `ipv6 static` lines that let traffic from outside reach one host of
//! the local network by its MAC address.
//!
//! A line is `ipv6 static [<protocol>] [<interface>] <mac> [<port> [through <end-port>]]`.
//! A pinhole is read from the running configuration and changed by its whole identity; a
//! pinhole is added and removed one line at a time, and a removal is sent only for a pinhole
//! the router lists exactly once and that no other listed pinhole extends.

pub mod change;
pub mod model;
pub mod read;
