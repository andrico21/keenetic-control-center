//! The IPv6 pinholes of one router.
//!
//! A pinhole lets traffic from outside reach one host of the local network, named by its MAC
//! address, on a protocol and ports (or on every one). Pinholes are added and removed one at a
//! time through the pinhole domain, which refuses an unlisted interface, a duplicate and a removal
//! another pinhole extends before anything is sent, and reads the change back.
//!
//! Routes (route table: `Read` and the router scope; every change opens its operation through the
//! kit, which re-checks the operation's permissions and audits the change):
//!
//! - `GET /ui/r/{router}/nat/ipv6`: the pinholes; `GET|POST .../nat/ipv6/new`;
//!   `GET|POST .../nat/ipv6/remove?mac=&protocol=&interface=&port=&end=`.

mod actions;
mod views;
pub(crate) mod wiring;
