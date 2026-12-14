//! The IPv6 firewall pages of one router.
//!
//! The IPv6 rules of every access list in the order the router checks them, the lists applied
//! to interfaces, and the pinholes UPnP clients opened (read only). Rules are added and removed
//! one at a time and a list is applied to an interface, or taken off it, as a change of its own,
//! so a rule never filters traffic before somebody applies its list. Every change is planned by
//! the IPv6 firewall domain, which refuses an unlisted name or a duplicate before anything is
//! sent and reads the change back.
//!
//! Routes (route table: `Read` and the router scope; every change opens its operation through
//! the kit, which re-checks the operation's permissions and audits the change; a change to the
//! traffic of the interface that carries kcc's connection asks first and runs inside the
//! fail-safe timer):
//!
//! - `GET /ui/r/{router}/firewall/ipv6`: the rules; `GET|POST .../firewall/ipv6/rule/new`;
//!   `GET|POST .../firewall/ipv6/rule/remove?list=&rule=`.
//! - `GET /ui/r/{router}/firewall/ipv6/bindings`: the lists applied to interfaces;
//!   `GET|POST .../firewall/ipv6/bind`, `GET|POST .../firewall/ipv6/unbind?interface=&list=&direction=`.
//! - `GET /ui/r/{router}/firewall/ipv6/upnp`: the pinholes UPnP clients opened.

mod bind;
mod forms;
pub(crate) mod grid;
mod grids;
mod removals;
mod views;
pub(crate) mod wiring;
