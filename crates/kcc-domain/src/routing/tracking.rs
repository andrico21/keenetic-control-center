//! VRRP tracking objects (`track ip-routing`, `track list-boolean`) and their attachment to
//! a VRRP group (`interface <name> vrrp group <group> track <object> decrement <n>`).
//!
//! Every change is one CLI line, planned from what the router lists (exact spelling) and read
//! back from a fresh `show rc track` and `show rc interface`. The attachment and its removal
//! are management changes: a tracked object that goes down lowers a group's priority, which
//! can hand the group's address to another router, so they are confirmed and run under the
//! router's recovery timer.

pub mod apply;
pub mod model;
pub mod plan;
pub mod read;
