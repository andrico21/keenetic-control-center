//! The table of the options kcc offers, below the telephony node.
//!
//! Every row is one catalog command: the table is checked against the catalog (each row's path
//! exists and names the arguments the row does) and against the catalog's own list of `nvox`
//! commands (each command is a row or is listed as not offered, with its reason). The bounds are
//! kcc's own: the catalog types a number as a plain integer.

mod shared;
mod sip;
mod station;

use super::spec::Spec;

/// Every option, the phone station's first.
#[inline]
pub(super) fn all() -> impl Iterator<Item = &'static Spec> {
    station::STATION
        .iter()
        .chain(shared::SHARED)
        .chain(sip::SIP_LINE)
}
