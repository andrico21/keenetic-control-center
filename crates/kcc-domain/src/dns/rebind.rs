//! The DNS rebind protection: `[no] dns-proxy rebind-protect (auto | strict)`.
//!
//! The catalog gives the command no argument, since the two keywords are words of its
//! synopsis and `no` switches it off, so the validated body is empty, or `no`, and the
//! keyword is part of the line. `show rc dns-proxy` keeps the setting as the member
//! `rebind-protect` with the keyword set to `true` (captured as `{"auto": true}`), and no
//! member while the protection is off.

use alloc::format;

use kcc_app::workflow::VerificationSpec;
use serde_json::{Value, json};

use super::{RebindProtection, entries::resource};

/// The command of the protection.
const COMMAND: &str = "dns-proxy rebind-protect";

/// The keyword of `mode`; none when the protection is off.
const fn keyword(mode: RebindProtection) -> Option<&'static str> {
    match mode {
        RebindProtection::Auto => Some("auto"),
        RebindProtection::Strict => Some("strict"),
        RebindProtection::Off => None,
    }
}

/// The catalog body of `mode`: nothing to name, or `no`.
pub(super) fn body(mode: RebindProtection) -> Value {
    if keyword(mode).is_some() {
        json!({})
    } else {
        json!({"no": true})
    }
}

/// The line of `mode`.
pub(super) fn line(mode: RebindProtection) -> String {
    keyword(mode).map_or_else(
        || format!("no {COMMAND}"),
        |word| format!("{COMMAND} {word}"),
    )
}

/// The read-back of `mode`: the member of its keyword is `true`. Off has none of its own:
/// the check of its `no` line in the running configuration shows the line gone.
pub(super) fn verify(mode: RebindProtection) -> Vec<VerificationSpec> {
    keyword(mode)
        .map(|word| {
            VerificationSpec::new(
                resource(&["dns-proxy"]),
                format!("/rebind-protect/{word}"),
                json!(true),
            )
        })
        .into_iter()
        .collect()
}
