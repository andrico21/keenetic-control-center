//! USB options: the router's own named USB settings.
//!
//! Evidence (run-9 capture of a KN-1811 on 5.1.10): `show rc system set` answers `{system:
//! {set: {<name>: {value}}}}` (the router's own named settings, one of them about USB, each
//! with a `0` or `1` value) and `show rc system usb` `{system: {usb: [{port}]}}`. Catalog:
//! `system set <name> <value>`, which has a `no` form. (`system usb <port> power shutdown` is
//! not offered: its documented synopsis spells `system port <port> power shutdown`, so the
//! catalog cannot type a `system usb` line for it.) The setting names are the router's: kcc offers only the rows the router lists whose
//! name mentions USB, changes their value between `0` and `1`, and never takes a name from
//! its caller. A change makes the attached USB devices reconnect or lose power, so it is a
//! management change: it needs confirmation and runs under the fail-safe timer.

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::setting::{self, checked, without, words};
use crate::{ChangeOp, DomainError, Result, RouterCtx, cli_token, rc_nodes};

/// One of the router's named settings that mentions USB.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Setting {
    /// The router's name of the setting.
    pub name: String,
    /// Its value.
    pub value: Option<String>,
}

/// The USB options of the router.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Usb {
    /// The USB settings the router lists.
    pub settings: Vec<Setting>,
    /// The ports the router lists in its configuration.
    pub ports: Vec<String>,
}

/// Whether a router setting name is a USB setting.
fn mentions_usb(name: &str) -> bool {
    name.to_ascii_lowercase().contains("usb")
}

/// Reads the USB options.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Usb> {
    let mut nodes = rc_nodes::read(
        router,
        &[
            ("system", json!({"set": {}})),
            ("system", json!({"usb": {}})),
        ],
    )
    .await?
    .into_iter();
    let (set, usb) = (nodes.next().flatten(), nodes.next().flatten());
    let settings = set
        .as_ref()
        .and_then(|system| system.get("set"))
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(name, _entry)| mentions_usb(name))
        .map(|(name, entry)| Setting {
            name: name.clone(),
            value: entry.get("value").map(|value| {
                value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned)
            }),
        })
        .collect();
    Ok(Usb {
        settings,
        ports: usb
            .as_ref()
            .and_then(|system| system.get("usb"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|row| row.get("port").and_then(Value::as_str))
            .map(str::to_owned)
            .collect(),
    })
}

/// The USB setting `name`, which the router lists with a `0` or `1` value.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no USB setting of that name.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
async fn listed(router: &RouterCtx, name: &str) -> Result<Setting> {
    cli_token::validate(name)?;
    read(router)
        .await?
        .settings
        .into_iter()
        .find(|setting| setting.name == name)
        .filter(|setting| matches!(setting.value.as_deref(), Some("0" | "1")))
        .ok_or(DomainError::ItemAbsent)
}

/// Plans giving the USB setting `name` the value `on` (`1`) or off (`0`).
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such USB setting with a
/// `0` or `1` value (nothing is sent), [`DomainError::Validation`] when the catalog refuses
/// the line, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_mode(router: &RouterCtx, name: &str, on: bool) -> Result<ChangeOp> {
    let setting = listed(router, name).await?;
    let line = format!("system set {} {}", setting.name, u8::from(on));
    let lines = setting::running_lines(router).await?;
    let kept: Vec<Vec<String>> = setting::starting(&lines, &["system", "set"])
        .filter(|configured| configured.get(2).is_none_or(|other| other != &setting.name))
        .cloned()
        .collect();
    let mut operation = setting::plan(router, &line, Permission::Write)?;
    operation.risk = operation.risk.max(Risk::Management);
    checked(operation, &kept)
}

/// Plans returning the USB setting `name` to the router's default (`no system set <name>`),
/// leaving every other named setting as it is.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such USB setting or keeps it
/// at its default (nothing is sent), and the read's or the catalog's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_mode_reset(router: &RouterCtx, name: &str) -> Result<ChangeOp> {
    let setting = listed(router, name).await?;
    let lines = setting::running_lines(router).await?;
    let own = words(&["system", "set", &setting.name]);
    if setting::starting(&lines, &["system", "set", &setting.name])
        .next()
        .is_none()
    {
        return Err(DomainError::ItemAbsent);
    }
    let mut operation = setting::plan(router, &format!("no {}", own.join(" ")), Permission::Write)?;
    operation.risk = operation.risk.max(Risk::Management);
    let kept: Vec<Vec<String>> = setting::starting(&lines, &["system", "set"])
        .filter(|line| !line.starts_with(&own))
        .cloned()
        .collect();
    Ok(without(operation, &own, &kept))
}
