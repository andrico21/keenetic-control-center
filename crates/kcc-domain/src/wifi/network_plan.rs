//! Plans for the Wi-Fi networks, the `mws wlan` groups: a switch, the 802.11r mobility domain
//! and key, adding a network and removing one.
//!
//! A line that names a group the router does not list would create it, so every plan but the
//! addition first reads the networks and refuses an id the router does not list; the
//! addition refuses an id it does. Each line is read back from the running configuration,
//! which keeps a group as a context: the exact line under its exact id.

use alloc::{format, vec};
use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeResult, CliCommand as ValidatedCli, VerificationSpec},
};
use kcc_catalog::Risk;
use kcc_rci::ObjectName;
use secrecy::SecretString;
use serde_json::{Value, json};

use super::{
    MobilityDomain, Network, NetworkSwitch,
    network_add::{self, NetworkAddError},
    network_add_plan,
    network_spec::NetworkSpec,
    networks::read,
    plan::bound,
};
use crate::{ChangeOp, DomainError, Result, RouterCtx, interfaces, planning, planning::validate};

/// The network `id`, as the router lists it.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no network of that id, and the
/// read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
async fn listed(router: &RouterCtx, id: &ObjectName) -> Result<Network> {
    let networks = read(router).await?;
    planning::only(
        networks
            .into_iter()
            .filter(|network| network.id == id.as_str()),
    )
}

/// The body of a switch command: empty to turn it on, `no` to turn it off.
fn switch_body(enabled: bool) -> Value {
    if enabled {
        json!({})
    } else {
        json!({"no": true})
    }
}

/// The text `no ` when `positive` is false, else nothing.
const fn negation(positive: bool) -> &'static str {
    if positive { "" } else { "no " }
}

/// Plans a switch of the network `id` on or off.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no network of that id,
/// [`DomainError::Validation`] when the router's catalog lacks the command, and the read's
/// error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_network_switch(
    router: &RouterCtx,
    id: &ObjectName,
    switch: NetworkSwitch,
    enabled: bool,
) -> Result<ChangeOp> {
    drop(listed(router, id).await?);
    let validated = validate(router, switch.path(), &switch_body(enabled))?;
    let line = format!("{}mws wlan {id} {}", negation(enabled), switch.words());
    Ok(bound(ValidatedCli::new(line, validated)?))
}

/// Plans the 802.11r mobility domain of the network `id`: `Some` sets it, `None` clears it.
///
/// # Errors
///
/// As [`plan_network_switch`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_network_mobility_domain(
    router: &RouterCtx,
    id: &ObjectName,
    domain: Option<&MobilityDomain>,
) -> Result<ChangeOp> {
    drop(listed(router, id).await?);
    let (body, tail) = domain.map_or_else(
        || (json!({"no": true}), String::new()),
        |set| (json!({"mdid": set.as_str()}), format!(" {}", set.as_str())),
    );
    let validated = validate(router, "mws wlan ft mdid", &body)?;
    let line = format!("{}mws wlan {id} ft mdid{tail}", negation(domain.is_some()));
    Ok(bound(ValidatedCli::new(line, validated)?))
}

/// Plans the 802.11r key of the network `id`: `Some` sets it, held only in protected storage
/// and read back as stored and different from the one before; `None` clears it.
///
/// # Errors
///
/// As [`plan_network_switch`], and [`DomainError::Validation`] for a key that is empty, over
/// 256 bytes or holds a control character.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_network_ft_key(
    router: &RouterCtx,
    id: &ObjectName,
    key: Option<SecretString>,
) -> Result<ChangeOp> {
    drop(listed(router, id).await?);
    let Some(secret) = key else {
        let validated = validate(router, "mws wlan ft iapp key", &json!({"no": true}))?;
        return Ok(bound(ValidatedCli::new(
            format!("no mws wlan {id} ft iapp key"),
            validated,
        )?));
    };
    let validated = router
        .catalog
        .validate_secret("mws wlan ft iapp key", "key", secret)
        .map_err(|issues| DomainError::Validation { issues })?;
    let mut operation = ChangeOp::new(
        Vec::new(),
        vec![VerificationSpec::replaced(format!(
            "mws wlan {id} ft iapp key"
        ))],
        Risk::Write,
        Permission::Write,
        false,
    );
    operation.push(
        ValidatedCli::from_template(validated, &format!("mws wlan {id} ft iapp key {{/key}}"))
            .map_err(|_error| DomainError::InvalidCliToken)?,
    );
    Ok(operation)
}

/// Plans a new network: its group, name, password, security, segment, bands and enabling.
///
/// The plan is what [`apply_network_add`] sends, as two changes: the risk and permission of
/// the addition and the lines of both.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when a field breaks a rule (an id of letters, digits,
/// `-` and `_`; a name of 1 to 32 bytes; a password of 8 to 63 printable ASCII characters or
/// 64 hexadecimal digits), the router already lists a network the id (up to letter case and
/// leading zeros) or the name clashes with, the segment is not a bridge the router lists or
/// the catalog refuses a line, [`DomainError::InvalidCliToken`] for a name that is not one
/// safe CLI word, and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan_network_add(router: &RouterCtx, spec: &NetworkSpec) -> Result<ChangeOp> {
    Ok(network_add_plan::plan(router, spec).await?.whole())
}

/// Adds the network `spec` describes, as the plan of [`plan_network_add`] and the removal of
/// a network that fails to be made.
///
/// The group, name, password, security, segment and bands are one change, read back; the
/// network is enabled, as a second change, only once that is verified, and read back against
/// everything the build set. A change that fails, by the router's refusal or a read-back that
/// does not show the lines, is followed by the removal of the network when the router lists it
/// still holding the name, segment and security that were set.
///
/// # Errors
///
/// Returns [`NetworkAddError::Domain`] for what [`plan_network_add`] refuses, and otherwise
/// the error that says what is left on the router: [`NetworkAddError::NotCreated`],
/// [`NetworkAddError::Removed`], [`NetworkAddError::NotRemoved`], [`NetworkAddError::NotOurs`]
/// or [`NetworkAddError::Unread`].
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// removal never runs.
#[inline]
pub async fn apply_network_add(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    spec: &NetworkSpec,
) -> CoreResult<CliChangeResult, NetworkAddError> {
    network_add::apply(changes, router, spec).await
}

/// The plan of the removal of the network `id`, whatever its risk.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the router's catalog lacks the command.
pub(super) fn removal(router: &RouterCtx, id: &ObjectName) -> Result<ChangeOp> {
    let validated = validate(router, "mws wlan", &json!({"id": id.as_str(), "no": true}))?;
    Ok(bound(ValidatedCli::new(
        format!("no mws wlan {id}"),
        validated,
    )?))
}

/// Plans removing the network `id`.
///
/// The router must list it. The change is a management change, with the recovery bracket,
/// when the segment the network is bound to may carry kcc's own connection, as for disabling
/// an access point; a network bound to no segment the router reports fails closed.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no network of that id,
/// [`DomainError::Validation`] when the router's catalog lacks the command, and the read's
/// error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan_network_remove(router: &RouterCtx, id: &ObjectName) -> Result<ChangeOp> {
    let network = listed(router, id).await?;
    let risk = match network
        .segment
        .as_deref()
        .and_then(|segment| segment.parse::<ObjectName>().ok())
    {
        Some(segment) => interfaces::detect_management(router, &segment)
            .await?
            .risk(),
        None => Risk::Management,
    };
    let mut operation = removal(router, id)?;
    operation.risk = risk;
    Ok(operation)
}
