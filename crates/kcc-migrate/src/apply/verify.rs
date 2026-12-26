//! Normalized configuration and health verification.

use alloc::collections::BTreeSet;
use core::str::from_utf8;

use kcc_app::workflow::reports_account_passwords;
use kcc_config::config_text::{Ast, flatten};
use kcc_rci::{ConfigKind, RciBody, RciClient, RciPath, SecretBytes};
use secrecy::ExposeSecret as _;
use serde_json::Value;

use super::{Applier, ApplyError, ApplyWarning, WireGuardPublicKey, normalize};
use crate::{
    management,
    refusal::PathKind,
    source::{SourceConfig, md5_hex},
};

/// Checks every planned addition and removal against canonical running configuration.
///
/// # Errors
/// Returns read-back, missing-line, or health-check failures.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, verification only reads router state.
pub(super) async fn run(applier: &mut Applier) -> Result<(), ApplyError> {
    let client = applier.changes.client();
    let bytes = client
        .download_config(ConfigKind::Running)
        .await
        .map_err(|_error| ApplyError::Unreachable)?;
    let source = SourceConfig::read(bytes.expose_secret(), PathKind::Router, None)
        .map_err(|_error| ApplyError::Verification)?;
    let actual = flatten(&source.ast)
        .iter()
        .map(|line| normalize::line(&line.to_string()))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let mut expected = applier
        .plan
        .expected_lines
        .iter()
        .map(|line| normalize::line(line.expose_secret()))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let baseline = SourceConfig::read(applier.baseline.expose_secret(), PathKind::Router, None)
        .map_err(|_error| ApplyError::Verification)?;
    let original_lines = flatten(&baseline.ast)
        .iter()
        .map(|line| normalize::line(&line.to_string()))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let bare_accounts =
        unreported_passwords(applier, &client, &bytes, &actual, &mut expected).await?;
    let unexpected = actual
        .difference(&expected)
        .filter(|line| !original_lines.contains(*line) && !bare_accounts.contains(*line))
        .any(|line| {
            !(applier.options.admin_password.is_some()
                && line.starts_with("user admin password stored "))
        });
    if unexpected {
        return Err(ApplyError::Verification);
    }
    if !expected.is_subset(&actual) {
        return Err(ApplyError::Verification);
    }
    let replaced = expected
        .iter()
        .map(|line| normalize::identity(line))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let pruned = applier
        .plan
        .phases
        .prune
        .iter()
        .filter_map(|line| line.expose_command().strip_prefix("no "))
        .map(normalize::line)
        .collect::<Result<BTreeSet<_>, _>>()?;
    for missing in original_lines.difference(&actual) {
        if !pruned.contains(missing) && !replaced.contains(&normalize::identity(missing)?) {
            return Err(ApplyError::Verification);
        }
    }
    for line in &applier.plan.phases.prune {
        if let Some(removed) = line.expose_command().strip_prefix("no ")
            && actual.contains(&normalize::line(removed)?)
        {
            return Err(ApplyError::Verification);
        }
    }
    health(applier, &client).await?;
    collect_wireguard_public_keys(applier, &client).await?;
    applier.report.residual_count = actual.difference(&expected).count();
    applier.report.residual = actual
        .difference(&expected)
        .map(|_line| "<redacted>".to_owned())
        .collect();
    applier.report.verified = true;
    Ok(())
}

/// Accounts whose password the target does not report, as their bare `user <name>` lines.
///
/// A target that reports no account password (KeeneticOS 5.2.2) never lists the ones it
/// accepted: their lines are taken out of `expected` and said to be not read back. An account
/// without tags is then listed as its bare line.
///
/// # Errors
///
/// Returns verification failure when the target does not list one of those accounts, or when
/// whether it reports passwords cannot be read.
// NOT cancel-safe: it only reads router state, but it may sign in first, and a sign-in dropped
// mid-way can leave an orphaned router session.
async fn unreported_passwords(
    applier: &mut Applier,
    client: &RciClient,
    running: &SecretBytes,
    actual: &BTreeSet<String>,
    expected: &mut BTreeSet<String>,
) -> Result<BTreeSet<String>, ApplyError> {
    let is_password =
        |line: &String| line.starts_with("user ") && line.contains(" password stored ");
    if !expected.iter().any(is_password) {
        return Ok(BTreeSet::new());
    }
    let configurations = [applier.baseline.expose_secret(), running.expose_secret()]
        .map(|text| from_utf8(text).map_err(|_error| ApplyError::Verification));
    let [before, after] = configurations;
    if reports_account_passwords(client, &[before?, after?])
        .await
        .map_err(|_error| ApplyError::Verification)?
    {
        return Ok(BTreeSet::new());
    }
    let accounts = expected
        .iter()
        .filter(|line| is_password(line))
        .filter_map(|line| {
            line.split_once(" password ")
                .map(|(user, _)| user.to_owned())
        })
        .collect::<BTreeSet<_>>();
    let listed = |account: &String| {
        actual.iter().any(|line| {
            line.strip_prefix(account.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
        })
    };
    if !accounts.iter().all(listed) {
        return Err(ApplyError::Verification);
    }
    expected.retain(|line| !is_password(line));
    applier
        .report
        .warnings
        .push(ApplyWarning::PasswordsNotReadBack);
    Ok(accounts)
}

/// Collects public identities only for keys explicitly regenerated by this plan.
///
/// # Errors
/// Returns verification failure when the target does not report a generated public key.
// NOT cancel-safe: it only reads `show interface`; the keys are recorded without another await, but
// it may sign in first, and a sign-in dropped mid-way can leave an orphaned router session.
async fn collect_wireguard_public_keys(
    applier: &mut Applier,
    client: &RciClient,
) -> Result<(), ApplyError> {
    let interfaces = applier
        .plan
        .phases
        .additive
        .iter()
        .filter(|line| line.reason_key == "preset-wireguard-regenerate")
        .filter_map(|line| line.expose_command().split_whitespace().nth(1))
        .collect::<BTreeSet<_>>();
    if interfaces.is_empty() {
        return Ok(());
    }
    let path =
        RciPath::from_segments(["show", "interface"]).map_err(|_error| ApplyError::Validation)?;
    let RciBody::Json(response) = client
        .get(&path, &())
        .await
        .map_err(|_error| ApplyError::Verification)?
    else {
        return Err(ApplyError::Verification);
    };
    for interface in interfaces {
        let public_key = response
            .value
            .get(interface)
            .and_then(public_key)
            .ok_or(ApplyError::Verification)?;
        applier
            .report
            .wireguard_public_keys
            .push(WireGuardPublicKey {
                interface: interface.to_owned(),
                public_key: public_key.to_owned(),
            });
    }
    Ok(())
}

/// The public key a `show interface` entry reports: under `wireguard` as a 5.1.10 router
/// gives it, or directly in the entry.
fn public_key(entry: &Value) -> Option<&str> {
    entry
        .pointer("/wireguard/public-key")
        .or_else(|| entry.get("public-key"))
        .and_then(Value::as_str)
}

/// Requires an active link on the interface carrying the management address, when one
/// carries it, and records Internet reachability without requiring it.
///
/// # Errors
/// Returns [`ApplyError::Verification`] when the interface list cannot be read or the
/// management interface's link is not up.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, health checks only read router state.
async fn health(applier: &mut Applier, client: &RciClient) -> Result<(), ApplyError> {
    let path = RciPath::from_segments(["show", "internet", "status"])
        .map_err(|_error| ApplyError::Validation)?;
    applier.report.internet = match client.get(&path, &()).await {
        Ok(RciBody::Json(reply)) => reply.value.get("internet").and_then(Value::as_bool),
        Ok(RciBody::Text(_) | _) | Err(_) => None,
    };
    let interface_path =
        RciPath::from_segments(["show", "interface"]).map_err(|_error| ApplyError::Validation)?;
    let RciBody::Json(interfaces) = client
        .get(&interface_path, &())
        .await
        .map_err(|_error| ApplyError::Verification)?
    else {
        return Err(ApplyError::Verification);
    };
    let management = management::carrying_interface(client, &interfaces.value);
    if let Some(name) = &management
        && interfaces
            .value
            .get(name)
            .and_then(|interface| interface.get("link"))
            .and_then(Value::as_str)
            != Some("up")
    {
        return Err(ApplyError::Verification);
    }
    applier.report.management_interface = management;
    Ok(())
}

/// Matches the planner's fallback fingerprint for headerless sources.
pub(super) fn normalized_digest(ast: &Ast) -> String {
    let lines = flatten(ast)
        .iter()
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();
    digest(&lines.into_iter().collect::<Vec<_>>().join("\n"))
}

/// Formats the MD5 used by router drift identities.
pub(super) fn digest(text: &str) -> String {
    md5_hex(text.as_bytes())
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use serde_json::json;

    use super::public_key;

    /// Todo 32: a regenerated WireGuard key is read where a 5.1.10 router reports it
    /// (`wireguard.public-key`) and where the previous shape put it.
    #[test]
    fn the_public_key_reads_from_either_shape() {
        let nested = json!({"type": "Wireguard", "wireguard": {"public-key": "router-key-1"}});
        let flat = json!({"type": "Wireguard", "public-key": "router-key-2"});
        assert_eq!(public_key(&nested), Some("router-key-1"));
        assert_eq!(public_key(&flat), Some("router-key-2"));
        assert_eq!(
            public_key(&json!({"wireguard": {"public-key": 7_u8}})),
            None
        );
    }
}
