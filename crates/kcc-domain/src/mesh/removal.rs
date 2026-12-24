//! Removing a mesh member (`no mws member <id>`), which the router returns to factory
//! defaults.
//!
//! The command without an argument clears the whole list, so the line is only built from the
//! id of a member the router lists.

use alloc::{format, vec};

use kcc_app::{
    permissions::Permission,
    workflow::{CliCommand, VerificationSpec},
};
use kcc_catalog::Risk;
use serde_json::{Value, json};

use super::plan::quoted;
use crate::{ChangeOp, DomainError, Result, RouterCtx, lenient, planning, read_show};

/// The members the read-back of a removal keeps an eye on besides the removed one.
const NEIGHBOURS: usize = 4;

/// The resource the member list is read from.
fn resource() -> Vec<String> {
    vec!["show".to_owned(), "mws".to_owned(), "member".to_owned()]
}

/// The key member (`cid` on 5.1.10, `id` on the older shape) and the id of a listed row.
fn keyed(row: &Value) -> Option<(&'static str, &str)> {
    ["cid", "id"]
        .into_iter()
        .find_map(|key| row.get(key).and_then(Value::as_str).map(|id| (key, id)))
}

/// Plans removing the mesh member `member`, named exactly by the id the router lists.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such member,
/// [`DomainError::ItemAmbiguous`] when it lists it twice, [`DomainError::InvalidCliToken`]
/// when the id cannot be one safe router CLI word, the read's errors, and
/// [`DomainError::Validation`] when the catalog refuses the request.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_remove(router: &RouterCtx, member: &str) -> Result<ChangeOp> {
    let answer: Value = read_show(&router.client, &["show", "mws", "member"]).await?;
    let listed = lenient::rows(&lenient::listed(&answer));
    let rows: Vec<(&'static str, &str)> = listed
        .as_array()
        .ok_or(DomainError::InvalidResponse)?
        .iter()
        .filter_map(keyed)
        .collect();
    let (key, id) = planning::only(rows.iter().filter(|(_, id)| *id == member)).copied()?;
    let body = json!({"member": id, "no": true});
    let validated = planning::validate(router, "mws member", &body)?;
    let command = CliCommand::new(
        format!("no mws member {}", quoted(&body, "member")?),
        validated,
    )?;
    let mut checks = vec![
        VerificationSpec::lacking(resource(), String::new(), json!({ key: id }))
            .keyed(vec![key.to_owned()]),
    ];
    checks.extend(
        rows.iter()
            .filter(|(_, other)| *other != id)
            .take(NEIGHBOURS)
            .map(|(other_key, other)| {
                VerificationSpec::holding(resource(), String::new(), json!({ *other_key: other }))
            }),
    );
    let mut operation = ChangeOp::new(
        Vec::new(),
        checks,
        Risk::Destructive,
        Permission::Destructive,
        false,
    );
    operation.push(command);
    Ok(operation)
}
