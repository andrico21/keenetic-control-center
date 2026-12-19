//! The `roles.json` schema upgrade: schema 2 grants `diagnostics` to every stored role
//! that held `write`.

use serde_json::{Map, Value};

use super::{PermissionError, Role, RolesDocument, load_roles};
use crate::persist::{Edit, Migration, StateDoc, StateError, StateStore};

impl StateDoc for RolesDocument {
    const FILE_NAME: &'static str = "roles.json";
    const SCHEMA: u32 = 2;
    const MIGRATIONS: &'static [Migration] = &[Migration::new(1, grant_diagnostics_to_writers)];
}

/// Schema 1 -> 2: a stored role that holds `write` gains `diagnostics`.
///
/// Before schema 2 a diagnostic start was a `write`-class action, so a role that could
/// start one keeps the ability. A role without `write` gains nothing, and a role that
/// already names `diagnostics` is left as it is, so applying the step twice is a no-op.
///
/// # Errors
///
/// A `roles` value that is not an array, or a role without a `permissions` array.
fn grant_diagnostics_to_writers(
    mut document: Map<String, Value>,
) -> Result<Map<String, Value>, String> {
    let Some(stored) = document.get_mut("roles") else {
        return Ok(document);
    };
    let roles = stored.as_array_mut().ok_or("\"roles\" is not an array")?;
    let mut widened = Vec::new();
    for role in roles {
        let role_name = role
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let permissions = role
            .get_mut("permissions")
            .and_then(Value::as_array_mut)
            .ok_or("a role has no \"permissions\" array")?;
        let holds = |name: &str| permissions.iter().any(|held| held.as_str() == Some(name));
        if holds("write") && !holds("diagnostics") {
            permissions.push(Value::from("diagnostics"));
            widened.push(role_name);
        }
    }
    if !widened.is_empty() {
        tracing::info!(
            roles = %widened.join(","),
            permission = "diagnostics",
            "roles.json upgraded to schema 2: roles holding write gained diagnostics"
        );
    }
    Ok(document)
}

/// Upgrades a `roles.json` of an older schema on disk, once.
///
/// The directory is copied to `pre-migration-<schema>-<ts>/` first and the file is then
/// replaced atomically. A file already at the current schema, or a missing one, is not
/// touched. [`super::load_roles`] and every other reader upgrade in memory the same way,
/// so this only makes the stored file catch up.
///
/// # Errors
///
/// [`StateError::SchemaTooNew`] for a file written by a newer release, or any other
/// state error of reading, backing up or writing it.
#[inline]
pub fn migrate_roles(store: &StateStore) -> Result<(), StateError> {
    store.update_if_changed(|_roles: &mut RolesDocument| Edit::Unchanged(()))
}

/// [`migrate_roles`], then [`load_roles`]: what every front end calls at start.
///
/// # Errors
///
/// As [`migrate_roles`] and [`load_roles`].
#[inline]
pub fn load_migrated_roles(store: &StateStore) -> Result<Vec<Role>, PermissionError> {
    migrate_roles(store)?;
    load_roles(store)
}
