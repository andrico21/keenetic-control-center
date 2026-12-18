//! The `Diagnostics` permission: who holds it by default and what a stored role keeps.

#![expect(
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::missing_errors_doc,
    reason = "test assertions deliberately panic and are not rendered API documentation"
)]

use core::error::Error;

use kcc_app::{
    permissions::{Permission, Role, RolesDocument, built_in_roles, load_roles},
    persist::StateStore,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

/// Diagnostics are their own permission.
///
/// The built-in `viewer` cannot start a diagnostic, `operator` keeps what it could do and
/// `admin` holds it; a custom role saved by this binary keeps only what its stored permission list names
/// (the schema 1 -> 2 upgrade of stored roles is in `roles_migration`).
#[test]
fn diagnostics_is_its_own_permission_held_by_operator_and_admin() -> TestResult {
    for role in built_in_roles() {
        assert_eq!(
            role.grants(Permission::Diagnostics),
            role.name != "viewer",
            "{}",
            role.name
        );
    }
    assert_eq!(
        serde_json::to_string(&Permission::Diagnostics)?,
        "\"diagnostics\"",
        "serde name"
    );
    let temp = TempDir::new()?;
    let state = StateStore::open(&temp.path().join("state"))?;
    let stored = Role::new(
        "writer".to_owned(),
        [Permission::Read, Permission::Write],
        vec!["*".to_owned()],
    );
    let mut document = RolesDocument::default();
    document.roles.push(stored);
    state.write(&document)?;
    let loaded = load_roles(&state)?;
    let writer = loaded
        .iter()
        .find(|role| role.name == "writer")
        .ok_or("custom role missing")?;
    assert!(
        !writer.grants(Permission::Diagnostics),
        "a role saved at the current schema is not granted diagnostics implicitly"
    );
    Ok(())
}
