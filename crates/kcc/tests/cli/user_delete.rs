//! `user delete` removes another account the principal may manage, confirmed by its name.

use core::error::Error;

use kcc_app::{
    accounts::UsersDocument,
    permissions::{Permission, Role, RolesDocument},
    persist::StateStore,
};

use super::support::{Env, TestResult};

/// The names of the stored accounts.
fn names(env: &Env) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(StateStore::open(&env.state_dir())?
        .read::<UsersDocument>()?
        .unwrap_or_default()
        .users
        .into_iter()
        .map(|user| user.username)
        .collect())
}

/// Todo 49: an account is deleted only with `--confirm-destructive <name>`; an unknown name,
/// one's own account and the last administrator are refused and stay.
#[test]
fn an_account_is_deleted_by_its_confirmed_name() -> TestResult {
    let env = Env::new("")?;
    let file = env.write("new.password", &"new-pass-".repeat(2))?;
    let password = file.to_str().ok_or("non-UTF-8 path")?;
    for (name, role) in [("alice", "admin"), ("bob", "viewer"), ("tester", "viewer")] {
        let added = env.kcc(&[
            "--password-file",
            password,
            "user",
            "add",
            name,
            "--role",
            role,
        ])?;
        assert_eq!(added.code, 0_i32, "{name}: {added:?}");
    }

    let unconfirmed = env.kcc(&["user", "delete", "bob"])?;
    let wrong = env.kcc(&["--confirm-destructive", "alice", "user", "delete", "bob"])?;
    let unknown = env.kcc(&["--confirm-destructive", "carol", "user", "delete", "carol"])?;
    let own = env.kcc(&[
        "--confirm-destructive",
        "tester",
        "user",
        "delete",
        "tester",
    ])?;
    let last = env.kcc(&["--confirm-destructive", "alice", "user", "delete", "alice"])?;

    assert_eq!(unconfirmed.code, 10_i32, "{unconfirmed:?}");
    assert_eq!(wrong.code, 10_i32, "{wrong:?}");
    assert_eq!(unknown.code, 2_i32, "{unknown:?}");
    assert_eq!(own.code, 10_i32, "{own:?}");
    assert_eq!(last.code, 10_i32, "{last:?}");
    assert_eq!(names(&env)?, ["alice", "bob", "tester"]);

    let deleted = env.kcc(&["--confirm-destructive", "bob", "user", "delete", "bob"])?;

    assert_eq!(deleted.code, 0_i32, "{deleted:?}");
    assert_eq!(names(&env)?, ["alice", "tester"]);
    Ok(())
}

/// Todo 49: a principal cannot delete an account whose role it does not dominate.
#[test]
fn an_account_of_a_stronger_role_is_not_deleted() -> TestResult {
    let admin = Env::new("")?;
    let file = admin.write("new.password", &"new-pass-".repeat(2))?;
    let password = file.to_str().ok_or("non-UTF-8 path")?;
    // A second administrator, so that the last-administrator rule cannot be what refuses.
    for name in ["alice", "dave"] {
        let added = admin.kcc(&[
            "--password-file",
            password,
            "user",
            "add",
            name,
            "--role",
            "admin",
        ])?;
        assert_eq!(added.code, 0_i32, "{name}: {added:?}");
    }
    let mut roles = RolesDocument::default();
    roles.roles.push(Role::new(
        "keymaster".to_owned(),
        [Permission::ManageUsers, Permission::Read],
        vec!["*".to_owned()],
    ));
    StateStore::open(&admin.state_dir())?.write(&roles)?;
    admin.write_config("[cli]\nrole = \"keymaster\"\n")?;

    let refused = admin.kcc(&["--confirm-destructive", "alice", "user", "delete", "alice"])?;

    assert_eq!(refused.code, 10_i32, "{refused:?}");
    assert_eq!(names(&admin)?, ["alice", "dave"]);
    Ok(())
}
