//! The `roles.json` schema 1 -> 2 upgrade: stored roles that held `write` gain `diagnostics`.

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::missing_errors_doc,
    reason = "test assertions deliberately panic and are not rendered API documentation"
)]
mod tests {
    use core::{error::Error, iter::repeat_with};
    use std::{fs, path::Path, thread::scope};

    use kcc_app::{
        permissions::{
            Permission, RolesDocument, built_in_roles, load_roles, migration::migrate_roles,
        },
        persist::StateStore,
    };
    use serde_json::json;
    use tempfile::TempDir;

    type TestResult = Result<(), Box<dyn Error>>;

    /// A schema 1 file: `reader`, `writer`, `solo` (write only), `wiper` (destructive only)
    /// and `others`, `saver`, `mover` (permissions other than write).
    fn plant_v1(dir: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
        let scope = json!(["*"]);
        let document = json!({
            "schema": 1_u32,
            "roles": [
                {"name": "reader", "permissions": ["read"], "router_scope": scope},
                {"name": "writer", "permissions": ["read", "write"], "router_scope": scope},
                {"name": "solo", "permissions": ["write"], "router_scope": scope},
                {"name": "wiper", "permissions": ["destructive"], "router_scope": scope},
                {"name": "others", "permissions": ["read", "save", "migrate"], "router_scope": scope},
                {"name": "saver", "permissions": ["save"], "router_scope": scope},
                {"name": "mover", "permissions": ["manage_mcp", "raw_rci"], "router_scope": scope},
            ],
        });
        fs::create_dir_all(dir)?;
        let bytes = serde_json::to_vec_pretty(&document)?;
        fs::write(dir.join("roles.json"), &bytes)?;
        Ok(bytes)
    }

    fn holds_diagnostics(store: &StateStore, name: &str) -> Result<bool, Box<dyn Error>> {
        Ok(load_roles(store)?
            .iter()
            .find(|role| role.name == name)
            .ok_or("role missing")?
            .grants(Permission::Diagnostics))
    }

    fn backups(dir: &Path) -> Result<usize, Box<dyn Error>> {
        Ok(fs::read_dir(dir)?
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("pre-migration-1-")
            })
            .count())
    }

    /// Exactly the stored roles that held `write` gain `diagnostics`; nothing else moves.
    #[test]
    fn stored_roles_holding_write_gain_diagnostics_and_nothing_else_changes() -> TestResult {
        let temp = TempDir::new()?;
        let dir = temp.path().join("state");
        drop(plant_v1(&dir)?);
        let store = StateStore::open(&dir)?;
        let roles = load_roles(&store)?;
        let permissions = |name: &str| {
            roles
                .iter()
                .find(|role| role.name == name)
                .map(|role| role.permissions.clone())
        };
        assert!(!holds_diagnostics(&store, "reader")?);
        assert!(holds_diagnostics(&store, "writer")?);
        assert!(holds_diagnostics(&store, "solo")?);
        assert!(!holds_diagnostics(&store, "wiper")?);
        for other in ["others", "saver", "mover"] {
            assert!(
                !holds_diagnostics(&store, other)?,
                "{other} holds no write and gains nothing"
            );
        }
        assert_eq!(
            permissions("writer"),
            Some([Permission::Read, Permission::Write, Permission::Diagnostics].into())
        );
        assert_eq!(
            permissions("wiper"),
            Some([Permission::Destructive].into()),
            "a role without write is untouched"
        );
        for built_in in built_in_roles() {
            assert_eq!(
                roles.iter().find(|role| role.name == built_in.name),
                Some(&built_in),
                "built-in roles are unchanged"
            );
        }
        Ok(())
    }

    /// The file is upgraded once with a backup; a second run changes no byte and makes no backup.
    #[test]
    fn the_upgrade_rewrites_the_file_once_with_a_backup_then_is_a_no_op() -> TestResult {
        let temp = TempDir::new()?;
        let dir = temp.path().join("state");
        let before = plant_v1(&dir)?;
        let store = StateStore::open(&dir)?;
        migrate_roles(&store)?;
        let upgraded = fs::read(dir.join("roles.json"))?;
        let value: serde_json::Value = serde_json::from_slice(&upgraded)?;
        assert_eq!(value.pointer("/schema"), Some(&json!(2_u32)));
        assert_eq!(
            value.pointer("/roles/1/permissions"),
            Some(&json!(["read", "write", "diagnostics"]))
        );
        assert_eq!(backups(&dir)?, 1, "one pre-migration backup");
        let backup = fs::read_dir(&dir)?
            .filter_map(Result::ok)
            .find(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("pre-migration-1-")
            })
            .ok_or("backup missing")?;
        assert_eq!(fs::read(backup.path().join("roles.json"))?, before);
        // A write would now fail on the planted directory: the second run must not write.
        fs::create_dir_all(dir.join(".roles.json.tmp"))?;
        migrate_roles(&store)?;
        drop(load_roles(&store)?);
        assert_eq!(
            fs::read(dir.join("roles.json"))?,
            upgraded,
            "second run is byte-identical"
        );
        assert_eq!(backups(&dir)?, 1, "no second backup");
        Ok(())
    }

    /// A permission removed after the upgrade stays removed: the upgrade never re-grants.
    #[test]
    fn a_diagnostics_permission_removed_after_the_upgrade_stays_removed() -> TestResult {
        let temp = TempDir::new()?;
        let dir = temp.path().join("state");
        drop(plant_v1(&dir)?);
        let store = StateStore::open(&dir)?;
        migrate_roles(&store)?;
        store.update(|document: &mut RolesDocument| {
            for role in &mut document.roles {
                let _removed = role.permissions.remove(&Permission::Diagnostics);
            }
        })?;
        migrate_roles(&store)?;
        assert!(!holds_diagnostics(&store, "writer")?);
        let saved: serde_json::Value = serde_json::from_slice(&fs::read(dir.join("roles.json"))?)?;
        assert_eq!(saved.pointer("/schema"), Some(&json!(2_u32)));
        Ok(())
    }

    /// A newer schema is refused with a clear error and the file is not touched.
    #[test]
    fn a_newer_roles_schema_is_refused_and_left_untouched() -> TestResult {
        let temp = TempDir::new()?;
        let dir = temp.path().join("state");
        fs::create_dir_all(&dir)?;
        let newer = br#"{"schema":3,"roles":[]}"#;
        fs::write(dir.join("roles.json"), newer)?;
        let store = StateStore::open(&dir)?;
        for refusal in [
            migrate_roles(&store).err().map(|error| error.to_string()),
            load_roles(&store).err().map(|error| error.to_string()),
        ] {
            let text = refusal.ok_or("a newer schema must be refused")?;
            assert!(
                text.contains("roles.json has schema 3, newer than the supported 2"),
                "{text}"
            );
        }
        assert_eq!(fs::read(dir.join("roles.json"))?, newer);
        Ok(())
    }

    /// A crash between the temp write and the rename leaves a partial temp file beside the
    /// old `roles.json`: the old file stays valid and readable, and the next upgrade replaces
    /// the leftover and completes.
    #[test]
    fn a_crash_between_temp_write_and_rename_leaves_the_old_file_valid() -> TestResult {
        let temp = TempDir::new()?;
        let dir = temp.path().join("state");
        let before = plant_v1(&dir)?;
        fs::write(dir.join(".roles.json.tmp"), br#"{"schema":2,"roles":[{"na"#)?;
        let store = StateStore::open(&dir)?;
        assert_eq!(fs::read(dir.join("roles.json"))?, before, "old file intact");
        assert!(
            holds_diagnostics(&store, "writer")?,
            "readable and upgraded in memory"
        );
        migrate_roles(&store)?;
        let upgraded: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("roles.json"))?)?;
        assert_eq!(upgraded.pointer("/schema"), Some(&json!(2_u32)));
        assert!(!dir.join(".roles.json.tmp").exists(), "leftover replaced");
        Ok(())
    }

    /// A rewrite that keeps failing is retried at every start and adds no backup directory.
    #[test]
    fn a_failed_rewrite_retried_at_every_start_keeps_one_backup() -> TestResult {
        let temp = TempDir::new()?;
        let dir = temp.path().join("state");
        let before = plant_v1(&dir)?;
        fs::create_dir_all(dir.join(".roles.json.tmp"))?;
        let store = StateStore::open(&dir)?;
        for _start in 0_u8..3 {
            assert!(migrate_roles(&store).is_err(), "the write cannot publish");
        }
        assert_eq!(
            fs::read(dir.join("roles.json"))?,
            before,
            "old file untouched"
        );
        assert_eq!(backups(&dir)?, 1, "retries reuse the backup");
        fs::remove_dir(dir.join(".roles.json.tmp"))?;
        migrate_roles(&store)?;
        assert_eq!(backups(&dir)?, 1, "the completing run reuses it too");
        Ok(())
    }

    /// A role saved by the new binary names `diagnostics` at schema 2.
    #[test]
    fn a_role_saved_after_the_upgrade_names_diagnostics_at_schema_two() -> TestResult {
        let temp = TempDir::new()?;
        let dir = temp.path().join("state");
        drop(plant_v1(&dir)?);
        let store = StateStore::open(&dir)?;
        store.update(|_document: &mut RolesDocument| ())?;
        let text = fs::read_to_string(dir.join("roles.json"))?;
        assert!(text.contains("\"schema\": 2") && text.contains("\"diagnostics\""));
        Ok(())
    }

    /// Loaders racing on one schema 1 file (each with its own store, as separate processes
    /// have) upgrade it once: one backup, one valid schema 2 file.
    #[test]
    fn racing_loaders_upgrade_the_file_once() -> TestResult {
        for _round in 0_u8..20 {
            let temp = TempDir::new()?;
            let dir = temp.path().join("state");
            drop(plant_v1(&dir)?);
            let outcomes = scope(|scope| {
                #[expect(
                    clippy::needless_collect,
                    reason = "every worker must be spawned before the first join"
                )]
                let workers: Vec<_> = repeat_with(|| {
                    scope.spawn(|| -> Result<(), String> {
                        let store = StateStore::open(&dir).map_err(|error| error.to_string())?;
                        migrate_roles(&store).map_err(|error| error.to_string())?;
                        load_roles(&store)
                            .map(drop)
                            .map_err(|error| error.to_string())
                    })
                })
                .take(8)
                .collect();
                workers
                    .into_iter()
                    .map(|worker| {
                        worker
                            .join()
                            .map_err(|_panic| "worker panicked".to_owned())?
                    })
                    .collect::<Vec<_>>()
            });
            assert_eq!(outcomes, vec![Ok(()); 8_usize]);
            assert_eq!(backups(&dir)?, 1, "one backup");
            let saved: serde_json::Value =
                serde_json::from_slice(&fs::read(dir.join("roles.json"))?)?;
            assert_eq!(saved.pointer("/schema"), Some(&json!(2_u32)));
        }
        Ok(())
    }
}
