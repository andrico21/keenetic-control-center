//! The file manager over MCP: `kcc_storage_write` makes directories, erases and copies files
//! and sets permission rows under the same gates as the Web and the CLI, and `kcc_system_read`
//! lists directories, shows a file's text (`Write` only) and reads the permission rows.
extern crate alloc;

#[expect(
    dead_code,
    reason = "the shared Entware tool helpers; this suite needs part of them"
)]
#[path = "entware_tools/helpers.rs"]
mod helpers;
#[expect(
    dead_code,
    reason = "the shared MCP session support; this suite needs part of it"
)]
#[path = "support/lab.rs"]
mod lab;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
mod tests {
    use kcc_app::permissions::{Permission, Role};
    use serde_json::{Value, json};

    use crate::{
        helpers::{every, lab_on, lines},
        lab::{Lab, TestResult, admin},
    };

    /// The storage write tool.
    const WRITE: &str = "kcc_storage_write";

    /// The file manager lines the router heard.
    fn heard(lab: &Lab) -> TestResult<Vec<String>> {
        Ok(lines(lab)?
            .into_iter()
            .filter(|line| {
                ["mkdir ", "erase ", "copy ", "access ", "no access "]
                    .iter()
                    .any(|word| line.starts_with(word))
            })
            .collect())
    }

    /// A write call.
    fn call(op: &str, fields: &Value) -> Value {
        let mut call = json!({"host": "lab-1", "op": op});
        if let (Some(object), Some(extra)) = (call.as_object_mut(), fields.as_object()) {
            object.extend(extra.clone());
        }
        call
    }

    /// A directory is made and read back, and the removal of an empty one is the same tool.
    #[tokio::test]
    async fn a_directory_is_made_and_removed() -> TestResult {
        let lab = lab_on(every(true), admin()).await?;
        let made = lab
            .call(WRITE, call("mkdir", &json!({"name": "Media0:/new"})), false)
            .await?;
        assert_eq!(made.error(), None, "{made:?}");
        let removed = lab
            .call(WRITE, call("rmdir", &json!({"name": "Media0:/new"})), false)
            .await?;
        assert_eq!(removed.error(), None, "{removed:?}");
        assert_eq!(heard(&lab)?, ["mkdir Media0:/new", "erase Media0:/new"]);
        lab.stop().await
    }

    /// `erase` and `copy` need the server's destructive switch and `confirm`; a refusal sends
    /// no file line.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn erase_and_copy_need_the_switch_and_the_confirmation() -> TestResult {
        let erase = call("erase", &json!({"name": "Media0:/notes.txt"}));
        let copy = call(
            "copy",
            &json!({"name": "Media0:/notes.txt", "destination": "Media0:/copy.txt"}),
        );
        let confirmed = |mut call: Value| {
            if let Some(object) = call.as_object_mut() {
                drop(object.insert("confirm".to_owned(), json!(true)));
            }
            call
        };
        let off = lab_on(every(false), admin()).await?;
        for (code, request) in [
            ("destructive_disabled", confirmed(erase.clone())),
            ("destructive_disabled", confirmed(copy.clone())),
        ] {
            let reply = off.call(WRITE, request, false).await?;
            assert_eq!(reply.error(), Some(code), "{reply:?}");
        }
        assert_eq!(heard(&off)?.len(), 0);
        off.stop().await?;
        let on = lab_on(every(true), admin()).await?;
        for request in [erase.clone(), copy.clone()] {
            let reply = on.call(WRITE, request, false).await?;
            assert_eq!(reply.error(), Some("confirm_required"), "{reply:?}");
        }
        assert_eq!(heard(&on)?.len(), 0);
        for request in [confirmed(copy), confirmed(erase)] {
            let reply = on.call(WRITE, request, false).await?;
            assert_eq!(reply.error(), None, "{reply:?}");
        }
        assert_eq!(
            heard(&on)?,
            [
                "copy Media0:/notes.txt Media0:/copy.txt",
                "erase Media0:/notes.txt"
            ]
        );
        on.stop().await
    }

    /// A hostile path, a case variant and an unlisted file are refused and the router hears
    /// no file line.
    #[tokio::test]
    async fn hostile_and_unlisted_paths_are_refused() -> TestResult {
        let lab = lab_on(every(true), admin()).await?;
        for (name, code) in [
            ("Media0:/../notes.txt", "invalid_arguments"),
            ("Media0:/a b", "invalid_arguments"),
            ("Media0:/notes.txt;system reboot", "invalid_arguments"),
            ("Media0:/NOTES.txt", "validation_failed"),
            ("Media0:/absent.txt", "validation_failed"),
        ] {
            let request = call("erase", &json!({"name": name, "confirm": true}));
            let reply = lab.call(WRITE, request, false).await?;
            assert_eq!(reply.error(), Some(code), "{name}: {reply:?}");
        }
        assert_eq!(heard(&lab)?.len(), 0);
        lab.stop().await
    }

    /// System storage (an unlisted volume, a startup configuration name in any spelling) is
    /// refused by `erase` and `copy` and the router hears no file line.
    #[tokio::test]
    async fn system_storage_is_refused_by_erase_and_copy() -> TestResult {
        let lab = lab_on(every(true), admin()).await?;
        for name in [
            "flash:/startup-config",
            "Media0:/Startup-Config.",
            "MEDIA0:/notes.txt",
        ] {
            let erase = call("erase", &json!({"name": name, "confirm": true}));
            let copy = call(
                "copy",
                &json!({"name": "Media0:/notes.txt", "destination": name, "confirm": true}),
            );
            for request in [erase, copy] {
                let reply = lab.call(WRITE, request, false).await?;
                assert_eq!(reply.error(), Some("conflict"), "{name}: {reply:?}");
            }
        }
        assert_eq!(heard(&lab)?.len(), 0);
        lab.stop().await
    }

    /// A role without `Destructive` (one that reads, or reads and writes) can list a directory
    /// but not read a file's text, and the router is not asked for it.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn only_a_destructive_role_reads_a_files_text() -> TestResult {
        for permissions in [
            vec![Permission::Read],
            vec![Permission::Read, Permission::Write],
        ] {
            let reader = Role::new("reader".to_owned(), permissions, vec!["*".to_owned()]);
            let lab = lab_on(every(true), reader).await?;
            let listing = lab
                .call(
                    "kcc_system_read",
                    json!({"host": "lab-1", "op": "storage_files", "name": "Media0:/"}),
                    false,
                )
                .await?;
            assert_eq!(listing.error(), None, "{listing:?}");
            assert_eq!(
                listing.value()?.pointer("/value/entries/0/name"),
                Some(&json!("docs"))
            );
            let before = lab.requests("lab-1")?;
            let text = lab
                .call(
                    "kcc_system_read",
                    json!({"host": "lab-1", "op": "storage_file", "name": "Media0:/notes.txt"}),
                    false,
                )
                .await?;
            assert_eq!(text.error(), Some("forbidden"), "{text:?}");
            assert_eq!(lab.requests("lab-1")?, before, "the router was contacted");
            let asked = lab
                .router("lab-1")?
                .request_log()
                .iter()
                .filter(|record| record.path() == "/rci/more")
                .count();
            assert_eq!(asked, 0);
            lab.stop().await?;
        }
        let writer = lab_on(every(true), admin()).await?;
        let shown = writer
            .call(
                "kcc_system_read",
                json!({"host": "lab-1", "op": "storage_file", "name": "Media0:/notes.txt"}),
                false,
            )
            .await?;
        assert_eq!(
            shown.value()?.pointer("/value/text"),
            Some(&json!("notes\n"))
        );
        writer.stop().await
    }

    /// A permission row is set and removed through the tool.
    #[tokio::test]
    async fn a_permission_row_is_set_and_removed() -> TestResult {
        let lab = lab_on(every(true), admin()).await?;
        assert!(lab.router("lab-1")?.configure("user user-1"));
        let set = call(
            "access_set",
            &json!({"name": "Media0:/docs", "user": "user-1", "mode": "READ/write"}),
        );
        let reply = lab.call(WRITE, set, false).await?;
        assert_eq!(reply.error(), None, "{reply:?}");
        let rows = lab
            .call(
                "kcc_system_read",
                json!({"host": "lab-1", "op": "storage_access"}),
                false,
            )
            .await?;
        assert_eq!(
            rows.value()?.pointer("/value/0/mode"),
            Some(&json!("read/write"))
        );
        let remove = call(
            "access_remove",
            &json!({"name": "Media0:/docs", "user": "user-1"}),
        );
        let removed = lab.call(WRITE, remove, false).await?;
        assert_eq!(removed.error(), None, "{removed:?}");
        assert_eq!(
            heard(&lab)?,
            [
                "access Media0:/docs user-1 read/write",
                "no access Media0:/docs user-1"
            ]
        );
        lab.stop().await
    }
}
