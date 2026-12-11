//! File sharing and media over MCP: `kcc_apps_read` reads the state without a password,
//! `kcc_apps_write` changes what it names and reads it back, a removal names the row the router
//! lists, whatever opens files to more of the network needs `confirm`, a role without `Write` is
//! `forbidden`, and a hostile word is refused before anything is sent.
extern crate alloc;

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
    use kcc_app::permissions::Role;
    use kcc_testkit::{
        FakeRouter,
        model::{Firmware, Model, Profile},
    };
    use serde_json::{Value, json};

    use super::lab::{Lab, Reply, TestResult, admin};

    /// A lab of one fake KN-3810 `lab-1` (it has every application) with `lines` configured,
    /// driven by `role`.
    async fn lab(role: Role, lines: &[&str]) -> TestResult<Lab> {
        let fake = FakeRouter::builder(Profile::new(Model::Kn3810, Firmware::V5_1)?).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], role).await?;
        for line in lines {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        Ok(lab)
    }

    /// The reply of `kcc_apps_write` for `op`, confirmed when `confirm`.
    async fn write(lab: &Lab, op: &str, arguments: Value, confirm: bool) -> TestResult<Reply> {
        let mut object = if let Value::Object(found) = arguments {
            found
        } else {
            serde_json::Map::new()
        };
        drop(object.insert("host".to_owned(), json!("lab-1")));
        drop(object.insert("op".to_owned(), json!(op)));
        if confirm {
            drop(object.insert("confirm".to_owned(), json!(true)));
        }
        lab.call("kcc_apps_write", Value::Object(object), false)
            .await
    }

    /// The parser lines the router was sent, reads and the recovery timer's apart.
    fn written(lab: &Lab) -> TestResult<Vec<String>> {
        Ok(lab
            .router("lab-1")?
            .request_log()
            .iter()
            .flat_map(|record| {
                record
                    .commands()
                    .flatten()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .filter(|line| !line.starts_with("show ") && !line.contains("fail-safe"))
            .collect())
    }

    /// The state is read as one answer, and the router's password of a user is nowhere in it.
    ///
    /// It holds the shares and flags of the SMB server, the media directories and the users that
    /// may use file sharing.
    #[tokio::test]
    async fn the_state_is_read_and_holds_no_password() -> TestResult {
        let secret = format!("pw-{}", 7_u8 * 6);
        let lab = lab(
            admin(),
            &[
                "cifs automount",
                "cifs share docs volume-1:/docs",
                "dlna directory volume-1:/video",
                "user user-1",
                "user user-1 tag cifs",
            ],
        )
        .await?;
        assert!(
            lab.router("lab-1")?
                .configure(&format!("user user-1 password plain {secret}"))
        );

        let state = lab
            .call(
                "kcc_apps_read",
                json!({"host": "lab-1", "op": "state"}),
                false,
            )
            .await?;
        let wrong = lab
            .call(
                "kcc_apps_read",
                json!({"host": "lab-1", "op": "shares"}),
                false,
            )
            .await?;

        let body = state.value()?;
        assert_eq!(
            body.pointer("/value/cifs/automount"),
            Some(&json!(true)),
            "{state:?}"
        );
        assert_eq!(
            body.pointer("/value/cifs/shares/0/label"),
            Some(&json!("docs"))
        );
        assert_eq!(
            body.pointer("/value/dlna/directories/0"),
            Some(&json!("volume-1:/video"))
        );
        assert_eq!(body.pointer("/value/smb_users/0"), Some(&json!("user-1")));
        assert!(!body.to_string().contains(&secret), "{state:?}");
        assert_eq!(wrong.error(), Some("invalid_arguments"), "{wrong:?}");
        lab.stop().await
    }

    /// A share is added and removed; the removal names the row the router lists.
    ///
    /// Another letter case or an unlisted label is `validation_failed` and unsent, and a hostile
    /// label is refused before anything is sent. `remove` is refused for an operation that has no
    /// removal.
    #[tokio::test]
    async fn a_share_is_added_and_removed_by_its_listed_label() -> TestResult {
        let lab = lab(admin(), &[]).await?;

        let added = write(
            &lab,
            "share",
            json!({"label": "docs", "mount": "volume-1:/docs", "description": "My documents"}),
            false,
        )
        .await?;
        let before = written(&lab)?.len();
        let hostile = write(
            &lab,
            "share",
            json!({"label": "x; reboot", "mount": "volume-1:/docs"}),
            false,
        )
        .await?;
        let climbing = write(
            &lab,
            "share",
            json!({"label": "up", "mount": "volume-1:/../etc"}),
            false,
        )
        .await?;
        let twice = write(
            &lab,
            "share",
            json!({"label": "DOCS", "mount": "volume-1:/x"}),
            false,
        )
        .await?;
        let case = write(
            &lab,
            "share",
            json!({"label": "Docs", "remove": true}),
            false,
        )
        .await?;
        let refused = write(
            &lab,
            "switch",
            json!({"switch": "cifs-map-hidden", "enabled": true, "remove": true}),
            false,
        )
        .await?;
        let removed = write(
            &lab,
            "share",
            json!({"label": "docs", "remove": true}),
            false,
        )
        .await?;

        assert_eq!(
            added.value()?.get("applied"),
            Some(&json!(true)),
            "{added:?}"
        );
        assert_eq!(hostile.error(), Some("validation_failed"), "{hostile:?}");
        assert_eq!(climbing.error(), Some("validation_failed"), "{climbing:?}");
        assert_eq!(twice.error(), Some("validation_failed"), "{twice:?}");
        assert_eq!(case.error(), Some("validation_failed"), "{case:?}");
        assert_eq!(refused.error(), Some("invalid_arguments"), "{refused:?}");
        assert_eq!(
            written(&lab)?.len(),
            before + 1,
            "only the removal reached the router after the addition"
        );
        assert_eq!(
            removed.value()?.get("applied"),
            Some(&json!(true)),
            "{removed:?}"
        );
        assert_eq!(
            written(&lab)?,
            [
                "cifs share docs volume-1:/docs \"My documents\"".to_owned(),
                "no cifs share docs".to_owned()
            ]
        );
        lab.stop().await
    }
}
