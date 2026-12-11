//! File sharing and media over MCP: whatever opens files to more of the network needs `confirm`,
//! a setting is set and returned to its default, and a role without `Write` is `forbidden`.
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
    use kcc_app::permissions::{Permission, Role};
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
    /// Whatever opens files to more of the network needs `confirm`.
    ///
    /// That is starting or stopping a service, an option that exposes files, a `WebDAV` level of
    /// `public` (in any letter case), a remote control open to the Internet and a directory of a
    /// running media server. Without it the call is `confirm_required` and nothing is sent; an
    /// ordinary option needs none.
    #[tokio::test]
    async fn what_opens_files_to_more_of_the_network_needs_confirm() -> TestResult {
        let lab = lab(admin(), &["service dlna"]).await?;
        let before = lab.requests("lab-1")?;

        let calls = [
            ("service", json!({"app": "cifs", "enabled": true})),
            ("service", json!({"app": "CIFS", "enabled": false})),
            (
                "switch",
                json!({"switch": "CIFS_PERMISSIVE", "enabled": true}),
            ),
            (
                "switch",
                json!({"switch": "webdav-enable", "enabled": true}),
            ),
            (
                "setting",
                json!({"setting": "webdav-security-level", "value": "PUBLIC"}),
            ),
            (
                "setting",
                json!({"setting": "torrent-rpc-port", "value": "8090 public"}),
            ),
            (
                "setting",
                json!({"setting": "udpxy-interface", "value": "Bridge0"}),
            ),
            ("directory", json!({"directory": "volume-1:/video"})),
        ];
        let mut refused = Vec::new();
        for (op, arguments) in calls.clone() {
            refused.push(
                write(&lab, op, arguments, false)
                    .await?
                    .error()
                    .map(str::to_owned),
            );
        }
        let ordinary = write(
            &lab,
            "switch",
            json!({"switch": "cifs-map-hidden", "enabled": true}),
            false,
        )
        .await?;

        assert!(
            refused
                .iter()
                .all(|error| error.as_deref() == Some("confirm_required")),
            "{refused:?}"
        );
        assert_eq!(
            ordinary.value()?.get("applied"),
            Some(&json!(true)),
            "{ordinary:?}"
        );
        assert_eq!(written(&lab)?, ["cifs map-hidden".to_owned()]);
        assert!(lab.requests("lab-1")? > before);

        let started = write(
            &lab,
            "service",
            json!({"app": "cifs", "enabled": true}),
            true,
        )
        .await?;
        let public = write(
            &lab,
            "setting",
            json!({"setting": "torrent-rpc-port", "value": "8090 PUBLIC"}),
            true,
        )
        .await?;
        let service_for_webdav = write(
            &lab,
            "service",
            json!({"app": "webdav", "enabled": true}),
            true,
        )
        .await?;
        assert_eq!(
            started.value()?.get("applied"),
            Some(&json!(true)),
            "{started:?}"
        );
        assert_eq!(
            public.value()?.get("applied"),
            Some(&json!(true)),
            "{public:?}"
        );
        assert_eq!(service_for_webdav.error(), Some("validation_failed"));
        assert!(written(&lab)?.contains(&"torrent rpc-port 8090 public".to_owned()));
        lab.stop().await
    }

    /// A setting is set and returned to the router's default by `remove`; a value the setting
    /// does not take, and an application the router lacks, are refused unsent.
    #[tokio::test]
    async fn a_setting_is_set_and_returned_to_its_default() -> TestResult {
        let lab = lab(admin(), &[]).await?;

        let set = write(
            &lab,
            "setting",
            json!({"setting": "dlna-port", "value": "8200"}),
            false,
        )
        .await?;
        let reset = write(
            &lab,
            "setting",
            json!({"setting": "dlna-port", "remove": true}),
            false,
        )
        .await?;
        let again = write(
            &lab,
            "setting",
            json!({"setting": "dlna-port", "remove": true}),
            false,
        )
        .await?;
        let bad = write(
            &lab,
            "setting",
            json!({"setting": "dlna-port", "value": "70000"}),
            false,
        )
        .await?;
        let unknown = write(
            &lab,
            "setting",
            json!({"setting": "dlna-colour", "value": "1"}),
            false,
        )
        .await?;

        assert_eq!(set.value()?.get("applied"), Some(&json!(true)), "{set:?}");
        assert_eq!(
            reset.value()?.get("applied"),
            Some(&json!(true)),
            "{reset:?}"
        );
        assert_eq!(again.error(), Some("validation_failed"), "{again:?}");
        assert_eq!(bad.error(), Some("validation_failed"), "{bad:?}");
        assert_eq!(unknown.error(), Some("invalid_arguments"), "{unknown:?}");
        assert_eq!(
            written(&lab)?,
            ["dlna port 8200".to_owned(), "no dlna port".to_owned()]
        );
        lab.stop().await
    }

    /// A role without `Write` is `forbidden` for every write and nothing reaches the router.
    #[tokio::test]
    async fn a_reader_cannot_change_anything() -> TestResult {
        let reader = Role::new(
            "reader".to_owned(),
            [Permission::Read],
            vec!["*".to_owned()],
        );
        let lab = lab(reader, &[]).await?;
        let before = lab.requests("lab-1")?;

        for (op, arguments) in [
            ("service", json!({"app": "cifs", "enabled": true})),
            (
                "switch",
                json!({"switch": "cifs-map-hidden", "enabled": true}),
            ),
            ("setting", json!({"setting": "dlna-port", "value": "8200"})),
            ("share", json!({"label": "docs", "mount": "volume-1:/docs"})),
            ("directory", json!({"directory": "volume-1:/video"})),
        ] {
            let reply = write(&lab, op, arguments, true).await?;
            assert_eq!(reply.error(), Some("forbidden"), "{op}: {reply:?}");
        }

        assert_eq!(lab.requests("lab-1")?, before, "no request left kcc");
        lab.stop().await
    }
}
