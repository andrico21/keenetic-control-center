//! The keyword filter over MCP: `kcc_ntce_read` `keyword_filter` lists it and `kcc_ntce_write`
//! adds, changes, removes and assigns profiles, reading each back; a segment assignment needs
//! `confirm`, a role without `Write` is `forbidden`, a router without the component and a
//! hostile word are refused before anything is sent.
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
#[path = "keyword_tools/refusals.rs"]
mod refusals;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
mod tests {
    use kcc_app::permissions::Role;
    use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, Reply, TestResult, admin};

    /// A lab of one fake `lab-1` on 5.2.2 whose components are `components`, with the keyword
    /// group `words-1`, driven by `role`.
    pub(crate) async fn lab(role: Role, components: &str) -> TestResult<Lab> {
        lab_with(role, components, FaultInjection::default()).await
    }

    /// As [`lab`], over a router carrying `faults`.
    pub(crate) async fn lab_with(
        role: Role,
        components: &str,
        faults: FaultInjection,
    ) -> TestResult<Lab> {
        let version = json!({
            "title": "5.2.2", "release": "5.02.C.2.0-0", "model": "Keenetic Ultra",
            "device": "Ultra", "hw_id": "KN-1811", "hw_version": "10000000", "hw_type": "router",
            "arch": "aarch64", "sandbox": "stable", "vendor": "Keenetic",
            "manufacturer": "Keenetic Ltd.", "series": "KN", "region": "EA",
            "ndm": {"exact": "0-00000000", "cdate": "1 Jan 2026"},
            "ndw": {"components": components, "features": "wifi2ghz"},
        });
        let fake = FakeRouter::builder(Profile::default())
            .faults(faults)
            .show_fixture("version", version)
            .build()?;
        let lab = Lab::start(vec![("lab-1", fake)], role).await?;
        assert!(
            lab.router("lab-1")?
                .configure("object-group fqdn-keyword words-1 include casino")
        );
        Ok(lab)
    }

    /// The reply of `kcc_ntce_write` for `op`, on `lab-1`.
    pub(crate) async fn write(
        lab: &Lab,
        op: &str,
        arguments: Value,
        confirm: bool,
    ) -> TestResult<Reply> {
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
        lab.call("kcc_ntce_write", Value::Object(object), false)
            .await
    }

    /// The parser lines the router was sent, reads and the recovery timer's apart.
    pub(crate) fn written(lab: &Lab) -> TestResult<Vec<String>> {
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

    /// The running-configuration lines that begin with `ip hotspot filter`, trimmed.
    pub(crate) fn running(lab: &Lab) -> TestResult<Vec<String>> {
        Ok(lab
            .router("lab-1")?
            .running_config_text()
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("ip hotspot filter"))
            .map(str::to_owned)
            .collect())
    }

    /// A profile is added, changed, assigned to a client and removed, each read back; a hostile
    /// word, an unlisted group and a profile still assigned are refused unsent.
    #[tokio::test]
    async fn a_profile_is_added_changed_assigned_and_removed() -> TestResult {
        let lab = lab(admin(), "base,keyword-filter").await?;
        let added = write(
            &lab,
            "keyword_profile_add",
            json!({"name": "profile-1", "object_group": "words-1", "enabled": true}),
            false,
        )
        .await?;
        let edited = write(
            &lab,
            "keyword_profile_edit",
            json!({"name": "profile-1", "change": "description", "value": "two words"}),
            false,
        )
        .await?;
        let assigned = write(
            &lab,
            "keyword_assign_host",
            json!({"mac": "02:00:00:00:58:01", "profile": "profile-1"}),
            false,
        )
        .await?;
        let before = written(&lab)?.len();
        let hostile = write(
            &lab,
            "keyword_profile_add",
            json!({"name": "x; reboot"}),
            false,
        )
        .await?;
        let unlisted = write(
            &lab,
            "keyword_profile_edit",
            json!({"name": "profile-1", "change": "object_group", "value": "planned-9"}),
            false,
        )
        .await?;
        let in_use = write(
            &lab,
            "keyword_profile_remove",
            json!({"name": "profile-1"}),
            false,
        )
        .await?;
        let unremove = write(
            &lab,
            "keyword_assign_host",
            json!({"mac": "02:00:00:00:58:01", "remove": true}),
            false,
        )
        .await?;
        let removed = write(
            &lab,
            "keyword_profile_remove",
            json!({"name": "profile-1"}),
            false,
        )
        .await?;

        for done in [&added, &edited, &assigned, &unremove, &removed] {
            assert_eq!(done.value()?.get("applied"), Some(&json!(true)), "{done:?}");
        }
        for refused in [&hostile, &unlisted, &in_use] {
            assert_eq!(refused.error(), Some("validation_failed"), "{refused:?}");
        }
        assert_eq!(
            written(&lab)?.len(),
            before + 2,
            "only the two removals reached the router"
        );
        assert_eq!(running(&lab)?, Vec::<String>::new());
        lab.stop().await
    }

    /// The read lists the profiles, the assignments and the groups, and says whether the
    /// component is there.
    #[tokio::test]
    async fn the_read_lists_the_profiles_and_the_groups() -> TestResult {
        let lab = lab(admin(), "base,keyword-filter").await?;
        assert!(
            lab.router("lab-1")?
                .configure("ip hotspot filter profile profile-1 object-group words-1")
        );
        let reply = lab
            .call(
                "kcc_ntce_read",
                json!({"host": "lab-1", "op": "keyword_filter"}),
                false,
            )
            .await?;
        let value = reply.value()?;
        assert_eq!(
            value.pointer("/value/installed"),
            Some(&json!(true)),
            "{reply:?}"
        );
        assert_eq!(
            value.pointer("/value/profiles/0/name"),
            Some(&json!("profile-1"))
        );
        assert_eq!(
            value.pointer("/value/groups/0/name"),
            Some(&json!("words-1"))
        );
        lab.stop().await
    }
}
