//! `kcc_mesh_read` `settings`, `kcc_mesh_write` and the automatic-update writes of
//! `kcc_components_write`: the management class of switching the backhaul on, removals that
//! need what they remove, and nothing sent for a refused call.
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
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::json;

    use super::lab::{Lab, TestResult, admin};

    /// The configuration lines the router `lab-1` was sent.
    fn lines(lab: &Lab) -> TestResult<Vec<String>> {
        Ok(lab
            .router("lab-1")?
            .request_log()
            .iter()
            .filter_map(|record| record.command().map(str::to_owned))
            .collect())
    }

    async fn lab() -> TestResult<Lab> {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        Lab::start(vec![("lab-1", fake)], admin()).await
    }

    #[tokio::test]
    async fn the_backhaul_needs_the_confirmation_to_be_shut_down_and_none_to_come_back()
    -> TestResult {
        let lab = lab().await?;
        let unconfirmed = lab
            .call(
                "kcc_mesh_write",
                json!({"host":"lab-1","op":"backhaul_shutdown","enabled":true}),
                false,
            )
            .await?;
        assert_eq!(
            unconfirmed.error(),
            Some("confirm_required"),
            "{unconfirmed:?}"
        );
        assert!(!lines(&lab)?.iter().any(|line| line.contains("backhaul")));

        let shut = lab
            .call(
                "kcc_mesh_write",
                json!({"host":"lab-1","op":"backhaul_shutdown","enabled":true,"confirm":true}),
                false,
            )
            .await?;
        assert_eq!(shut.value()?.get("applied"), Some(&json!(true)), "{shut:?}");
        let settings = lab
            .call(
                "kcc_mesh_read",
                json!({"host":"lab-1","op":"settings"}),
                false,
            )
            .await?;
        assert_eq!(
            settings.value()?.pointer("/value/backhaul_shutdown"),
            Some(&json!(true))
        );

        let back = lab
            .call(
                "kcc_mesh_write",
                json!({"host":"lab-1","op":"backhaul_shutdown","enabled":false}),
                false,
            )
            .await?;
        assert_eq!(back.value()?.get("applied"), Some(&json!(true)), "{back:?}");
        let sent = lines(&lab)?;
        assert!(
            sent.contains(&"mws backhaul shutdown".to_owned()),
            "{sent:?}"
        );
        assert!(
            sent.contains(&"no mws backhaul shutdown".to_owned()),
            "{sent:?}"
        );
        lab.stop().await
    }

    #[tokio::test]
    async fn a_member_channel_is_set_and_removed_and_a_wrong_target_is_refused() -> TestResult {
        let lab = lab().await?;
        let chosen = lab
            .call(
                "kcc_mesh_write",
                json!({"host":"lab-1","op":"member_update_channel","member":"Extender0","value":"stable"}),
                false,
            )
            .await?;
        assert_eq!(
            chosen.value()?.get("applied"),
            Some(&json!(true)),
            "{chosen:?}"
        );
        let ghost = lab
            .call(
                "kcc_mesh_write",
                json!({"host":"lab-1","op":"member_update_channel","member":"ghost","value":"stable"}),
                false,
            )
            .await?;
        assert!(ghost.error().is_some(), "an unlisted member: {ghost:?}");
        let swapped = lab
            .call(
                "kcc_mesh_write",
                json!({"host":"lab-1","op":"backhaul_shutdown","enabled":false,"remove":true}),
                false,
            )
            .await?;
        assert_eq!(
            swapped.error(),
            Some("invalid_arguments"),
            "remove is not offered: {swapped:?}"
        );
        let removed = lab
            .call(
                "kcc_mesh_write",
                json!({"host":"lab-1","op":"member_update_channel","member":"Extender0","remove":true}),
                false,
            )
            .await?;
        assert_eq!(
            removed.value()?.get("applied"),
            Some(&json!(true)),
            "{removed:?}"
        );
        let sent = lines(&lab)?;
        assert!(
            sent.contains(&"mws member Extender0 update channel stable".to_owned()),
            "{sent:?}"
        );
        assert!(
            sent.contains(&"no mws member Extender0 update channel".to_owned()),
            "{sent:?}"
        );
        assert!(!sent.iter().any(|line| line.contains("ghost")), "{sent:?}");
        let again = lab
            .call(
                "kcc_mesh_write",
                json!({"host":"lab-1","op":"member_update_channel","member":"Extender0","remove":true}),
                false,
            )
            .await?;
        assert!(
            again.error().is_some(),
            "removing what is not there: {again:?}"
        );
        lab.stop().await
    }

    #[tokio::test]
    async fn the_automatic_update_policy_is_switched_and_its_values_removed() -> TestResult {
        let lab = lab().await?;
        for call in [
            json!({"host":"lab-1","op":"auto_update","enabled":false}),
            json!({"host":"lab-1","op":"auto_update_channel","value":"stable"}),
            json!({"host":"lab-1","op":"auto_update_schedule","value":"night"}),
        ] {
            let reply = lab.call("kcc_components_write", call, false).await?;
            assert_eq!(
                reply.value()?.get("applied"),
                Some(&json!(true)),
                "{reply:?}"
            );
        }
        let settings = lab
            .call(
                "kcc_mesh_read",
                json!({"host":"lab-1","op":"settings"}),
                false,
            )
            .await?;
        let value = settings.value()?;
        assert_eq!(
            value.pointer("/value/auto_update/enabled"),
            Some(&json!(false)),
            "{value}"
        );
        assert_eq!(
            value.pointer("/value/auto_update/channel"),
            Some(&json!("stable"))
        );
        for call in [
            json!({"host":"lab-1","op":"auto_update","enabled":true}),
            json!({"host":"lab-1","op":"auto_update_channel","remove":true}),
            json!({"host":"lab-1","op":"auto_update_schedule","remove":true}),
        ] {
            let reply = lab.call("kcc_components_write", call, false).await?;
            assert_eq!(
                reply.value()?.get("applied"),
                Some(&json!(true)),
                "{reply:?}"
            );
        }
        let before = lines(&lab)?.len();
        let nothing = lab
            .call(
                "kcc_components_write",
                json!({"host":"lab-1","op":"auto_update_channel","remove":true}),
                false,
            )
            .await?;
        assert!(nothing.error().is_some(), "{nothing:?}");
        let bad = lab
            .call(
                "kcc_components_write",
                json!({"host":"lab-1","op":"auto_update","enabled":true,"remove":true}),
                false,
            )
            .await?;
        assert_eq!(bad.error(), Some("invalid_arguments"), "{bad:?}");
        assert_eq!(lines(&lab)?.len(), before, "nothing was sent");
        lab.stop().await
    }

    #[tokio::test]
    async fn a_viewer_changes_nothing() -> TestResult {
        let viewer = Role::new(
            "viewer".to_owned(),
            [Permission::Read],
            vec!["*".to_owned()],
        );
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], viewer).await?;
        let before = lab.requests("lab-1")?;
        for (tool, call) in [
            (
                "kcc_mesh_write",
                json!({"host":"lab-1","op":"auto_ap_shutdown","enabled":false}),
            ),
            (
                "kcc_components_write",
                json!({"host":"lab-1","op":"auto_update","enabled":false}),
            ),
        ] {
            let reply = lab.call(tool, call, false).await?;
            assert_eq!(reply.error(), Some("forbidden"), "{tool}: {reply:?}");
        }
        assert_eq!(lab.requests("lab-1")?, before, "no router request");
        let read = lab
            .call(
                "kcc_mesh_read",
                json!({"host":"lab-1","op":"settings"}),
                false,
            )
            .await?;
        assert_eq!(read.error(), None, "a viewer reads");
        lab.stop().await
    }
}
