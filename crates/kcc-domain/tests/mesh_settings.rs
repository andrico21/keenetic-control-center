//! Mesh settings: the captured shapes decode and every write is one catalog-validated line
//! read back as that exact line.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the mesh settings contract"
)]
mod tests {
    use kcc_app::permissions::Permission;
    use kcc_catalog::Risk;
    use kcc_domain::{
        DomainError,
        mesh::{self, settings::MeshSetting},
    };
    use kcc_testkit::{
        capture::replay::Replay,
        model::{Firmware, Model, Profile},
    };
    use serde_json::json;

    use crate::support::{Fixture, PROFILES, TestResult};

    /// The lines of every write request after `before` requests.
    fn sent(fixture: &Fixture, before: usize) -> Vec<String> {
        fixture
            .handle()
            .request_log()
            .iter()
            .skip(before)
            .flat_map(|record| record.commands().flatten().map(str::to_owned))
            .collect()
    }

    /// Applies `operation` through the mesh domain's request.
    async fn apply(fixture: &Fixture, operation: &kcc_domain::ChangeOp) -> TestResult {
        let mut changes = fixture.changes().await?;
        drop(changes.apply_cli(mesh::change_request(operation)?).await?);
        drop(changes);
        Ok(())
    }

    /// A KN-1811 on 5.1.10 whose rc nodes are the committed real-shape fixtures.
    async fn captured() -> TestResult<Fixture> {
        Fixture::spawn_builder(Replay::committed()?.builder()?, None).await
    }

    #[tokio::test]
    async fn the_captured_settings_decode() -> TestResult {
        let fixture = captured().await?;

        let settings = mesh::settings::read_settings(fixture.context()).await?;

        assert!(!settings.backhaul_shutdown);
        assert!(settings.auto_ap_shutdown);
        assert!(!settings.auto_update.enabled);
        assert_eq!(settings.auto_update.channel.as_deref(), Some("stable"));
        assert_eq!(settings.auto_update.schedule, None);
        fixture.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn a_router_without_the_nodes_keeps_the_defaults() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;

            let settings = mesh::settings::read_settings(fixture.context()).await?;

            assert!(!settings.backhaul_shutdown && !settings.auto_ap_shutdown);
            assert!(settings.auto_update.enabled);
            assert_eq!(settings.auto_update.channel, None);
            assert_eq!(settings.member_channels, []);
            fixture.shutdown().await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn member_rows_carry_their_channel() -> TestResult {
        let builder =
            kcc_testkit::FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
                .rc_fixture(
                    "/mws",
                    json!({"member": [
                        {"member": "member-1", "update": {"channel": "stable"}, "port": []},
                        {"member": "member-2"}
                    ]}),
                );
        let fixture = Fixture::spawn_builder(builder, None).await?;

        let settings = mesh::settings::read_settings(fixture.context()).await?;

        let rows: Vec<(&str, Option<&str>)> = settings
            .member_channels
            .iter()
            .map(|row| (row.member.as_str(), row.channel.as_deref()))
            .collect();
        assert_eq!(rows, [("member-1", Some("stable")), ("member-2", None)]);
        fixture.shutdown().await?;
        Ok(())
    }

    /// Switching a flag on takes the management class and switching it off a plain write;
    /// each is the one line, read back, and returns to the default.
    #[tokio::test]
    async fn a_flag_is_set_read_back_and_returned_with_its_class() -> TestResult {
        let cases = [
            (
                "mws backhaul shutdown",
                MeshSetting::BackhaulShutdown(true),
                MeshSetting::BackhaulShutdown(false),
            ),
            (
                "mws auto-ap-shutdown",
                MeshSetting::AutoApShutdown(true),
                MeshSetting::AutoApShutdown(false),
            ),
        ];
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            for (line, on, off) in &cases {
                let before = fixture.handle().request_log().len();
                let switched_on = mesh::settings::plan_setting(fixture.context(), on).await?;
                assert_eq!(
                    (switched_on.risk, switched_on.permission),
                    (Risk::Management, Permission::Write)
                );
                apply(&fixture, &switched_on).await?;
                let settings = mesh::settings::read_settings(fixture.context()).await?;
                assert!(
                    settings.backhaul_shutdown || settings.auto_ap_shutdown,
                    "{line}"
                );

                let switched_off = mesh::settings::plan_setting(fixture.context(), off).await?;
                assert_eq!(
                    (switched_off.risk, switched_off.permission),
                    (Risk::Write, Permission::Write)
                );
                apply(&fixture, &switched_off).await?;
                let after = mesh::settings::read_settings(fixture.context()).await?;
                assert!(
                    !after.backhaul_shutdown && !after.auto_ap_shutdown,
                    "{line}"
                );
                let lines = sent(&fixture, before);
                assert!(lines.contains(&(*line).to_owned()), "{lines:?}");
                assert!(lines.contains(&format!("no {line}")), "{lines:?}");
            }
            fixture.shutdown().await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_member_channel_is_set_and_removed_by_its_own_row() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let before = fixture.handle().request_log().len();
            let set = MeshSetting::MemberChannel {
                member: "Extender0".to_owned(),
                channel: Some("stable".to_owned()),
            };
            let operation = mesh::settings::plan_setting(fixture.context(), &set).await?;
            assert_eq!(operation.risk, Risk::Write);
            apply(&fixture, &operation).await?;
            let settings = mesh::settings::read_settings(fixture.context()).await?;
            assert_eq!(
                settings
                    .member_channels
                    .iter()
                    .map(|row| (row.member.as_str(), row.channel.as_deref()))
                    .collect::<Vec<_>>(),
                [("Extender0", Some("stable"))]
            );

            let unset = MeshSetting::MemberChannel {
                member: "Extender0".to_owned(),
                channel: None,
            };
            let removal = mesh::settings::plan_setting(fixture.context(), &unset).await?;
            assert_eq!(
                removal.risk,
                Risk::Write,
                "removal is class Write like the add"
            );
            apply(&fixture, &removal).await?;
            assert_eq!(
                mesh::settings::read_settings(fixture.context())
                    .await?
                    .member_channels,
                []
            );
            assert_eq!(
                sent(&fixture, before),
                [
                    "mws member Extender0 update channel stable",
                    "no mws member Extender0 update channel"
                ]
            );
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// A member the router does not list, and a channel it does not keep, are refused with
    /// nothing sent: a line for a missing member would write for a node that is not there.
    #[tokio::test]
    async fn an_unlisted_member_or_a_missing_channel_is_refused_unsent() -> TestResult {
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        let before = fixture.handle().request_log().len();
        let writes = |held: &Fixture| sent(held, before);
        let unlisted = MeshSetting::MemberChannel {
            member: "ghost".to_owned(),
            channel: Some("stable".to_owned()),
        };
        assert!(matches!(
            mesh::settings::plan_setting(fixture.context(), &unlisted).await,
            Err(DomainError::ItemAbsent)
        ));
        let nothing_to_remove = MeshSetting::MemberChannel {
            member: "Extender0".to_owned(),
            channel: None,
        };
        assert!(matches!(
            mesh::settings::plan_setting(fixture.context(), &nothing_to_remove).await,
            Err(DomainError::ItemAbsent)
        ));
        assert_eq!(writes(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
        Ok(())
    }
}
