//! Removing the only item of a family: the parent node goes with its last child, and the
//! removal is still read back as done.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the removal contract"
)]
mod tests {
    use kcc_app::workflow::CliChangeRequest;
    use kcc_domain::{
        dns::{self, DnsChange, host_filters::read_host_filters},
        keendns::{self, access},
        mesh::{self, settings::MeshSetting},
    };

    use crate::support::{Fixture, PROFILES, TestResult};

    /// Applies `request` on `fixture`.
    async fn apply(fixture: &Fixture, request: CliChangeRequest) -> TestResult {
        let mut changes = fixture.changes().await?;
        drop(changes.apply_cli(request).await?);
        drop(changes);
        Ok(())
    }

    #[tokio::test]
    async fn the_only_entry_the_only_client_filter_and_the_only_channel_are_removed() -> TestResult
    {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            for line in [
                "ip http proxy app-1",
                "dns-proxy filter assign host preset 02:00:00:00:25:01 preset-1",
                "mws member Extender0 update channel stable",
            ] {
                assert!(fixture.handle().configure(line), "{line}");
            }

            let entry = access::plan_entry_removal(fixture.context(), "app-1").await?;
            apply(&fixture, keendns::change_request(&entry)?).await?;
            assert_eq!(access::read_access(fixture.context()).await?, []);

            let filter = DnsChange::RemoveAssignHostPreset {
                host: "02:00:00:00:25:01".to_owned(),
                preset: "preset-1".to_owned(),
            };
            let row = dns::listed::plan(fixture.context(), &filter).await?;
            apply(&fixture, dns::change_request(&row)?).await?;
            assert_eq!(read_host_filters(fixture.context()).await?, []);

            let unset = MeshSetting::MemberChannel {
                member: "Extender0".to_owned(),
                channel: None,
            };
            let channel = mesh::settings::plan_setting(fixture.context(), &unset).await?;
            apply(&fixture, mesh::change_request(&channel)?).await?;
            assert_eq!(
                mesh::settings::read_settings(fixture.context())
                    .await?
                    .member_channels,
                []
            );
            fixture.shutdown().await?;
        }
        Ok(())
    }
}
