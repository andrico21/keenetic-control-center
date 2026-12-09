//! A router that answers every line and applies none is never reported done, for every plan
//! that sets or removes something this unit adds.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the read-back contract"
)]
mod tests {
    use kcc_app::workflow::{CliChangeRequest, WorkflowError};
    use kcc_domain::{
        ChangeOp, DomainError,
        components::{self, auto_update},
        dns::{self, DnsChange},
        keendns::{self, access, transfer::Claim},
        mesh::{self, settings::MeshSetting},
    };
    use kcc_testkit::FaultInjection;
    use secrecy::SecretString;

    use crate::support::{Fixture, PROFILES, TestResult};

    /// A router that answers every line and applies none is not reported done, for every
    /// plan that sets or removes something this unit adds.
    #[tokio::test]
    async fn a_router_that_applies_nothing_is_never_reported_done() -> TestResult {
        for firmware in PROFILES {
            for (name, planted) in [
                ("backhaul on", &[][..]),
                ("backhaul off", &["mws backhaul shutdown"][..]),
                ("auto-ap on", &[][..]),
                ("member channel set", &[][..]),
                (
                    "member channel removal",
                    &["mws member Extender0 update channel stable"][..],
                ),
                ("update switch off", &[][..]),
                ("update channel set", &[][..]),
                (
                    "update channel reset",
                    &["components auto-update channel stable"][..],
                ),
                ("update schedule set", &[][..]),
                (
                    "update schedule clear",
                    &["components auto-update schedule schedule-1"][..],
                ),
                ("entry removal", &["ip http proxy app-1"][..]),
                (
                    "filter removal",
                    &["dns-proxy filter assign host preset 02:00:00:00:25:01 preset-1"][..],
                ),
                ("booking with a code", &[][..]),
            ] {
                let faults = FaultInjection::default().silent_noop_path("parse");
                let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
                for line in planted {
                    assert!(fixture.handle().configure(line), "{line}");
                }
                let request = planned(&fixture, name).await?;
                let mut changes = fixture.changes().await?;

                let outcome = changes.apply_cli(request).await;

                assert!(
                    matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                    "{firmware:?} {name}: {outcome:?}"
                );
                drop(changes);
                fixture.shutdown().await?;
            }
        }
        Ok(())
    }

    /// The request of the plan called `name`.
    async fn planned(fixture: &Fixture, name: &str) -> TestResult<CliChangeRequest> {
        let router = fixture.context();
        let setting = async |setting: MeshSetting| {
            let operation = mesh::settings::plan_setting(router, &setting).await?;
            mesh::change_request(&operation)
        };
        let member = |channel: Option<&str>| MeshSetting::MemberChannel {
            member: "Extender0".to_owned(),
            channel: channel.map(str::to_owned),
        };
        let update =
            |operation: Result<ChangeOp, DomainError>| components::change_request(&operation?);
        Ok(match name {
            "backhaul on" => setting(MeshSetting::BackhaulShutdown(true)).await?,
            "backhaul off" => setting(MeshSetting::BackhaulShutdown(false)).await?,
            "auto-ap on" => setting(MeshSetting::AutoApShutdown(true)).await?,
            "member channel set" => setting(member(Some("stable"))).await?,
            "member channel removal" => setting(member(None)).await?,
            "update switch off" => update(auto_update::plan_enabled(router, false))?,
            "update channel set" => update(components::plan_auto_update_channel(router, "stable"))?,
            "update channel reset" => update(auto_update::plan_channel_reset(router))?,
            "update schedule set" => {
                update(components::plan_auto_update_schedule(router, "schedule-1"))?
            }
            "update schedule clear" => update(auto_update::plan_schedule_clear(router))?,
            "entry removal" => {
                let operation = access::plan_entry_removal(router, "app-1").await?;
                keendns::change_request(&operation)?
            }
            "filter removal" => {
                let change = DnsChange::RemoveAssignHostPreset {
                    host: "02:00:00:00:25:01".to_owned(),
                    preset: "preset-1".to_owned(),
                };
                dns::change_request(&dns::listed::plan(router, &change).await?)?
            }
            _ => {
                let code = SecretString::from(format!("{}{}", "ab12".repeat(4), 7_u8));
                let operation = keendns::transfer::plan_book_with(
                    router,
                    "label-1",
                    "example.invalid",
                    Claim::TransferCode(code),
                )?;
                keendns::change_request(&operation)?
            }
        })
    }
}
