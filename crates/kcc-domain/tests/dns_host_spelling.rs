//! A client's filter is removed with the spelling of the client the router lists, whatever
//! case was typed, and the removal is read back against that row.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the client filter contract"
)]
mod tests {
    use kcc_app::workflow::WorkflowError;
    use kcc_domain::dns::{self, DnsChange, host_filters::read_host_filters};
    use kcc_testkit::{FaultInjection, model::Firmware};

    use crate::support::{Fixture, PROFILES, TestResult};

    /// A MAC address of the router's own, with letters that have a case.
    const LISTED: &str = "02:00:00:00:2a:0b";

    /// The router's row, and the same client typed in capitals.
    fn rows() -> (String, DnsChange) {
        (
            format!("dns-proxy filter assign host preset {LISTED} preset-1"),
            DnsChange::RemoveAssignHostPreset {
                host: LISTED.to_ascii_uppercase(),
                preset: "preset-1".to_owned(),
            },
        )
    }

    /// The configuration lines the router was sent, reads excluded.
    fn written(fixture: &Fixture) -> Vec<String> {
        fixture
            .handle()
            .request_log()
            .iter()
            .flat_map(|record| record.commands().flatten().map(str::to_owned))
            .filter(|line| !line.starts_with("show "))
            .collect()
    }

    /// The client typed in capitals is the listed client: the line carries the router's
    /// spelling, so the router removes the row it lists.
    #[tokio::test]
    async fn the_line_carries_the_spelling_the_router_lists() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let (row, typed) = rows();
            assert!(fixture.handle().configure(&row));
            let operation = dns::listed::plan(fixture.context(), &typed).await?;
            let mut changes = fixture.changes().await?;

            drop(changes.apply_cli(dns::change_request(&operation)?).await?);

            drop(changes);
            let lines = written(&fixture);
            assert!(
                matches!(lines.as_slice(), [line] if line.ends_with(LISTED)),
                "{firmware:?}: {lines:?}"
            );
            assert_eq!(read_host_filters(fixture.context()).await?, []);
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// A router that acknowledges the removal and keeps the row is never reported done, for a
    /// typed spelling that is the router's and for one that is not.
    #[tokio::test]
    async fn a_row_the_router_kept_is_never_reported_removed() -> TestResult {
        for spelled in [true, false] {
            let faults = FaultInjection::default().silent_noop_path("parse");
            let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
            let (row, typed) = rows();
            assert!(fixture.handle().configure(&row));
            let operation = if spelled {
                dns::listed::plan(fixture.context(), &typed).await?
            } else {
                dns::plan_change(fixture.context(), &typed)?
            };
            let mut changes = fixture.changes().await?;

            let outcome = changes.apply_cli(dns::change_request(&operation)?).await;

            drop(changes);
            assert!(
                matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                "listed first {spelled}: {outcome:?}"
            );
            assert_eq!(read_host_filters(fixture.context()).await?.len(), 1);
            fixture.shutdown().await?;
        }
        Ok(())
    }
}
