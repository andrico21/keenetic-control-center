//! The filters assigned to clients: read as the router lists them, removed by the client's
//! own row of that kind, and read back as that row gone.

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
    use kcc_domain::{
        DomainError,
        dns::{
            self, DnsChange,
            host_filters::{HostFilterKind, read_host_filters},
        },
    };
    use kcc_testkit::{FaultInjection, capture::replay::Replay, model::Firmware};
    use serde_json::json;

    use crate::support::{Fixture, PROFILES, TestResult};

    /// Two clients, a preset each, as the router prints them.
    const FIRST: &str = "dns-proxy filter assign host preset 02:00:00:00:25:01 preset-1";
    const SECOND: &str = "dns-proxy filter assign host preset 02:00:00:00:25:02 preset-1";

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

    /// Applies `change` through the DNS domain, after its listed-first check.
    async fn apply(fixture: &Fixture, change: &DnsChange) -> TestResult<()> {
        let spelled = dns::require_listed(fixture.context(), change).await?;
        let operation = dns::plan_change(fixture.context(), &spelled)?;
        let mut changes = fixture.changes().await?;
        drop(changes.apply_cli(dns::change_request(&operation)?).await?);
        drop(changes);
        Ok(())
    }

    #[tokio::test]
    async fn the_captured_client_filters_are_listed() -> TestResult {
        let fixture = Fixture::spawn_builder(Replay::committed()?.builder()?, None).await?;

        let rows = read_host_filters(fixture.context()).await?;

        let listed: Vec<(&str, HostFilterKind, &str)> = rows
            .iter()
            .map(|row| (row.host.as_str(), row.kind, row.name.as_str()))
            .collect();
        assert_eq!(
            listed,
            [
                ("02:00:00:00:25:01", HostFilterKind::Preset, "preset-1"),
                ("02:00:00:00:25:02", HostFilterKind::Preset, "preset-2"),
            ]
        );
        fixture.shutdown().await?;
        Ok(())
    }

    /// A client's filter is removed by its own row; the other client and the other kind stay.
    #[tokio::test]
    async fn a_removal_takes_that_clients_row_of_that_kind_only() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            for line in [
                FIRST,
                SECOND,
                "dns-proxy filter assign host profile 02:00:00:00:25:01 kids",
            ] {
                assert!(fixture.handle().configure(line), "{line}");
            }
            let before = fixture.handle().request_log().len();

            apply(
                &fixture,
                &DnsChange::RemoveAssignHostPreset {
                    host: "02:00:00:00:25:01".to_owned(),
                    preset: "preset-1".to_owned(),
                },
            )
            .await?;

            let rows: Vec<(String, HostFilterKind)> = read_host_filters(fixture.context())
                .await?
                .into_iter()
                .map(|row| (row.host, row.kind))
                .collect();
            assert_eq!(
                rows,
                [
                    ("02:00:00:00:25:02".to_owned(), HostFilterKind::Preset),
                    ("02:00:00:00:25:01".to_owned(), HostFilterKind::Profile),
                ],
                "{firmware:?}"
            );
            assert_eq!(
                sent(&fixture, before),
                ["no dns-proxy filter assign host preset 02:00:00:00:25:01"]
            );
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// A removal that names a filter the client does not have, or a client the router does not
    /// list, sends nothing.
    #[tokio::test]
    async fn an_unlisted_client_or_another_filter_is_refused_unsent() -> TestResult {
        let fixture = Fixture::spawn(Firmware::V5_1).await?;
        assert!(fixture.handle().configure(FIRST));
        let before = fixture.handle().request_log().len();
        for change in [
            DnsChange::RemoveAssignHostPreset {
                host: "02:00:00:00:25:01".to_owned(),
                preset: "preset-2".to_owned(),
            },
            DnsChange::RemoveAssignHostPreset {
                host: "02:00:00:00:25:09".to_owned(),
                preset: "preset-1".to_owned(),
            },
            DnsChange::RemoveAssignHostProfile {
                host: "02:00:00:00:25:01".to_owned(),
                profile: "preset-1".to_owned(),
            },
        ] {
            assert!(
                matches!(
                    dns::require_listed(fixture.context(), &change).await,
                    Err(DomainError::DnsEntryAbsent)
                ),
                "{change:?}"
            );
        }
        let hostile = DnsChange::RemoveAssignHostPreset {
            host: "02:00:00:00:25:01\ndns-proxy filter engine public".to_owned(),
            preset: "preset-1".to_owned(),
        };
        let refusal = dns::plan_change(fixture.context(), &hostile);
        assert!(
            matches!(refusal, Err(DomainError::Validation { issues: _ })),
            "{refusal:?}"
        );
        assert_eq!(sent(&fixture, before), Vec::<String>::new());
        fixture.shutdown().await?;
        Ok(())
    }

    /// A removal the router ignored is not verified by the neighbour client that holds the
    /// same preset.
    #[tokio::test]
    async fn a_neighbour_clients_row_never_verifies_the_removal() -> TestResult {
        let fixture = Fixture::spawn_with_faults(
            Firmware::V5_1,
            FaultInjection::default().silent_noop_path("parse"),
        )
        .await?;
        for line in [FIRST, SECOND] {
            assert!(fixture.handle().configure(line));
        }
        let change = DnsChange::RemoveAssignHostPreset {
            host: "02:00:00:00:25:01".to_owned(),
            preset: "preset-1".to_owned(),
        };
        let operation = dns::plan_change(fixture.context(), &change)?;
        let mut changes = fixture.changes().await?;

        let outcome = changes.apply_cli(dns::change_request(&operation)?).await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{outcome:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
        Ok(())
    }

    /// A neighbour row the router prints without its filter name is another client's row, not a
    /// reason to doubt that the removed client's row is gone.
    #[tokio::test]
    async fn a_neighbour_row_without_a_filter_name_does_not_hide_the_removal() -> TestResult {
        let gone = json!({"filter": {"assign": {"host": {"preset": [
            {"host": "02:00:00:00:25:02"}
        ]}}}});
        let fixture = Fixture::spawn_with_faults(
            Firmware::V5_1,
            FaultInjection::default().rc_override("/dns-proxy", gone),
        )
        .await?;
        let change = DnsChange::RemoveAssignHostPreset {
            host: "02:00:00:00:25:01".to_owned(),
            preset: "preset-1".to_owned(),
        };
        let operation = dns::plan_change(fixture.context(), &change)?;
        let mut changes = fixture.changes().await?;

        let outcome = changes.apply_cli(dns::change_request(&operation)?).await;

        assert!(outcome.is_ok(), "{outcome:?}");
        drop(changes);
        fixture.shutdown().await?;
        Ok(())
    }
}
