//! Booking a KeenDNS name with an access mode or a transfer code, and issuing a code: the code
//! is a secret from the plan to the wire and is handed over once, never stored.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the KeenDNS booking contract"
)]
mod tests {
    use std::fs;

    use kcc_app::audit::read_entries;
    use kcc_domain::{
        DomainError, keendns,
        keendns::transfer::{Claim, issue_transfer_code},
    };
    use kcc_testkit::{FaultInjection, RequestRecord};
    use secrecy::{ExposeSecret as _, SecretString};

    use crate::support::{Fixture, PROFILES, TestResult, TraceCapture};

    /// The configuration lines the router was sent after `before` requests.
    fn sent(fixture: &Fixture, before: usize) -> Vec<String> {
        fixture
            .handle()
            .request_log()
            .iter()
            .skip(before)
            .flat_map(|record| record.commands().flatten().map(str::to_owned))
            .collect()
    }

    /// A run-time transfer code: hexadecimal, so the catalog takes it, and unlike any
    /// literal in the source.
    fn code() -> String {
        format!("{}{}", "c0de".repeat(4), 9_u8)
    }

    /// A booking names its access mode in the line; a mode the catalog does not list is
    /// refused unsent.
    #[tokio::test]
    async fn a_booking_names_its_access_mode() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let before = fixture.handle().request_log().len();
            let claim = Claim::Access {
                access: "direct".to_owned(),
                ipv6: Some("cloud".to_owned()),
            };
            let operation =
                keendns::transfer::plan_book_with(fixture.context(), "label", "zone", claim)?;
            let mut changes = fixture.changes().await?;
            drop(
                changes
                    .apply_cli(keendns::change_request(&operation)?)
                    .await?,
            );
            drop(changes);
            assert_eq!(
                sent(&fixture, before),
                ["ndns book-name label zone direct ipv6 cloud"]
            );
            let refused = keendns::transfer::plan_book_with(
                fixture.context(),
                "label",
                "zone",
                Claim::Access {
                    access: "teleport".to_owned(),
                    ipv6: None,
                },
            );
            assert!(
                matches!(refused, Err(DomainError::Validation { issues: _ })),
                "{refused:?}"
            );
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// The transfer code is a secret from the plan to the wire.
    ///
    /// It reaches the router once, never appears in a plan's Debug, the request log, the audit,
    /// the running configuration or a trace, and a code that is not hexadecimal is refused
    /// unsent.
    #[tokio::test]
    async fn a_transfer_code_stays_a_secret() -> TestResult {
        for firmware in PROFILES {
            let trace = TraceCapture::install();
            let fixture = Fixture::spawn(firmware).await?;
            let before = fixture.handle().request_log().len();
            let marker = code();
            let operation = keendns::transfer::plan_book_with(
                fixture.context(),
                "label",
                "zone",
                Claim::TransferCode(SecretString::from(marker.clone())),
            )?;
            assert!(
                !format!("{operation:?}").contains(&marker),
                "Debug of the plan"
            );
            let request = keendns::change_request(&operation)?;
            assert!(
                !format!("{request:?}").contains(&marker),
                "Debug of the request"
            );
            let mut changes = fixture.changes().await?;
            drop(changes.apply_cli(request).await?);
            drop(changes);

            let log = format!("{:?}", fixture.handle().request_log());
            assert!(!log.contains(&marker), "the request log");
            assert_eq!(
                fixture
                    .handle()
                    .request_log()
                    .iter()
                    .skip(before)
                    .flat_map(RequestRecord::commands)
                    .filter(Option::is_none)
                    .count(),
                1,
                "the booking line is logged as a secret one"
            );
            assert!(
                !fixture.handle().running_config_text().contains(&marker),
                "the configuration"
            );
            assert!(
                fixture
                    .handle()
                    .running_config_text()
                    .contains("ndns book-name label zone")
            );
            let audit = fs::read_dir(fixture.state_dir())?
                .filter_map(Result::ok)
                .filter_map(|entry| fs::read_to_string(entry.path()).ok())
                .collect::<String>();
            assert!(!audit.contains(&marker), "the audit and the state");
            assert!(!trace.text()?.contains(&marker), "the trace");

            let count = fixture.handle().request_count();
            let refused = keendns::transfer::plan_book_with(
                fixture.context(),
                "label",
                "zone",
                Claim::TransferCode(SecretString::from("not hexadecimal".to_owned())),
            );
            assert!(matches!(
                refused,
                Err(DomainError::Validation { issues: _ })
            ));
            assert_eq!(fixture.handle().request_count(), count);
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// A code the router issues reaches the caller once and nowhere else.
    #[tokio::test]
    async fn an_issued_code_is_handed_over_once_and_never_stored() -> TestResult {
        for firmware in PROFILES {
            let trace = TraceCapture::install();
            let marker = code();
            let fixture = Fixture::spawn_with_faults(
                firmware,
                FaultInjection::default().transfer_code(marker.clone()),
            )
            .await?;

            let mut changes = fixture.changes().await?;
            let issued = issue_transfer_code(&mut changes, fixture.context()).await?;
            drop(changes);

            assert_eq!(issued.secret().expose_secret(), &marker);
            assert!(
                !format!("{issued:?}").contains(&marker),
                "Debug of the code"
            );
            assert!(!trace.text()?.contains(&marker), "the trace");
            let audit = fs::read_dir(fixture.state_dir())?
                .filter_map(Result::ok)
                .filter_map(|entry| fs::read_to_string(entry.path()).ok())
                .collect::<String>();
            assert!(!audit.contains(&marker), "the state");
            assert!(
                read_entries(&fixture.state_dir())?
                    .iter()
                    .any(|entry| entry.target.as_deref() == Some("ndns get-update")),
                "the issue is audited, with no word of the answer"
            );
            fixture.shutdown().await?;
        }
        Ok(())
    }
}
