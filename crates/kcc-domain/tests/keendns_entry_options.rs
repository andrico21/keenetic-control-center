//! Changing the upstream and the options of a published web application, and removing one:
//! the entry is listed under exactly that spelling, only what differs is sent, and the router's
//! answer is read back.

#[expect(
    dead_code,
    reason = "the shared race helpers; this suite needs part of them"
)]
#[path = "neighbour_race/race.rs"]
mod race;
mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the published entry change contract"
)]
mod tests {
    use kcc_catalog::Risk;
    use kcc_domain::{
        DomainError,
        keendns::{
            self,
            access::{
                AccessMode,
                entry::{UpstreamProtocol, UpstreamTarget},
                options::{EntryOptions, plan_entry_options},
                plan_entry_removal, read_access,
            },
        },
    };
    use kcc_testkit::FaultInjection;

    use crate::{
        race::{FIRST_READ_BACK, slow_router, while_meddling},
        support::{Fixture, PROFILES, TestResult},
    };

    /// Makes the entries `app-1` and `app-2` beside each other.
    fn plant(fixture: &Fixture) {
        for line in [
            "ip http proxy app-1",
            "ip http proxy app-1 upstream http 192.0.2.40 8080",
            "ip http proxy app-2",
            "ip http proxy app-2 security-level public",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
    }

    /// The configuration lines kcc sent.
    fn sent(fixture: &Fixture) -> Vec<String> {
        fixture
            .handle()
            .request_log()
            .iter()
            .flat_map(|record| record.commands().flatten().map(str::to_owned))
            .filter(|line| !line.starts_with("show "))
            .collect()
    }

    /// Options asking for a redirect and the KeenDNS domain.
    fn flags(ssl_redirect: bool, ndns_domain: bool) -> EntryOptions {
        let mut wanted = EntryOptions::new();
        wanted.ssl_redirect = Some(ssl_redirect);
        wanted.ndns_domain = Some(ndns_domain);
        wanted
    }

    /// Lesson 6: only the differing lines are sent, in the catalog's spelling, as a management
    /// change, and the entry beside stays as it was.
    #[tokio::test]
    async fn only_what_differs_is_sent_and_the_neighbour_stays() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            plant(&fixture);
            let mut wanted = flags(true, false);
            wanted.upstream = Some(UpstreamTarget::new(
                UpstreamProtocol::Https,
                "192.0.2.41".to_owned(),
                8_443,
            ));
            let plan = plan_entry_options(fixture.context(), "app-1", &wanted).await?;
            assert_eq!(plan.risk, Risk::Management, "{firmware:?}");
            let mut changes = fixture.changes().await?;
            drop(changes.apply_cli(keendns::change_request(&plan)?).await?);
            drop(changes);
            assert_eq!(
                sent(&fixture),
                [
                    "ip http proxy app-1 upstream https 192.0.2.41 8443",
                    "ip http proxy app-1 ssl redirect"
                ],
                "{firmware:?}"
            );
            let entries = read_access(fixture.context()).await?;
            let first = entries.iter().find(|entry| entry.name == "app-1");
            assert!(
                first.is_some_and(|entry| entry.ssl_redirect),
                "{firmware:?}"
            );
            let beside = entries.iter().find(|entry| entry.name == "app-2");
            assert!(beside.is_some(), "{firmware:?}");
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// Lesson 4: the catalog matches keyword values case-blind, so the words of a mode and of a
    /// protocol are too, whichever surface they come from.
    #[test]
    fn a_mode_or_protocol_word_is_matched_in_any_letter_case() {
        for word in ["password", "PASSWORD", "Password"] {
            assert_eq!(
                AccessMode::from_name(word),
                Some(AccessMode::PasswordProtected)
            );
        }
        assert_eq!(AccessMode::from_name("everyone"), None);
        assert_eq!(
            UpstreamProtocol::from_word("Connect"),
            Some(UpstreamProtocol::Connect)
        );
    }

    /// Lesson 6: a change and a removal read the entries beside them back, public ones with their
    /// level and their `auth` as they were, so a router that takes a neighbour with the change
    /// fails it.
    #[tokio::test]
    async fn a_change_and_a_removal_read_the_entries_beside_them_back() -> TestResult {
        let fixture = Fixture::spawn(PROFILES[1]).await?;
        plant(&fixture);
        assert!(fixture.handle().configure("ip http proxy app-2 auth"));
        let change = plan_entry_options(fixture.context(), "app-1", &flags(true, false)).await?;
        let removal = plan_entry_removal(fixture.context(), "app-1").await?;
        for plan in [change, removal] {
            let checks = serde_json::to_string(&plan.verify)?;
            for expected in ["app-2", "security-level", "auth"] {
                assert!(checks.contains(expected), "{expected}: {checks}");
            }
        }
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 3: an entry the router lists under another spelling, or not at all, is refused
    /// before anything is sent: a line for it would create a new entry.
    #[tokio::test]
    async fn an_entry_is_named_as_the_router_lists_it() -> TestResult {
        let fixture = Fixture::spawn(PROFILES[1]).await?;
        plant(&fixture);
        for name in ["APP-1", "app-3", "app"] {
            let planned = plan_entry_options(fixture.context(), name, &flags(true, true)).await;
            assert!(
                matches!(planned, Err(DomainError::ItemAbsent)),
                "{name}: {planned:?}"
            );
            let removal = plan_entry_removal(fixture.context(), name).await;
            assert!(
                matches!(removal, Err(DomainError::ItemAbsent)),
                "{name}: {removal:?}"
            );
        }
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
        Ok(())
    }

    /// A change that asks for what the entry already holds is refused: its lines would be read
    /// back as true before the change.
    #[tokio::test]
    async fn a_change_that_changes_nothing_is_refused() -> TestResult {
        let fixture = Fixture::spawn(PROFILES[1]).await?;
        plant(&fixture);
        assert!(
            fixture
                .handle()
                .configure("ip http proxy app-1 ssl redirect")
        );
        let mut same = flags(true, false);
        same.upstream = Some(UpstreamTarget::new(
            UpstreamProtocol::Http,
            "192.0.2.40".to_owned(),
            8_080,
        ));
        let planned = plan_entry_options(fixture.context(), "app-1", &same).await;
        assert!(
            matches!(planned, Err(DomainError::Validation { issues: _ })),
            "{planned:?}"
        );
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 6: a router that acknowledges the lines and keeps the old entry fails the
    /// read-back.
    #[tokio::test]
    async fn an_acknowledged_change_that_keeps_the_old_entry_fails() -> TestResult {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(PROFILES[1], faults).await?;
        plant(&fixture);
        let plan = plan_entry_options(fixture.context(), "app-1", &flags(true, true)).await?;
        let mut changes = fixture.changes().await?;
        let outcome = changes.apply_cli(keendns::change_request(&plan)?).await;
        drop(changes);
        assert!(outcome.is_err(), "{outcome:?}");
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 9: a hostile host or a zero port is refused before any request.
    #[tokio::test]
    async fn a_hostile_upstream_is_refused_before_any_request() -> TestResult {
        let fixture = Fixture::spawn(PROFILES[1]).await?;
        plant(&fixture);
        let before = fixture.handle().request_count();
        let mut wanted = EntryOptions::new();
        wanted.upstream = Some(UpstreamTarget::new(
            UpstreamProtocol::Http,
            "nas lan; reboot".to_owned(),
            80,
        ));
        assert!(matches!(
            plan_entry_options(fixture.context(), "app-1\nx", &wanted).await,
            Err(DomainError::InvalidCliToken)
        ));
        assert!(matches!(
            plan_entry_options(fixture.context(), "app-1", &wanted).await,
            Err(DomainError::InvalidCliToken)
        ));
        wanted.upstream = Some(UpstreamTarget::new(
            UpstreamProtocol::Http,
            "192.0.2.50".to_owned(),
            0,
        ));
        assert!(matches!(
            plan_entry_options(fixture.context(), "app-1", &wanted).await,
            Err(DomainError::Validation { issues: _ })
        ));
        assert_eq!(fixture.handle().request_count(), before);
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 2: the sole entry is removed and the removal verifies, although the router then
    /// has no `proxy` node; an entry beside it keeps its lines.
    #[tokio::test]
    async fn the_sole_entry_is_removed_and_verifies() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            plant(&fixture);
            let mut changes = fixture.changes().await?;
            for name in ["app-1", "app-2"] {
                let plan = plan_entry_removal(fixture.context(), name).await?;
                assert_eq!(plan.risk, Risk::Management);
                drop(changes.apply_cli(keendns::change_request(&plan)?).await?);
            }
            drop(changes);
            assert_eq!(
                sent(&fixture),
                ["no ip http proxy app-1", "no ip http proxy app-2"],
                "{firmware:?}"
            );
            assert_eq!(read_access(fixture.context()).await?, Vec::new());
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// Lesson 6: a router that drops or changes the entry beside the one changed or removed while
    /// the change is read back fails the change.
    #[tokio::test]
    async fn a_neighbour_the_change_drops_or_changes_fails_it() -> TestResult {
        for removing in [false, true] {
            for meddling in [
                "no ip http proxy app-2 auth",
                "no ip http proxy app-2 security-level public",
                "no ip http proxy app-2",
            ] {
                let fixture = slow_router(FaultInjection::default()).await?;
                plant(&fixture);
                assert!(fixture.handle().configure("ip http proxy app-2 auth"));
                let plan = if removing {
                    plan_entry_removal(fixture.context(), "app-1").await?
                } else {
                    plan_entry_options(fixture.context(), "app-1", &flags(true, false)).await?
                };
                let mut changes = fixture.changes().await?;
                let work = changes.apply_cli(keendns::change_request(&plan)?);
                let outcome =
                    Box::pin(while_meddling(&fixture, FIRST_READ_BACK, &[meddling], work)).await?;
                drop(changes);
                assert!(outcome.is_err(), "{removing} {meddling}: {outcome:?}");
                fixture.shutdown().await?;
            }
        }
        Ok(())
    }
}
