//! Adding a published web application: validation before any request, and a build that is read
//! back before the entry is published.

#[path = "keendns_entry/helpers.rs"]
mod helpers;
mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the published entry addition contract"
)]
mod tests {
    use kcc_app::permissions::Permission;
    use kcc_catalog::Risk;
    use kcc_domain::{
        DomainError,
        keendns::access::{
            AccessMode,
            entry::{apply::apply_entry_add, plan_entry_add},
        },
    };
    use kcc_testkit::FaultInjection;

    use crate::{
        helpers::{listed, sent, spec},
        support::{Fixture, PROFILES, TestResult},
    };

    /// The configuration lines kcc sent, one list per request: lines sent together are one change.
    fn batches(fixture: &Fixture) -> Vec<Vec<String>> {
        fixture
            .handle()
            .request_log()
            .iter()
            .map(|record| {
                record
                    .commands()
                    .flatten()
                    .filter(|line| !line.starts_with("show "))
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .filter(|lines| !lines.is_empty())
            .collect()
    }

    /// Lesson 1: the entry is built and read back as one change, and only then published as a
    /// second; the `auth` of a protected entry is in the first.
    #[tokio::test]
    async fn an_entry_is_built_first_and_published_second() -> TestResult {
        for firmware in PROFILES {
            for mode in [AccessMode::Unrestricted, AccessMode::PasswordProtected] {
                let fixture = Fixture::spawn(firmware).await?;
                let mut changes = fixture.changes().await?;
                drop(apply_entry_add(&mut changes, fixture.context(), &spec(mode)).await?);
                drop(changes);
                let mut build = vec![
                    "ip http proxy ent-1",
                    "ip http proxy ent-1 upstream http 192.0.2.40 8080",
                    "ip http proxy ent-1 ssl redirect",
                    "ip http proxy ent-1 domain ndns",
                    "ip http proxy ent-1 security-level private",
                ];
                if mode == AccessMode::PasswordProtected {
                    build.push("ip http proxy ent-1 auth");
                }
                assert_eq!(
                    batches(&fixture),
                    [build, vec!["ip http proxy ent-1 security-level public"]],
                    "{firmware:?} {mode:?}: two changes, the build first"
                );
                let entries = listed(&fixture).await?;
                let [entry] = entries.as_slice() else {
                    return Err(format!("{entries:?}").into());
                };
                assert_eq!(entry.mode, mode, "{firmware:?}");
                assert!(entry.ssl_redirect && entry.ndns_domain, "{firmware:?}");
                fixture.shutdown().await?;
            }
        }
        Ok(())
    }

    /// An addition changes what the Internet may reach, so it is a management change that needs
    /// `Write`, whatever mode it asks for.
    #[tokio::test]
    async fn an_addition_is_a_management_change_in_every_mode() -> TestResult {
        let fixture = Fixture::spawn(PROFILES[1]).await?;
        for mode in [
            AccessMode::None,
            AccessMode::Unrestricted,
            AccessMode::PasswordProtected,
        ] {
            let planned = plan_entry_add(fixture.context(), &spec(mode)).await?;
            assert_eq!(planned.risk, Risk::Management, "{mode:?}");
            assert_eq!(planned.permission, Permission::Write, "{mode:?}");
        }
        fixture.shutdown().await?;
        Ok(())
    }

    /// A private entry is one change that says its level outright: nothing publishes it.
    #[tokio::test]
    async fn a_private_entry_is_one_change() -> TestResult {
        let fixture = Fixture::spawn(PROFILES[1]).await?;
        let mut changes = fixture.changes().await?;
        drop(apply_entry_add(&mut changes, fixture.context(), &spec(AccessMode::None)).await?);
        drop(changes);
        assert!(
            !sent(&fixture)
                .iter()
                .any(|line| line.contains("security-level public") || line.ends_with(" auth")),
            "{:?}",
            sent(&fixture)
        );
        assert!(
            sent(&fixture).contains(&"ip http proxy ent-1 security-level private".to_owned()),
            "{:?}",
            sent(&fixture)
        );
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 3: a name the router lists in any letter case is refused before anything is sent.
    #[tokio::test]
    async fn a_listed_name_is_refused_in_any_letter_case() -> TestResult {
        let fixture = Fixture::spawn(PROFILES[1]).await?;
        assert!(fixture.handle().configure("ip http proxy Ent-1"));
        for name in ["ent-1"] {
            let mut wanted = spec(AccessMode::None);
            name.clone_into(&mut wanted.name);
            let planned = plan_entry_add(fixture.context(), &wanted).await;
            assert!(
                matches!(planned, Err(DomainError::ItemExists)),
                "{name}: {planned:?}"
            );
        }
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 9: a hostile name, host or port is refused before any request.
    #[tokio::test]
    async fn a_hostile_value_is_refused_before_any_request() -> TestResult {
        let fixture = Fixture::spawn(PROFILES[1]).await?;
        let before = fixture.handle().request_count();
        for name in ["ent 1", "ent-1\nip http proxy x", "", "ent;1"] {
            let mut wanted = spec(AccessMode::None);
            name.clone_into(&mut wanted.name);
            assert!(
                matches!(
                    plan_entry_add(fixture.context(), &wanted).await,
                    Err(DomainError::InvalidCliToken)
                ),
                "{name:?}"
            );
        }
        let mut wanted = spec(AccessMode::None);
        "nas lan".clone_into(&mut wanted.upstream.host);
        assert!(matches!(
            plan_entry_add(fixture.context(), &wanted).await,
            Err(DomainError::InvalidCliToken)
        ));
        wanted.upstream.host = "192.0.2.40".to_owned();
        wanted.upstream.port = 0;
        assert!(matches!(
            plan_entry_add(fixture.context(), &wanted).await,
            Err(DomainError::Validation { issues: _ })
        ));
        assert_eq!(fixture.handle().request_count(), before);
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 6: a router that acknowledges the lines and keeps nothing fails the read-back, and
    /// nothing is claimed as added.
    #[tokio::test]
    async fn an_acknowledged_line_that_changes_nothing_fails_the_addition() -> TestResult {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(PROFILES[1], faults).await?;
        let mut changes = fixture.changes().await?;
        let outcome =
            apply_entry_add(&mut changes, fixture.context(), &spec(AccessMode::None)).await;
        drop(changes);
        assert!(outcome.is_err(), "{outcome:?}");
        assert_eq!(listed(&fixture).await?, Vec::new());
        fixture.shutdown().await?;
        Ok(())
    }

    /// Lesson 6: the neighbours stay: the plan reads the other entries back, and a router that
    /// drops one with the addition fails it.
    #[tokio::test]
    async fn the_entries_beside_an_addition_are_read_back() -> TestResult {
        let fixture = Fixture::spawn(PROFILES[1]).await?;
        for line in [
            "ip http proxy app-2",
            "ip http proxy app-2 security-level public",
            "ip http proxy app-2 auth",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let planned = plan_entry_add(fixture.context(), &spec(AccessMode::None)).await?;
        let checks = serde_json::to_string(&planned.verify)?;
        assert!(
            checks.contains("app-2") && checks.contains("auth") && checks.contains("public"),
            "{checks}"
        );
        fixture.shutdown().await?;
        Ok(())
    }
}
