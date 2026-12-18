//! The upstream host and the name of a published web application are checked to the forms the
//! catalog documents before any request: for an addition and for a change of the upstream.

mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions define the published entry validation contract"
)]
mod tests {
    use kcc_domain::{
        DomainError,
        keendns::access::{
            AccessMode,
            entry::{EntrySpec, UpstreamProtocol, UpstreamTarget, plan_entry_add},
            options::{EntryOptions, plan_entry_options},
        },
    };

    use crate::support::{Fixture, PROFILES, TestResult};

    /// Hosts that are no address, MAC address or domain name.
    fn bad_hosts() -> Vec<String> {
        let mut hosts: Vec<String> = [
            "http://192.0.2.9",
            "a/b",
            "192.0.2.9:80",
            "user:pw@192.0.2.9",
            "*",
            "-",
            "a-",
            "-a",
            "a..b",
            "a.b.",
            "a_b",
            "999.0.2.9",
            "192.0.2",
            "02:00:00:00:00",
            "02:00:00:00:00:zz",
            "\u{0}",
            "\u{445}\u{43e}\u{441}\u{442}.\u{440}\u{444}",
            "nas\u{200b}",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        hosts.push("a".repeat(64));
        hosts.push(["a"; 130].join("."));
        hosts.push("a".repeat(1_000_000));
        hosts
    }

    /// Hosts the catalog documents: an address, a MAC address, a domain name.
    const GOOD_HOSTS: [&str; 6] = [
        "192.0.2.40",
        "2001:db8::40",
        "02:00:00:00:00:40",
        "nas",
        "host-1.lan.example",
        "xn--80ak6aa92e.xn--p1ai",
    ];

    /// A target on `host`.
    fn on(host: &str) -> UpstreamTarget {
        UpstreamTarget::new(UpstreamProtocol::Http, host.to_owned(), 8_080)
    }

    /// The router's request count, so that a planner can be shown to have asked nothing.
    fn asked(fixture: &Fixture) -> u64 {
        fixture.handle().request_count()
    }

    /// Whether `planned` is the refusal of a value's form.
    fn is_refusal<T>(planned: &Result<T, DomainError>) -> bool {
        matches!(planned, Err(DomainError::Validation { issues: _ }))
    }

    /// Lesson 9: a host of another form is refused for an addition before any request, and
    /// the documented forms are planned.
    #[tokio::test]
    async fn an_added_entry_forwards_only_to_an_address_a_mac_or_a_domain() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let before = asked(&fixture);
            for host in bad_hosts() {
                let wanted = EntrySpec::new("ent-1".to_owned(), on(&host));
                let planned = plan_entry_add(fixture.context(), &wanted).await;
                let shown = host.chars().take(40).collect::<String>();
                assert!(
                    is_refusal(&planned) || matches!(planned, Err(DomainError::InvalidCliToken)),
                    "{firmware:?} {shown:?}: {:?}",
                    planned.err()
                );
            }
            assert_eq!(asked(&fixture), before, "{firmware:?}");
            for host in GOOD_HOSTS {
                let wanted = EntrySpec::new("ent-1".to_owned(), on(host));
                let planned = plan_entry_add(fixture.context(), &wanted).await;
                assert!(planned.is_ok(), "{firmware:?} {host}: {:?}", planned.err());
            }
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// Lesson 9: a name that is not one lowercase DNS label, or that the router reads as an
    /// option of the entry, is refused before any request.
    #[tokio::test]
    async fn an_added_entry_is_named_by_one_dns_label() -> TestResult {
        let long = "a".repeat(64);
        let huge = "a".repeat(1_000_000);
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let before = asked(&fixture);
            for name in [
                "ENT-1",
                "Ent-1",
                "ent.1",
                "a_b",
                "-a",
                "a-",
                "-",
                "*",
                "\u{445}\u{43e}\u{441}\u{442}",
                "upstream",
                "no",
                "auth",
                "security-level",
                "ssl",
                "domain",
                long.as_str(),
                huge.as_str(),
            ] {
                let wanted = EntrySpec::new(name.to_owned(), on("192.0.2.40"));
                let planned = plan_entry_add(fixture.context(), &wanted).await;
                assert!(is_refusal(&planned), "{firmware:?} {name:.40}: {planned:?}");
            }
            assert_eq!(asked(&fixture), before, "{firmware:?}");
            for name in ["ent-1", "a", "9", "app-2-b", "a".repeat(63).as_str()] {
                let mut wanted = EntrySpec::new(name.to_owned(), on("192.0.2.40"));
                wanted.mode = AccessMode::None;
                let planned = plan_entry_add(fixture.context(), &wanted).await;
                assert!(planned.is_ok(), "{firmware:?} {name}: {:?}", planned.err());
            }
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// Lesson 9: the same host rule holds when the upstream of a listed entry is changed.
    #[tokio::test]
    async fn a_changed_upstream_forwards_only_to_an_address_a_mac_or_a_domain() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            assert!(fixture.handle().configure("ip http proxy app-1"));
            let before = asked(&fixture);
            for host in bad_hosts() {
                let mut wanted = EntryOptions::new();
                wanted.upstream = Some(on(&host));
                let planned = plan_entry_options(fixture.context(), "app-1", &wanted).await;
                let shown = host.chars().take(40).collect::<String>();
                assert!(
                    is_refusal(&planned) || matches!(planned, Err(DomainError::InvalidCliToken)),
                    "{firmware:?} {shown:?}: {:?}",
                    planned.err()
                );
            }
            assert_eq!(asked(&fixture), before, "{firmware:?}");
            for host in GOOD_HOSTS {
                let mut wanted = EntryOptions::new();
                wanted.upstream = Some(on(host));
                let planned = plan_entry_options(fixture.context(), "app-1", &wanted).await;
                assert!(planned.is_ok(), "{firmware:?} {host}: {:?}", planned.err());
            }
            fixture.shutdown().await?;
        }
        Ok(())
    }
}
