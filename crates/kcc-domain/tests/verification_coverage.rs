//! Registry-wide verification coverage through real domain planners and converters.

#[expect(
    dead_code,
    reason = "this suite uses only the router with the keyword filter component"
)]
#[path = "keyword_support/router.rs"]
mod router;
mod support;

#[path = "verification_coverage/tests/administration.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test helpers assert the real planner contract"
)]
mod administration;
#[path = "verification_coverage/tests/applications.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "async test helpers assert the real execution contract"
)]
mod applications;
#[path = "verification_coverage/tests/configuration.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "async test helpers assert the real execution contract"
)]
mod configuration;
#[path = "verification_coverage/tests/entware.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test helpers propagate planner failures"
)]
mod entware;
#[path = "verification_coverage/tests/execution.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "async test helpers assert the real execution contract"
)]
mod execution;
#[path = "verification_coverage/tests/leaves.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test helpers assert the real planner contract"
)]
mod leaves;
#[path = "verification_coverage/tests/mesh.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test helpers propagate planner failures"
)]
mod mesh_plans;
#[path = "verification_coverage/tests/network.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test helpers assert the real planner contract"
)]
mod network;
#[path = "verification_coverage/tests/ntce.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "async test helpers assert the real execution contract"
)]
mod ntce;
#[path = "verification_coverage/tests/nvox.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "async test helpers assert the real execution contract"
)]
mod nvox;
#[path = "verification_coverage/tests/options.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "async test helpers assert the real planner contract"
)]
mod options;
#[path = "verification_coverage/tests/speed.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test helpers assert the real execution contract"
)]
mod speed;
#[path = "verification_coverage/tests/storage_plans.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test helpers propagate planner failures"
)]
mod storage_plans;
#[path = "verification_coverage/tests/tracking.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test helpers assert the real planner contract"
)]
mod tracking;
#[path = "verification_coverage/tests/vpn.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    reason = "test helpers propagate planner setup failures"
)]
mod vpn;
#[path = "verification_coverage/tests/wireguard.rs"]
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "async test helpers assert the real execution contract"
)]
mod wireguard;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration assertions establish the verification contract"
)]
mod tests {
    extern crate alloc;

    use alloc::collections::BTreeSet;

    use kcc_app::workflow::{CliChangeRequest, WorkflowError};
    use kcc_catalog::Risk;
    use kcc_domain::{DomainError, DomainId, registry, services, verification};
    use kcc_testkit::{
        FakeRouter,
        model::{Firmware, Model, Profile},
    };

    use crate::{
        administration, entware, execution, network, ntce, options, storage_plans,
        support::{Fixture, PROFILES, TestResult, toggle_service},
        tracking, vpn, wireguard,
    };

    /// Checks the converter's actual expectations without manufacturing a verification list.
    pub(crate) fn checked(request: CliChangeRequest) -> TestResult {
        verification::require(&request)?;
        drop(request);
        Ok(())
    }

    /// Dropping a stateful planner's expectations must fail before router dispatch.
    #[tokio::test]
    async fn missing_verification_is_refused_before_dispatch() -> TestResult {
        for firmware in PROFILES {
            let fixture = Fixture::spawn(firmware).await?;
            let service = toggle_service(firmware);
            let plan = services::plan_service(fixture.context(), service, true)?;
            let mut request = services::change_request(&plan)?;
            request.verify.clear();
            let before = fixture.handle().request_count();
            assert!(matches!(
                verification::require(&request),
                Err(DomainError::Workflow(WorkflowError::VerificationFailed { field }))
                    if field == format!("service {service}")
            ));
            assert_eq!(fixture.handle().request_count(), before);
            fixture.shutdown().await?;
        }
        Ok(())
    }

    /// Plants the items the write operations act on: the Wi-Fi network, the uplink connection and an
    /// Internet connection with a priority.
    fn seed_state(fixture: &Fixture) {
        assert!(
            fixture.handle().configure("interface PPPoE67 ip global 67"),
            "the connection type operations need an Internet connection"
        );
        assert!(
            fixture.handle().configure("mws wlan Coverage67"),
            "the Wi-Fi network operations need a network to act on"
        );
        assert!(
            fixture
                .handle()
                .configure("interface WifiMaster1/WifiStation0 ssid coverage69"),
            "forgetting a Wi-Fi uplink needs a connection to forget"
        );
    }

    /// A router of every profile and one reporting 5.2.2, each with the guard's name for its
    /// firmware.
    ///
    /// The 5.2 line is not a fake-router profile: a KN-1811 that reports 5.2.2 gets the 5.2
    /// catalog, and only the operations no earlier profile has are checked on it.
    async fn guard_fixtures() -> TestResult<Vec<(Firmware, Fixture)>> {
        let mut fixtures = Vec::new();
        for firmware in PROFILES {
            fixtures.push((firmware, Fixture::spawn(firmware).await?));
        }
        let newest = *PROFILES.last().ok_or("no profile")?;
        fixtures.push((
            newest,
            Fixture::spawn_builder(
                FakeRouter::builder(Profile::latest(Model::Kn1811))
                    .firmware("5.2.2", "5.02.C.2.0-0"),
                None,
            )
            .await?,
        ));
        Ok(fixtures)
    }

    /// The `Domain/operation` key of every state-changing registry write.
    fn state_changing_writes() -> BTreeSet<String> {
        registry()
            .iter()
            .flat_map(|domain| {
                domain
                    .write_ops
                    .iter()
                    .filter(|operation| operation.risk != Risk::Read)
                    .map(|operation| format!("{:?}/{}", domain.id, operation.name))
            })
            .collect()
    }

    /// Whether the write has its own check outside the per-profile loop: the keyword filter, the
    /// VRRP tracking writes and the writes of [`ONLY_IN_5_2`] only a 5.2 catalog has.
    fn checked_apart(domain: DomainId, name: &str) -> bool {
        tracking::covers(domain, name)
            || (domain == DomainId::Ntce && ntce::covers(name))
            || only_in_5_2(&format!("{domain:?}/{name}"))
    }

    /// Whether the `Domain/operation` key is listed in [`ONLY_IN_5_2`].
    fn only_in_5_2(key: &str) -> bool {
        ONLY_IN_5_2
            .iter()
            .any(|(operation, _reason)| *operation == key)
    }

    /// The registry writes of the KeeneticOS 5.2 catalog alone, each with the suite that reaches its
    /// planner on a router that reports 5.2: `PROFILES` has no 5.2 line to run them on.
    const ONLY_IN_5_2: &[(&str, &str)] = &[(
        "Wan/host_uniq",
        "wan_host_uniq sets and clears the tag and reads it back on a fake that reports 5.2.2",
    )];

    /// Every available state-changing registry operation reaches its real planner or executor.
    ///
    /// C-25: a registry write that no profile's catalog has fails instead of being skipped.
    #[tokio::test]
    async fn registry_writes_require_verification_or_documented_action() -> TestResult {
        let mut never_available = state_changing_writes();
        let fixtures = guard_fixtures().await?;
        let last = fixtures.len().saturating_sub(1);
        for (round, (firmware, fixture)) in fixtures.into_iter().enumerate() {
            seed_state(&fixture);
            for domain in registry() {
                for operation in domain.write_ops {
                    let key = format!("{:?}/{}", domain.id, operation.name);
                    if operation.risk == Risk::Read
                        || !operation.available(&fixture.context().catalog)
                        || (round == last && !never_available.contains(&key))
                        || checked_apart(domain.id, operation.name)
                    {
                        continue;
                    }
                    let _first: bool = never_available.remove(&key);
                    if let Some(reason) = operation.action_without_state() {
                        assert!(!reason.is_empty(), "action requires a reason");
                        continue;
                    }
                    let result = match domain.id {
                        DomainId::System if options::covers(operation.name) => {
                            options::check(&fixture, operation.name).await
                        }
                        DomainId::KeenDns
                            if matches!(
                                operation.name,
                                "proxy_access" | "proxy_add" | "proxy_remove" | "proxy_options"
                            ) =>
                        {
                            execution::check(firmware, domain.id, operation.name).await
                        }
                        DomainId::System
                        | DomainId::Services
                        | DomainId::KeenDns
                        | DomainId::Schedules
                        | DomainId::Logging
                        | DomainId::RouterUsers
                        | DomainId::Components => {
                            administration::check(fixture.context(), domain.id, operation.name)
                        }
                        DomainId::Wifi if operation.name.starts_with("acl_") => {
                            execution::check(firmware, domain.id, operation.name).await
                        }
                        DomainId::Wan
                        | DomainId::Wifi
                        | DomainId::Dns
                        | DomainId::Policies
                        | DomainId::Routing
                        | DomainId::Firewall => {
                            network::check(fixture.context(), domain.id, operation.name).await
                        }
                        DomainId::Entware => entware::check(fixture.context(), operation.name),
                        DomainId::VpnServers if wireguard::covers(operation.name) => {
                            wireguard::write(firmware, operation.name).await
                        }
                        DomainId::VpnClients | DomainId::VpnServers => {
                            assert!(fixture.handle().configure("interface PPTP67"));
                            vpn::check(fixture.context(), domain.id, operation.name).await
                        }
                        DomainId::Clients
                        | DomainId::Dyndns
                        | DomainId::Dhcp
                        | DomainId::Segments
                        | DomainId::Interfaces
                        | DomainId::Nat
                        | DomainId::Configuration
                        | DomainId::Ntce
                        | DomainId::Applications
                        | DomainId::Nvox
                        | DomainId::Monitor
                        | DomainId::Mesh => {
                            execution::check(firmware, domain.id, operation.name).await
                        }
                        DomainId::Storage => storage_plans::check(&fixture, operation.name).await,
                        DomainId::Internet | DomainId::Diagnostics | _ => {
                            Err("uncovered registry write".into())
                        }
                    };
                    result.map_err(|error| {
                        format!(
                            "{firmware} {:?}/{} ({}): {error}",
                            domain.id, operation.name, operation.catalog_path
                        )
                    })?;
                }
            }
            fixture.shutdown().await?;
        }
        for covered in ntce::keyword_checks().await? {
            let _first: bool = never_available.remove(&covered);
        }
        tracking::check_all(&mut never_available).await?;
        never_available.retain(|key| !only_in_5_2(key));
        assert!(
            never_available.is_empty(),
            "registry writes no catalog has: {never_available:?}"
        );
        Ok(())
    }
}
