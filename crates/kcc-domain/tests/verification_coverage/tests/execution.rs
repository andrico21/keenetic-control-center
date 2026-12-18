//! Registry coverage for domains that own their protected execution path.

use core::net::Ipv4Addr;

use kcc_app::workflow::{ChangeSet, WorkflowError};
use kcc_domain::{
    DomainError, DomainId, RouterCtx, clients, dhcp, dhcp::model::PoolConfig, interfaces, keendns,
    mesh, nat, segments,
};
use kcc_testkit::{FaultInjection, model::Firmware};
use serde_json::json;

use crate::{
    applications, configuration, leaves, mesh_plans, ntce, nvox, options, speed,
    support::{Fixture, TestResult},
    tests::checked,
};

/// Plants the lines a domain's writes act on.
fn seed_domain(fixture: &Fixture, domain: DomainId) {
    if domain == DomainId::Ntce {
        ntce::seed(fixture);
    }
    if domain == DomainId::Nvox {
        nvox::seed(fixture);
    }
}

/// Exercises public apply paths where the CLI converter is intentionally private.
pub(super) async fn check(firmware: Firmware, domain: DomainId, op: &str) -> TestResult {
    if domain == DomainId::Configuration {
        return configuration::check(firmware, op).await;
    }
    let faults = if domain == DomainId::Dhcp && op == "static_lease" {
        FaultInjection::default().silent_noop_path("ip dhcp host 02:00:00:00:67:01 192.0.2.67")
    } else {
        FaultInjection::default().silent_noop_path("parse")
    };
    let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
    seed_domain(&fixture, domain);
    let router = fixture.context();
    leaves::prepare(&fixture, domain);
    let mut changes = fixture.changes().await?;
    match domain {
        DomainId::Clients if matches!(op, "speed_limit" | "unregistered_speed_limit") => {
            speed::client_limit(&mut changes, router, op).await?;
        }
        DomainId::Clients => {
            client_write(&mut changes, router, op).await?;
        }
        DomainId::Dhcp => {
            dhcp_write(&mut changes, router, op).await?;
        }
        DomainId::Interfaces => {
            interface_write(&mut changes, router, op).await?;
        }
        DomainId::Nat => {
            nat_write(&mut changes, router, op).await?;
        }
        DomainId::Mesh => {
            checked(mesh::change_request(
                &mesh_plans::mesh_plan(router, op).await?,
            )?)?;
        }
        DomainId::KeenDns => keendns_write(&fixture, router, op).await?,
        DomainId::Segments if matches!(op, "create" | "delete") => {
            drop(changes);
            fixture.shutdown().await?;
            return segment(firmware, op).await;
        }
        DomainId::Segments => {
            speed::segment_option(&mut changes, router, op).await?;
        }
        DomainId::Ntce => ntce::write(&mut changes, router, op).await?,
        DomainId::Applications => {
            drop(changes);
            fixture.shutdown().await?;
            return applications::write(firmware, op).await;
        }
        DomainId::Nvox => nvox::write(&mut changes, router, op).await?,
        DomainId::Dyndns | DomainId::Wifi | DomainId::Monitor => {
            leaves::write(&fixture, &mut changes, domain, op).await?;
        }
        DomainId::System
        | DomainId::Internet
        | DomainId::Configuration
        | DomainId::Diagnostics
        | DomainId::RouterUsers
        | DomainId::Routing
        | DomainId::Policies
        | DomainId::Firewall
        | DomainId::Services
        | DomainId::Components
        | DomainId::Storage
        | DomainId::Schedules
        | DomainId::Logging
        | DomainId::Dns
        | DomainId::VpnClients
        | DomainId::VpnServers
        | DomainId::Wan
        | _ => return Err("wrong execution domain".into()),
    }
    drop(changes);
    fixture.shutdown().await
}

/// Plans the published entry write `op` on a listed entry; it must carry read-backs.
async fn keendns_write(fixture: &Fixture, router: &RouterCtx, op: &str) -> TestResult {
    use keendns::access::{
        AccessMode,
        entry::{EntrySpec, UpstreamProtocol, UpstreamTarget, plan_entry_add},
        options::{EntryOptions, plan_entry_options},
        plan_access, plan_entry_removal,
    };
    assert!(fixture.handle().configure("ip http proxy coverage67"));
    let plan = match op {
        "proxy_add" => {
            let target = UpstreamTarget::new(UpstreamProtocol::Http, "192.0.2.67".to_owned(), 80);
            plan_entry_add(router, &EntrySpec::new("coverage68".to_owned(), target)).await?
        }
        "proxy_remove" => plan_entry_removal(router, "coverage67").await?,
        "proxy_options" => {
            let mut wanted = EntryOptions::new();
            wanted.ssl_redirect = Some(true);
            plan_entry_options(router, "coverage67", &wanted).await?
        }
        _ => plan_access(router, "coverage67", AccessMode::Unrestricted).await?,
    };
    assert!(!plan.verify.is_empty(), "keendns planner lost verification");
    checked(keendns::change_request(&plan)?)
}

/// Checks that a NAT plan whose line the router acknowledges and keeps nothing of fails its
/// read-back.
async fn nat_write(changes: &mut ChangeSet, router: &RouterCtx, op: &str) -> TestResult {
    let result = match op {
        "interface" => {
            let plan = nat::change::plan_add_interface(router, "Coverage67")?;
            nat::change::apply(changes, router, &plan).await.map(drop)
        }
        "forward" => {
            let plan = nat::change::plan_add_forward(
                router,
                &nat::model::PortForward::to_address(
                    nat::model::Protocol::Tcp,
                    "ISP",
                    8_067,
                    "192.0.2.67",
                ),
            )?;
            nat::change::apply(changes, router, &plan).await.map(drop)
        }
        "ipv6_pinhole" => {
            let pinhole = nat::pinhole::model::Pinhole::new("02:00:00:00:00:67")?
                .with_protocol(nat::pinhole::model::Protocol::Tcp)
                .on_interface("ISP")
                .with_ports(8_067, None)?;
            let plan = nat::pinhole::change::plan_add(router, &pinhole).await?;
            nat::pinhole::change::apply(changes, &plan)
                .await
                .map(drop)
                .map_err(DomainError::Workflow)
        }
        _ => return Err("uncovered NAT operation".into()),
    };
    assert!(
        matches!(
            result,
            Err(DomainError::Workflow(WorkflowError::VerificationFailed {
                field: _
            }))
        ),
        "NAT no-op escaped workflow verification: {result:?}"
    );
    Ok(())
}

/// Checks interface planner expectations and their protected application.
async fn interface_write(changes: &mut ChangeSet, router: &RouterCtx, op: &str) -> TestResult {
    let target = if op == "up" { "Ethernet67" } else { "Bridge0" }.parse()?;
    let plan = match op {
        "up" => interfaces::plan_up(router, &target)?,
        "down" => interfaces::plan_down(
            router,
            &target,
            interfaces::ManagementVerdict::NotManagement,
        )?,
        "description" => interfaces::plan_description(router, &target, "coverage67")?,
        "security_level" => interfaces::plan_security_level(
            router,
            &target,
            interfaces::SecurityLevel::Public,
            interfaces::ManagementVerdict::NotManagement,
        )?,
        _ => return options::port(changes, router, op).await,
    };
    assert!(
        !plan.verify.is_empty(),
        "interface planner lost verification"
    );
    let result = interfaces::apply(changes, &target, &plan).await;
    assert!(result.is_err(), "interface no-op escaped verification");
    Ok(())
}

/// Proves segment create rejects a no-op and delete verifies its real composed plan.
async fn segment(firmware: Firmware, op: &str) -> TestResult {
    let faults = if op == "create" {
        FaultInjection::default().silent_noop_path("parse")
    } else {
        FaultInjection::default()
    };
    let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
    let spec = segments::SegmentSpec::new(
        67,
        67,
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(255, 255, 255, 0),
        Ipv4Addr::new(192, 0, 2, 67),
        Ipv4Addr::new(192, 0, 2, 70),
        Vec::new(),
    );
    let mut changes = fixture.changes().await?;
    match op {
        "create" => assert!(
            segments::create(&mut changes, fixture.context(), &spec)
                .await
                .is_err(),
            "segment no-op escaped verification"
        ),
        "delete" => {
            let receipt = segments::create(&mut changes, fixture.context(), &spec).await?;
            segments::delete(&mut changes, fixture.context(), receipt).await?;
        }
        _ => return Err("uncovered segment operation".into()),
    }
    drop(changes);
    fixture.shutdown().await
}

/// Exercises client plans through their real host-aware apply path.
async fn client_write(changes: &mut ChangeSet, router: &RouterCtx, op: &str) -> TestResult {
    let client: clients::Client =
        serde_json::from_value(json!({"mac":"02:00:00:00:67:01","registered":false}))?;
    let plan = match op {
        "register" => clients::plan_register(router, "02:00:00:00:67:01".parse()?, "coverage67")?,
        "remove" => clients::plan_remove(router, "02:00:00:00:10:01")?,
        "access" => clients::plan_access(router, &client, "coverage67", clients::Access::Deny)?,
        "schedule" => clients::plan_schedule(router, &client, "coverage67", "Schedule0")?,
        "policy" => clients::plan_policy(router, &client, "coverage67", "Policy0")?,
        "priority" => clients::plan_priority(router, &client, "coverage67", 3)?,
        "default_policy" => clients::plan_default_policy(
            router,
            clients::PolicySelection::Access(clients::Access::Deny),
        )?,
        "interface_policy" => clients::plan_interface_policy(
            router,
            "Bridge0",
            clients::PolicySelection::Access(clients::Access::Deny),
        )?,
        _ => return Err("uncovered client operation".into()),
    };
    let result = clients::apply(changes, router, &plan).await;
    assert!(
        matches!(result, Err(WorkflowError::VerificationFailed { field: _ })),
        "client no-op escaped verification: {result:?}"
    );
    Ok(())
}

/// Supplies a real bound pool before exercising static-lease verification.
async fn dhcp_write(changes: &mut ChangeSet, router: &RouterCtx, op: &str) -> TestResult {
    let pool = PoolConfig::new(
        "Coverage67".to_owned(),
        Ipv4Addr::new(192, 0, 2, 67),
        Ipv4Addr::new(192, 0, 2, 70),
    )
    .with_interface("Bridge0".to_owned());
    if op == "static_lease" {
        drop(dhcp::apply(changes, router, &dhcp::plan_pool(router, &pool)?).await?);
    }
    let plan = match op {
        "pool" => dhcp::plan_pool(router, &pool)?,
        "static_lease" => {
            dhcp::plan_static_lease(
                router,
                "02:00:00:00:67:01".parse()?,
                Ipv4Addr::new(192, 0, 2, 67),
            )
            .await?
        }
        _ => return Err("uncovered DHCP operation".into()),
    };
    let result = dhcp::apply(changes, router, &plan).await;
    assert!(
        matches!(result, Err(WorkflowError::VerificationFailed { field: _ })),
        "DHCP no-op escaped verification: {result:?}"
    );
    Ok(())
}
