//! (B) The firewall, DHCP pools and clients, replayed on the items of the configuration
//! and on one synthetic item of each kind.

use kcc_domain::{
    DomainError, DomainId, clients,
    dhcp::{self, model::PoolConfig},
    firewall::{
        self,
        model::{Action, Direction, Protocol, Rule},
    },
};
use serde_json::Value;

use crate::{
    capture::TestResult,
    outcome,
    replay_net::applied,
    replay_ops::{Outcomes, Replayed, rows, text},
    support::Fixture,
};

/// A static lease for every configured DHCP host of `rc`, at its configured address.
async fn dhcp_ops(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    for row in rows(rc, "/ip/dhcp/host") {
        let (Some(mac), Some(ip)) = (text(row, "mac"), text(row, "ip")) else {
            continue;
        };
        let planned = dhcp::plan_static_lease(router, mac.parse()?, ip.parse()?).await;
        let result = match planned {
            Ok(op) => {
                let mut changes = fixture.changes().await?;
                dhcp::apply(&mut changes, router, &op)
                    .await
                    .map(drop)
                    .map_err(DomainError::from)
            }
            Err(error) => Err(error),
        };
        out.push(Replayed::new(
            DomainId::Dhcp,
            "static_lease",
            outcome::of(&result),
        ));
        let removal = applied(
            fixture,
            dhcp::plan_remove_static_lease(router, mac.parse()?).await,
            async |changes, ctx, op| dhcp::apply(changes, ctx, op).await,
        )
        .await?;
        out.push(Replayed::new(DomainId::Dhcp, "static_lease", removal));
    }
    Ok(())
}

/// The clients each client operation is replayed on.
const CLIENT_SAMPLE: usize = 3;

/// Rules added, removed, disabled and moved on every access list of `rc`, and bindings.
async fn firewall_ops(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let mut lists: Vec<String> = rows(rc, "/access-list")
        .iter()
        .filter_map(|row| text(row, "acl"))
        .collect();
    lists.sort();
    lists.dedup();
    lists.push("acl-31".to_owned());
    for list in lists {
        let rule = Rule::new(Action::Permit, Protocol::Tcp, "192.0.2.0", "198.51.100.0");
        let mut plans = vec![
            (
                "rule",
                firewall::change::plan_add_rule(router, &list, &rule),
            ),
            (
                "rule",
                firewall::change::plan_remove_rule(router, &list, &rule),
            ),
            (
                "binding",
                firewall::change::plan_bind(router, "Bridge0", &list, Direction::In, true),
            ),
            (
                "binding",
                firewall::change::plan_bind(router, "Bridge0", &list, Direction::In, false),
            ),
        ];
        match firewall::read::configured_list(router, &list).await {
            Ok(listed) => {
                for item in &listed {
                    plans.push((
                        "rule",
                        firewall::change::plan_order_rule(router, &list, item, 0),
                    ));
                    if let Some(configured) = item.structured() {
                        plans.push((
                            "rule",
                            firewall::change::plan_remove_rule(router, &list, &configured.rule),
                        ));
                        plans.push((
                            "rule",
                            firewall::change::plan_rule_property(
                                router,
                                &list,
                                configured,
                                firewall::change::RuleProperty::Disable(!configured.disabled),
                            ),
                        ));
                    }
                }
            }
            Err(error) => out.push(Replayed::new(
                DomainId::Firewall,
                "rule",
                outcome::of::<()>(&Err(error)),
            )),
        }
        for (op, planned) in plans {
            let result = match planned {
                Ok(plan) => {
                    let classified = plan.classify(router).await;
                    let mut changes = fixture.changes().await?;
                    let done = firewall::change::apply(&mut changes, router, &classified)
                        .await
                        .map(drop);
                    drop(changes);
                    outcome::of(&done)
                }
                Err(error) => outcome::of::<()>(&Err(error)),
            };
            out.push(Replayed::new(DomainId::Firewall, op, result));
        }
    }
    Ok(())
}

/// A synthetic DHCP pool, and every configured pool re-planned from its own settings.
async fn dhcp_pool_ops(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let mut pools = vec![PoolConfig::new(
        "pool-31".to_owned(),
        "192.0.2.100".parse()?,
        "192.0.2.120".parse()?,
    )];
    for pool in dhcp::read_pools(router).await.unwrap_or_default() {
        if let (Some(begin), Some(end)) = (pool.range_begin, pool.range_end) {
            pools.push(PoolConfig::new(
                pool.name.unwrap_or_default(),
                begin.parse()?,
                end.parse()?,
            ));
        }
    }
    for pool in pools {
        let planned = dhcp::plan_pool(router, &pool);
        let outcome = applied(fixture, planned, async |changes, ctx, op| {
            dhcp::apply(changes, ctx, op).await
        })
        .await?;
        out.push(Replayed::new(DomainId::Dhcp, "pool", outcome));
        let removal = applied(
            fixture,
            dhcp::plan_remove_pool(router, &pool.name).await,
            async |changes, ctx, op| dhcp::apply(changes, ctx, op).await,
        )
        .await?;
        out.push(Replayed::new(DomainId::Dhcp, "pool", removal));
    }
    Ok(())
}

/// Every client operation on the first clients of the router's hotspot read: the planners
/// read nothing per client, so three of the hundreds a real router lists exercise every path.
async fn clients_ops(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let known = clients::read_clients(router).await;
    let list = known.unwrap_or_default();
    for client in list.iter().take(CLIENT_SAMPLE) {
        let (Some(mac), name) = (client.mac.clone(), clients::registration_name(client)) else {
            continue;
        };
        let selection = clients::PolicySelection::Access(clients::Access::Permit);
        let plans = [
            (
                "register",
                mac.parse()
                    .map_err(|_error| DomainError::InvalidResponse)
                    .and_then(|parsed| clients::plan_register(router, parsed, &name)),
            ),
            (
                "access",
                clients::plan_access(router, client, &name, clients::Access::Deny),
            ),
            (
                "schedule",
                clients::plan_schedule(router, client, &name, "schedule-1"),
            ),
            (
                "policy",
                clients::plan_policy(router, client, &name, "Policy0"),
            ),
            ("priority", clients::plan_priority(router, client, &name, 3)),
            (
                "default_policy",
                clients::plan_default_policy(router, selection),
            ),
            (
                "interface_policy",
                clients::plan_interface_policy(router, "Bridge0", selection),
            ),
            ("wake", clients::plan_wake(router, &mac)),
            ("remove", clients::plan_remove(router, &mac)),
        ];
        for (op, planned) in plans {
            let outcome = applied(fixture, planned, async |changes, ctx, planned_op| {
                clients::apply(changes, ctx, planned_op).await
            })
            .await?;
            out.push(Replayed::new(DomainId::Clients, op, outcome));
        }
    }
    Ok(())
}

/// Every operation of this module.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    firewall_ops(fixture, rc, out).await?;
    dhcp_ops(fixture, rc, out).await?;
    dhcp_pool_ops(fixture, out).await?;
    clients_ops(fixture, out).await
}
