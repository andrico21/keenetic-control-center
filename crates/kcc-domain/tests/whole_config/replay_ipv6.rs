//! (B) The IPv6 firewall and the pinholes, replayed on one synthetic list and host and on every rule
//! and pinhole the configuration lists.

use kcc_domain::{
    DomainId,
    firewall::{
        ipv6::{
            change as firewall,
            model::{Endpoint, Ports, Protocol, Rule},
            read as listing,
        },
        model::{Action, Direction},
    },
    nat::pinhole::{
        change as pinholes,
        model::{Pinhole, Protocol as PinholeProtocol},
        read as rows,
    },
};

use crate::{
    capture::TestResult,
    replay_net::applied,
    replay_ops::{Outcomes, Replayed},
    support::Fixture,
};

/// A rule on a synthetic list added, bound, unbound and removed; every listed rule removed; a
/// synthetic pinhole added and removed, and every listed pinhole removed.
pub(crate) async fn replay(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let rule = Rule::new(
        (Action::Permit, Protocol::Tcp),
        (Endpoint::Any, Ports::Any),
        (Endpoint::Any, Ports::new("destination-port", 8_081, None)?),
    )?;
    let rules = DomainId::Firewall;
    let add = applied(
        fixture,
        firewall::plan_add_rule(router, "acl-v6-31", &rule).await,
        async |changes, _ctx, op| firewall::apply(changes, op).await,
    )
    .await?;
    out.push(Replayed::new(rules, "ipv6_rule", add));
    let bind = applied(
        fixture,
        firewall::plan_bind(router, "Bridge0", "acl-v6-31", Direction::In).await,
        async |changes, _ctx, op| firewall::apply(changes, op).await,
    )
    .await?;
    out.push(Replayed::new(rules, "ipv6_binding", bind));
    let unbind = applied(
        fixture,
        firewall::plan_unbind(router, "Bridge0", "acl-v6-31", Direction::In).await,
        async |changes, _ctx, op| firewall::apply(changes, op).await,
    )
    .await?;
    out.push(Replayed::new(rules, "ipv6_binding", unbind));
    let remove = applied(
        fixture,
        firewall::plan_remove_rule(router, "acl-v6-31", &rule).await,
        async |changes, _ctx, op| firewall::apply(changes, op).await,
    )
    .await?;
    out.push(Replayed::new(rules, "ipv6_rule", remove));
    let listed = listing::listing(router).await?;
    for list in listed.lists() {
        for entry in list.entries() {
            let Some(found) = Rule::from_words(entry.rule().words()) else {
                continue;
            };
            let outcome = applied(
                fixture,
                firewall::plan_remove_rule(router, list.name(), &found).await,
                async |changes, _ctx, op| firewall::apply(changes, op).await,
            )
            .await?;
            out.push(Replayed::new(rules, "ipv6_rule", outcome));
        }
    }
    let host = Pinhole::new("02:00:00:00:31:31")?
        .with_protocol(PinholeProtocol::Tcp)
        .with_ports(8_081, None)?;
    for planned in [
        pinholes::plan_add(router, &host).await,
        pinholes::plan_remove(router, &host).await,
    ] {
        let outcome = applied(fixture, planned, async |changes, _ctx, op| {
            pinholes::apply(changes, op).await
        })
        .await?;
        out.push(Replayed::new(DomainId::Nat, "ipv6_pinhole", outcome));
    }
    for row in rows::rows(router).await? {
        let Some(found) = row.pinhole else {
            continue;
        };
        let outcome = applied(
            fixture,
            pinholes::plan_remove(router, &found).await,
            async |changes, _ctx, op| pinholes::apply(changes, op).await,
        )
        .await?;
        out.push(Replayed::new(DomainId::Nat, "ipv6_pinhole", outcome));
    }
    Ok(())
}
