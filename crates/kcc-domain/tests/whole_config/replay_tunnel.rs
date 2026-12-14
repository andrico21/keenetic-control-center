//! (B) The tunnel connection operations replayed on a synthetic connection added to the
//! configuration.

use kcc_domain::{
    DomainId,
    vpn_clients::{
        self,
        tunnel::{self, TunnelKind, TunnelSwitch, spec::TunnelSpec},
    },
};
use secrecy::SecretString;

use crate::{
    capture::TestResult,
    replay_ops::{Outcomes, go},
    support::Fixture,
};

/// Adds a PPTP connection, brings it down and up, and removes it, each through the planner the
/// Web, CLI and MCP use.
pub(crate) async fn replay(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::VpnClients;
    let mut spec = TunnelSpec::new(
        TunnelKind::Pptp,
        "PPTP31".to_owned(),
        SecretString::from("peer-31.example.test".to_owned()),
    );
    spec.login = Some("user-31".to_owned());
    spec.password = Some(SecretString::from("coverage-pw-31".to_owned()));
    let added = tunnel::plan_add(router, &spec).await;
    go(
        fixture,
        out,
        (domain, "tunnel_add"),
        added.and_then(|op| vpn_clients::change_request(&op)),
    )
    .await?;
    for switch in [TunnelSwitch::Up, TunnelSwitch::Down] {
        let planned = tunnel::plan_switch(router, "PPTP31", switch).await;
        go(
            fixture,
            out,
            (domain, "tunnel_switch"),
            planned.and_then(|op| vpn_clients::change_request(&op)),
        )
        .await?;
    }
    let removed = tunnel::plan_remove(router, "PPTP31").await;
    go(
        fixture,
        out,
        (domain, "tunnel_remove"),
        removed.and_then(|op| vpn_clients::change_request(&op)),
    )
    .await
}
