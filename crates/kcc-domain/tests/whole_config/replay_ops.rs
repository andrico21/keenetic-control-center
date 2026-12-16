//! (B) Write operations replayed against the router through the planners and the
//! protected workflow the Web, CLI and MCP use, on targets taken from its configuration.

use core::fmt;

use kcc_app::workflow::{ChangeRequest, CliChangeRequest};
use kcc_domain::{
    DomainError, DomainId,
    interfaces::{
        self, SecurityLevel,
        port_link::{self, Duplex, Setting, Speed},
    },
    wan, wifi,
};
use kcc_rci::ObjectName;
use serde_json::Value;

use crate::{
    capture::TestResult,
    outcome::{self, Outcome},
    replay_acl, replay_admin, replay_apps, replay_dns, replay_dyndns, replay_ipv6, replay_lan,
    replay_links, replay_monitor, replay_net, replay_ntce, replay_nvox, replay_segments,
    replay_servers, replay_system, replay_tunnel, replay_vpn, replay_wifi,
    support::Fixture,
};

/// One replayed operation and its outcome.
pub(crate) struct Replayed {
    /// Its domain.
    pub domain: DomainId,
    /// Its registry write operation.
    pub op: &'static str,
    /// The change variant it replayed, for the domains with a change enum.
    pub variant: Option<String>,
    /// What it did.
    pub outcome: Outcome,
}

impl Replayed {
    /// The outcome of `op` of `domain`.
    pub(crate) const fn new(domain: DomainId, op: &'static str, outcome: Outcome) -> Self {
        Self {
            domain,
            op,
            variant: None,
            outcome,
        }
    }

    /// The outcome of one value of the change enum of `domain`.
    pub(crate) fn of_change(domain: DomainId, change: &impl fmt::Debug, outcome: Outcome) -> Self {
        let shown = format!("{change:?}");
        let name: String = shown
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .collect();
        Self {
            domain,
            op: "",
            variant: Some(name),
            outcome,
        }
    }
}

/// The outcomes of a replay run.
pub(crate) type Outcomes = Vec<Replayed>;

/// Plans, sends and records the operation `op` of `domain`.
pub(crate) async fn go(
    fixture: &Fixture,
    out: &mut Outcomes,
    (domain, op): (DomainId, &'static str),
    request: kcc_domain::Result<CliChangeRequest>,
) -> TestResult {
    out.push(Replayed::new(domain, op, send(fixture, request).await?));
    Ok(())
}

/// Sends the planned `request` (a plain RCI change) in a change set of its own.
pub(crate) async fn send_rci(
    fixture: &Fixture,
    request: kcc_domain::Result<ChangeRequest>,
) -> TestResult<Outcome> {
    let planned = match request {
        Ok(planned) => planned,
        Err(error) => return Ok(outcome::of::<()>(&Err(error))),
    };
    let mut changes = fixture.changes().await?;
    let result = changes
        .apply(planned)
        .await
        .map(drop)
        .map_err(DomainError::from);
    drop(changes);
    Ok(outcome::of(&result))
}

/// Sends the planned `request` in a change set of its own; a planning error is its
/// outcome without sending anything.
pub(crate) async fn send(
    fixture: &Fixture,
    request: kcc_domain::Result<CliChangeRequest>,
) -> TestResult<Outcome> {
    let planned = match request {
        Ok(planned) => planned,
        Err(error) => return Ok(outcome::of::<()>(&Err(error))),
    };
    let mut changes = fixture.changes().await?;
    let result = changes
        .apply_cli(planned)
        .await
        .map(drop)
        .map_err(DomainError::from);
    drop(changes);
    Ok(outcome::of(&result))
}

/// The member names of the object at `pointer` of `rc`.
pub(crate) fn keys(rc: &Value, pointer: &str) -> Vec<String> {
    rc.pointer(pointer)
        .and_then(Value::as_object)
        .map_or_default(|members| members.keys().cloned().collect())
}

/// The rows of the array at `pointer` of `rc`.
pub(crate) fn rows<'tree>(rc: &'tree Value, pointer: &str) -> &'tree [Value] {
    rc.pointer(pointer)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// The text member `name` of `row`.
pub(crate) fn text(row: &Value, name: &str) -> Option<String> {
    row.get(name).and_then(Value::as_str).map(str::to_owned)
}

/// Every interface operation on every interface of `rc`, each `down` and
/// `security_level` after the management read the Web does first.
async fn interfaces_ops(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Interfaces;
    for name in keys(rc, "/interface") {
        let object: ObjectName = name.parse()?;
        let apply =
            async |planned: kcc_domain::Result<kcc_domain::ChangeOp>| -> TestResult<Outcome> {
                let op = match planned {
                    Ok(op) => op,
                    Err(error) => return Ok(outcome::of::<()>(&Err(error))),
                };
                let mut changes = fixture.changes().await?;
                let result = interfaces::apply(&mut changes, &object, &op)
                    .await
                    .map(drop)
                    .map_err(DomainError::from);
                Ok(outcome::of(&result))
            };
        out.push(Replayed::new(
            domain,
            "up",
            apply(interfaces::plan_up(router, &object)).await?,
        ));
        let described = interfaces::plan_description(router, &object, "text-31");
        out.push(Replayed::new(
            domain,
            "description",
            apply(described).await?,
        ));
        for (op, setting) in [
            ("speed", Setting::Speed(Speed::Auto)),
            ("duplex", Setting::Duplex(Duplex::Auto)),
            ("flowcontrol", Setting::FlowControl),
            ("link_group", Setting::Aggregation),
        ] {
            let planned = port_link::plan(router, &object, setting).await;
            out.push(Replayed::new(domain, op, apply(planned).await?));
        }
        match interfaces::detect_management(router, &object).await {
            Ok(verdict) => {
                let down = interfaces::plan_down(router, &object, verdict);
                out.push(Replayed::new(domain, "down", apply(down).await?));
                let level = interfaces::plan_security_level(
                    router,
                    &object,
                    SecurityLevel::Private,
                    verdict,
                );
                out.push(Replayed::new(domain, "security_level", apply(level).await?));
            }
            Err(error) => {
                let class = outcome::of::<()>(&Err(error));
                for op in ["down", "security_level"] {
                    out.push(Replayed::new(domain, op, class.clone()));
                }
            }
        }
    }
    Ok(())
}

/// The Wi-Fi access point operations on every access point of `rc`.
async fn wifi_ops(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Wifi;
    for name in keys(rc, "/interface")
        .into_iter()
        .filter(|name| name.contains("AccessPoint"))
    {
        let object: ObjectName = name.parse()?;
        let request = |planned: kcc_domain::Result<kcc_domain::ChangeOp>| {
            let op = planned?;
            wifi::change_request(&object, &op)
        };
        for enabled in [true, false] {
            let up = request(wifi::plan_up(router, &object, enabled).await);
            out.push(Replayed::new(domain, "up", send(fixture, up).await?));
        }
        let ssid = request(wifi::plan_ssid(router, &object, "ssid-31"));
        out.push(Replayed::new(domain, "ssid", send(fixture, ssid).await?));
        let hidden = request(wifi::plan_hide_ssid(router, &object, false));
        out.push(Replayed::new(
            domain,
            "hide_ssid",
            send(fixture, hidden).await?,
        ));
    }
    Ok(())
}

/// The Internet connection operations with a read on every PPPoE connection of `rc`.
async fn wan_ops(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Wan;
    for name in keys(rc, "/interface")
        .into_iter()
        .filter(|name| name.starts_with("PPPoE"))
    {
        let object: ObjectName = name.parse()?;
        let request = |planned: kcc_domain::Result<kcc_domain::ChangeOp>| {
            let op = planned?;
            wan::change_request(&object, &op)
        };
        let mtu = request(wan::plan_mtu(router, &object, 1_400).await);
        out.push(Replayed::new(domain, "mtu", send(fixture, mtu).await?));
        let priority = request(wan::plan_priority(router, &object, 1_000).await);
        out.push(Replayed::new(
            domain,
            "priority",
            send(fixture, priority).await?,
        ));
        let identity = request(wan::plan_identity(router, &object, "user-31").await);
        out.push(Replayed::new(
            domain,
            "identity",
            send(fixture, identity).await?,
        ));
        let delete = request(wan::plan_delete(router, &object).await);
        out.push(Replayed::new(
            domain,
            "delete",
            send(fixture, delete).await?,
        ));
    }
    Ok(())
}

/// Every driven operation, in domain order.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value) -> TestResult<Outcomes> {
    let mut out = Outcomes::new();
    replay_vpn::replay(fixture, rc, &mut out).await?;
    replay_tunnel::replay(fixture, &mut out).await?;
    interfaces_ops(fixture, rc, &mut out).await?;
    wifi_ops(fixture, rc, &mut out).await?;
    wan_ops(fixture, rc, &mut out).await?;
    replay_admin::replay(fixture, rc, &mut out).await?;
    replay_net::replay(fixture, rc, &mut out).await?;
    replay_lan::replay(fixture, rc, &mut out).await?;
    replay_ipv6::replay(fixture, &mut out).await?;
    replay_system::replay(fixture, rc, &mut out).await?;
    replay_servers::replay(fixture, rc, &mut out).await?;
    replay_links::replay(fixture, rc, &mut out).await?;
    replay_wifi::replay(fixture, rc, &mut out).await?;
    replay_dns::replay(fixture, rc, &mut out).await?;
    replay_segments::replay(fixture, rc, &mut out).await?;
    replay_ntce::replay(fixture, rc, &mut out).await?;
    replay_apps::replay(fixture, rc, &mut out).await?;
    replay_nvox::replay(fixture, rc, &mut out).await?;
    replay_dyndns::replay(fixture, rc, &mut out).await?;
    replay_acl::replay(fixture, rc, &mut out).await?;
    replay_monitor::replay(fixture, &mut out).await?;
    Ok(out)
}
