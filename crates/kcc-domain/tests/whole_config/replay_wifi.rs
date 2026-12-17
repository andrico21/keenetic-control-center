//! (B) The radio options and the Wi-Fi network operations replayed on the radios and the
//! networks of the configuration, and the addition of a synthetic network.

use kcc_domain::{
    DomainId,
    wifi::{
        self, MobilityDomain, NetworkSwitch, RadioSwitch,
        network_plan::{
            plan_network_add, plan_network_ft_key, plan_network_mobility_domain,
            plan_network_remove, plan_network_switch,
        },
        network_spec::{NetworkEncryption, NetworkSpec},
        uplink::{
            self, WpsDirection,
            spec::{UplinkSecurity, UplinkSpec},
        },
    },
};
use kcc_rci::ObjectName;
use secrecy::SecretString;
use serde_json::Value;

use crate::{
    capture::TestResult,
    replay_ops::{Outcomes, go, keys},
    support::Fixture,
};

/// Every radio option of every radio of `rc`, and every network operation of every network
/// of `rc`, the removals last.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Wifi;
    for name in keys(rc, "/interface")
        .into_iter()
        .filter(|name| name.starts_with("WifiMaster") && !name.contains('/'))
    {
        let radio: ObjectName = name.parse()?;
        let request = |planned: kcc_domain::Result<kcc_domain::ChangeOp>| {
            let op = planned?;
            wifi::change_request(&radio, &op)
        };
        for switch in RadioSwitch::ALL {
            let plan = wifi::radio_options::plan_radio_switch(router, &radio, switch, true).await;
            go(fixture, out, (domain, switch.operation()), request(plan)).await?;
        }
        let standard = wifi::radio_options::plan_radio_standard(router, &radio, "N").await;
        go(fixture, out, (domain, "standard"), request(standard)).await?;
    }
    let networks = keys(rc, "/mws/wlan");
    for name in &networks {
        let id: ObjectName = name.parse()?;
        let request = |planned: kcc_domain::Result<kcc_domain::ChangeOp>| {
            let op = planned?;
            wifi::change_request(&id, &op)
        };
        for switch in NetworkSwitch::ALL {
            let plan = plan_network_switch(router, &id, switch, true).await;
            go(fixture, out, (domain, switch.operation()), request(plan)).await?;
        }
        let mdid = MobilityDomain::parse("0a0b").ok_or("a mobility domain")?;
        let mobility = plan_network_mobility_domain(router, &id, Some(&mdid)).await;
        go(fixture, out, (domain, "network_ft_mdid"), request(mobility)).await?;
        let key = SecretString::from("coverage-ft-key-31".to_owned());
        let rekey = plan_network_ft_key(router, &id, Some(key)).await;
        go(fixture, out, (domain, "network_ft_key"), request(rekey)).await?;
    }
    let bridge = keys(rc, "/interface")
        .into_iter()
        .find(|name| name.starts_with("Bridge"))
        .unwrap_or_else(|| "Bridge0".to_owned());
    let created: ObjectName = "network-31".parse()?;
    let spec = NetworkSpec::new(
        created.clone(),
        "ssid-31".to_owned(),
        SecretString::from("coverage-pw-31".to_owned()),
        bridge.parse()?,
        NetworkEncryption::Wpa2,
    );
    let addition = plan_network_add(router, &spec).await;
    let add_request = addition.and_then(|op| wifi::change_request(&created, &op));
    go(fixture, out, (domain, "network_add"), add_request).await?;
    for name in &networks {
        let id: ObjectName = name.parse()?;
        let removal = plan_network_remove(router, &id).await;
        let removal_request = removal.and_then(|op| wifi::change_request(&id, &op));
        go(fixture, out, (domain, "network_remove"), removal_request).await?;
    }
    uplinks(fixture, out).await
}

/// The Wi-Fi uplink operations replayed on the first station the router lists: a connection, a
/// WPS exchange and the removal of the connection.
async fn uplinks(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Wifi;
    let Some(station) = uplink::read(router)
        .await?
        .into_iter()
        .next()
        .map(|row| row.id)
    else {
        return Ok(());
    };
    let mut spec = UplinkSpec::new(station.parse()?, "ssid-31".to_owned(), UplinkSecurity::Wpa2);
    spec.password = Some(SecretString::from("coverage-pw-31".to_owned()));
    let request = |planned: kcc_domain::Result<kcc_domain::ChangeOp>| {
        let op = planned?;
        uplink::change_request(&op, &station)
    };
    let connection = uplink::plan_connect(router, &spec).await;
    go(
        fixture,
        out,
        (domain, "uplink_connect"),
        request(connection),
    )
    .await?;
    let exchange = uplink::plan_wps(router, &station, WpsDirection::Receive).await;
    go(fixture, out, (domain, "uplink_wps"), request(exchange)).await?;
    let removal = uplink::plan_forget(router, &station).await;
    go(fixture, out, (domain, "uplink_forget"), request(removal)).await
}
