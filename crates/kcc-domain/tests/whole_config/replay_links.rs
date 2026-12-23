//! (B) The Internet connection and Wi-Fi operations replayed on the interfaces of the
//! configuration, and the segment create and delete.

use kcc_domain::{
    DomainId, interfaces, segments,
    wan::{self, StaticAddress},
    wifi::{self, Encryption},
};
use kcc_rci::ObjectName;
use secrecy::SecretString;
use serde_json::Value;

use crate::{
    capture::TestResult,
    outcome,
    replay_ops::{Outcomes, Replayed, go, keys, text},
    support::Fixture,
};

/// The Internet connection operations the PPPoE operations of the main replay leave: create,
/// addresses, password, connection source and default route.
async fn wan_more(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Wan;
    let created: ObjectName = "PPPoE31".parse()?;
    let request = |name: &ObjectName, planned: kcc_domain::Result<kcc_domain::ChangeOp>| {
        let op = planned?;
        wan::change_request(name, &op)
    };
    go(
        fixture,
        out,
        (domain, "create"),
        request(&created, wan::plan_create(router, &created).await),
    )
    .await?;
    let via: ObjectName = "GigabitEthernet1".parse()?;
    for name in keys(rc, "/interface")
        .into_iter()
        .filter(|name| name.starts_with("PPPoE") || name.starts_with("GigabitEthernet1"))
    {
        let object: ObjectName = name.parse()?;
        match interfaces::detect_management(router, &object).await {
            Ok(verdict) => {
                let fixed = StaticAddress::new("192.0.2.31".parse()?, "255.255.255.0".parse()?);
                go(
                    fixture,
                    out,
                    (domain, "address_dhcp"),
                    request(&object, wan::plan_dhcp(router, verdict)),
                )
                .await?;
                go(
                    fixture,
                    out,
                    (domain, "address_static"),
                    request(&object, wan::plan_static_address(router, fixed, verdict)),
                )
                .await?;
            }
            Err(error) => {
                let class = outcome::of::<()>(&Err(error));
                for op in ["address_dhcp", "address_static"] {
                    out.push(Replayed::new(domain, op, class.clone()));
                }
            }
        }
        let password =
            wan::plan_password(router, &object, SecretString::from("pw-31".to_owned())).await;
        go(
            fixture,
            out,
            (domain, "password"),
            request(&object, password),
        )
        .await?;
        let connect = wan::plan_connect_via(router, &object, &via).await;
        go(
            fixture,
            out,
            (domain, "connect_via"),
            request(&object, connect),
        )
        .await?;
        let route = wan::plan_default_route(router, &object, true).await;
        go(
            fixture,
            out,
            (domain, "default_route"),
            request(&object, route),
        )
        .await?;
    }
    for name in keys(rc, "/interface").into_iter().filter(|name| {
        rc.pointer(&format!("/interface/{name}/ip/global"))
            .is_some()
    }) {
        let object: ObjectName = name.parse()?;
        let demand = wan::on_demand::plan_enabled(router, &name, true).await;
        go(
            fixture,
            out,
            (domain, "on_demand"),
            request(&object, demand),
        )
        .await?;
        let time = wan::on_demand::plan_timeout(router, &name, Some(31)).await;
        go(
            fixture,
            out,
            (domain, "on_demand_timeout"),
            request(&object, time),
        )
        .await?;
    }
    Ok(())
}

/// The Wi-Fi operations the access point operations of the main replay leave, on every
/// access point and radio of `rc`.
async fn wifi_more(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Wifi;
    for name in keys(rc, "/interface") {
        let object: ObjectName = name.parse()?;
        let request = |planned: kcc_domain::Result<kcc_domain::ChangeOp>| {
            let op = planned?;
            wifi::change_request(&object, &op)
        };
        if name.contains("AccessPoint") {
            let psk = wifi::plan_wpa_psk(
                router,
                &object,
                SecretString::from("pw-31-pw-31".to_owned()),
            );
            go(fixture, out, (domain, "wpa_psk"), request(psk)).await?;
            for (op, encryption) in [
                ("encryption_enable", Encryption::Enable),
                ("encryption_wpa2", Encryption::Wpa2),
                ("encryption_wpa3", Encryption::Wpa3),
            ] {
                go(
                    fixture,
                    out,
                    (domain, op),
                    request(wifi::plan_encryption(router, &object, encryption)),
                )
                .await?;
            }
            go(
                fixture,
                out,
                (domain, "schedule"),
                request(wifi::plan_schedule(router, &object, "schedule-1").await),
            )
            .await?;
        }
        if name.starts_with("WifiMaster") && !name.contains('/') {
            // The radio's own channel, so the static replay's read-back can show it.
            let channel = rc
                .pointer(&format!("/interface/{name}/channel"))
                .and_then(|node| text(node, "channel"))
                .unwrap_or_else(|| "6".to_owned());
            go(
                fixture,
                out,
                (domain, "channel"),
                request(wifi::plan_channel(router, &object, &channel)),
            )
            .await?;
            go(
                fixture,
                out,
                (domain, "channel_width"),
                request(wifi::plan_channel_width(router, &object, "20")),
            )
            .await?;
            go(
                fixture,
                out,
                (domain, "power"),
                request(wifi::plan_power(router, &object, 50)),
            )
            .await?;
            go(
                fixture,
                out,
                (domain, "country_code"),
                request(wifi::plan_country_code(router, &object, "ZZ")),
            )
            .await?;
            go(
                fixture,
                out,
                (domain, "band_steering"),
                request(wifi::plan_band_steering(router, &object, true)),
            )
            .await?;
        }
    }
    Ok(())
}

/// A synthetic segment planned for creation and for deletion.
///
/// The planners read the topology; the steps themselves are not sent, because a static
/// replay answers the second step of a workflow as a conflicting change.
async fn segments_ops(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let spec = segments::SegmentSpec::new(
        31,
        31,
        "192.0.2.1".parse()?,
        "255.255.255.0".parse()?,
        "192.0.2.10".parse()?,
        "192.0.2.50".parse()?,
        vec!["GigabitEthernet0/3".to_owned()],
    );
    let planned = |result: kcc_domain::Result<kcc_domain::ChangeOp>| match result {
        Ok(_op) => outcome::Outcome::Planned,
        Err(error) => outcome::of::<()>(&Err(error)),
    };
    let create = planned(segments::plan_create(router, &spec).await);
    out.push(Replayed::new(DomainId::Segments, "create", create));
    let delete = planned(segments::plan_delete(router, &spec).await);
    out.push(Replayed::new(DomainId::Segments, "delete", delete));
    Ok(())
}

/// Every operation of this module.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    wan_more(fixture, rc, out).await?;
    wifi_more(fixture, rc, out).await?;
    segments_ops(fixture, out).await
}
