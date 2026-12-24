//! What the planners make of the captured answers: a pool's interface placed by its name,
//! the rebind protection member, and a channel the router reports.

use core::net::Ipv4Addr;

use kcc_domain::{DomainError, RouterCtx, dhcp, dns, wifi};
use kcc_rci::{Mac, ObjectName};
use serde_json::Value;

use crate::{capture::TestResult, decodes, decodes_text};

/// Todo 34: the static-lease planner places every pool of the capture.
///
/// The first address of each pool that binds an interface, by id or by name, is inside its
/// own pool: the plan holds, or the address is leased to another host; it is never refused
/// as outside the pool, and no pool is unreadable.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_dhcp_pool_interfaces() -> TestResult {
    decodes_text(async |router: &RouterCtx| -> Result<usize, String> {
        let pools = dhcp::read_pools(router)
            .await
            .map_err(|error| error.to_string())?;
        let mut placed = 0_usize;
        for pool in pools.iter().filter(|pool| pool.interface.is_some()) {
            let Some(first) = pool
                .range_begin
                .as_deref()
                .and_then(|text| text.parse::<Ipv4Addr>().ok())
            else {
                continue;
            };
            let mac: Mac = "02:00:00:00:34:01"
                .parse()
                .map_err(|_error| "the test MAC".to_owned())?;
            match dhcp::plan_static_lease(router, mac, first).await {
                Ok(_) | Err(DomainError::StaticLeaseAddressInUse) => placed += 1,
                Err(error) => return Err(format!("a pool's first address: {error}")),
            }
        }
        if placed > 0 {
            Ok(placed)
        } else {
            Err("no pool bound an interface".to_owned())
        }
    })
    .await
}

/// Todo 34: `dns-proxy.rebind-protect` is an object of keyword flags, as the read-back
/// reads it (`{"auto": true}`).
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_dns_rebind_protect_member() -> TestResult {
    decodes(async |router: &RouterCtx| -> Result<Value, String> {
        let configuration = dns::read_configuration(router)
            .await
            .map_err(|error| error.to_string())?;
        let member = configuration
            .dns_proxy
            .and_then(|proxy| proxy.get("rebind-protect").cloned())
            .ok_or("no rebind-protect member")?;
        let flags = member
            .as_object()
            .filter(|keywords| !keywords.is_empty() && keywords.values().all(Value::is_boolean));
        flags
            .map(|_keywords| member.clone())
            .ok_or_else(|| "the member is not an object of keyword flags".to_owned())
    })
    .await
}

/// Todo 34: the channel each radio reports, a number, is one the planner accepts.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_wifi_reported_channels_are_planned() -> TestResult {
    decodes(async |router: &RouterCtx| -> Result<usize, String> {
        let radios = wifi::read_radios(router)
            .await
            .map_err(|error| error.to_string())?;
        let mut planned = 0_usize;
        for (id, radio) in &radios {
            let Some(channel) = radio.channel.as_ref() else {
                continue;
            };
            let text = channel
                .as_str()
                .map_or_else(|| channel.to_string(), str::to_owned);
            let name = ObjectName::try_from(id.clone()).map_err(|error| error.to_string())?;
            drop(
                wifi::plan_channel(router, &name, &text)
                    .map_err(|error| format!("a reported channel is refused: {error}"))?,
            );
            planned += 1;
        }
        if planned > 0 {
            Ok(planned)
        } else {
            Err("no radio reports a channel".to_owned())
        }
    })
    .await
}
