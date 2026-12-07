//! The options of `kcc_segments_write`: the multicast DNS relay, the IGMP proxy and its roles,
//! the PPPoE pass-through and the IPv6 subnets.

use kcc_app::workflow::WorkflowError;
use kcc_domain::segments::options::{
    self,
    error::OptionError,
    model::{IgmpRole, IgmpVersion, Ipv6Mode, Ipv6Subnet, SegmentOption},
};
use serde_json::Value;

use super::SegmentInput;
use crate::{
    KccMcp, McpFailure,
    domains::write::common::{Opened, applied, apply, needed, object},
    support::errors::{map_domain, map_workflow},
};

/// The IGMP version a call names: `auto` clears the pin.
///
/// # Errors
///
/// Returns `McpFailure::InvalidArguments` for a word that is no version.
fn version(word: &str) -> Result<Option<IgmpVersion>, McpFailure> {
    match word {
        "igmp-v1" => Ok(Some(IgmpVersion::V1)),
        "igmp-v2" => Ok(Some(IgmpVersion::V2)),
        "auto" => Ok(None),
        _ => Err(McpFailure::InvalidArguments),
    }
}

/// The options one `mdns`, `igmp_proxy`, `igmp_role`, `pppoe_pass` or `ipv6_subnet` call names.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
pub(super) fn options_of(input: &SegmentInput) -> Result<Vec<SegmentOption>, McpFailure> {
    let named = |value: &Option<String>| object(value.as_deref());
    let mut found = Vec::new();
    match input.op.as_str() {
        "mdns" => {
            found.extend(
                input
                    .enabled
                    .map(|enabled| SegmentOption::MdnsRelay { enabled }),
            );
            found.extend(
                input
                    .enforce
                    .map(|enabled| SegmentOption::MdnsEnforce { enabled }),
            );
        }
        "igmp_proxy" => {
            found.extend(
                input
                    .fast_leave
                    .map(|enabled| SegmentOption::IgmpFastLeave { enabled }),
            );
            if let Some(word) = input.version.as_deref() {
                found.push(SegmentOption::IgmpForce(version(word)?));
            }
        }
        "igmp_role" => {
            let role = match input.role.as_deref() {
                Some("upstream") => IgmpRole::Upstream,
                Some("downstream") => IgmpRole::Downstream,
                Some("fork") => IgmpRole::Fork,
                _ => return Err(McpFailure::InvalidArguments),
            };
            found.push(SegmentOption::IgmpRole {
                interface: named(&input.interface)?,
                role,
                enabled: needed(input.enabled)?,
            });
        }
        "pppoe_pass" if input.remove => found.push(SegmentOption::RemovePppoePass),
        "pppoe_pass" => found.push(SegmentOption::PppoePass {
            wan: named(&input.wan)?,
            lan: named(&input.lan)?,
        }),
        "ipv6_subnet" if input.remove => found.push(SegmentOption::RemoveIpv6Subnet {
            name: named(&input.name)?,
        }),
        _ => {
            let mut subnet = Ipv6Subnet::new(named(&input.name)?, named(&input.interface)?);
            subnet.mode = match input.mode.as_deref() {
                None => None,
                Some("slaac") => Some(Ipv6Mode::Slaac),
                Some("dhcp") => Some(Ipv6Mode::Dhcp),
                Some(_) => return Err(McpFailure::InvalidArguments),
            };
            subnet.prefix_length = input.prefix_length;
            subnet.delegate = input.delegate;
            subnet.number = input.number;
            found.push(SegmentOption::Ipv6Subnet(subnet));
        }
    }
    if found.is_empty() {
        return Err(McpFailure::InvalidArguments);
    }
    Ok(found)
}

/// The failure of an option change: the error that stopped it, with the sentence that says what
/// it left on the router.
fn failure(error: OptionError) -> McpFailure {
    let said = error.left().map(|(key, name)| (key, name.to_owned()));
    let cause = map_workflow(WorkflowError::from(error));
    match said {
        Some((left, name)) => McpFailure::Incomplete {
            left,
            name,
            cause: Box::new(cause),
        },
        None => cause,
    }
}

/// Plans and applies each of `options`, one change each, and answers with the last.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends each planned change through `apply`; dropped mid-way, the change may be
// applied without its read-back, audit receipt or timer cleanup.
pub(super) async fn change_options(
    server: &KccMcp,
    opened: &Opened,
    (options, confirm): (&[SegmentOption], bool),
) -> Result<Value, McpFailure> {
    let mut reply = Value::Null;
    for option in options {
        let operation = options::plan_option(&opened.2, option)
            .await
            .map_err(map_domain)?;
        let result = apply(
            server,
            opened,
            (&operation, confirm, async |changes| {
                options::apply(changes, &opened.2, option)
                    .await
                    .map_err(failure)
            }),
        )
        .await?;
        reply = applied(result.unsaved, &result.audit);
    }
    Ok(reply)
}
