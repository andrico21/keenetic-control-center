//! The `show rc` rows an option leaves behind, read back by their own key.

use kcc_app::workflow::VerificationSpec;
use serde_json::json;

use super::{model::SegmentOption, steps::Part};
use crate::pointer;

/// The `show rc` rows an option leaves behind, read back by their own key.
///
/// An IPv6 subnet is read by its name, an IGMP role by its interface. The key is a member of
/// the node the read returns, never a path segment, because a path segment cannot spell a
/// router's names. The change that binds a subnet reads back what the build set too: the state
/// is refreshed after the build's read-backs, which takes a change somebody else made
/// meanwhile, so the bind's read-back is the one left to notice it. `part` says which change.
pub(super) fn rows(option: &SegmentOption, part: Part) -> Vec<VerificationSpec> {
    let resource = |parts: &[&str]| parts.iter().map(|word| (*word).to_owned()).collect();
    match option {
        SegmentOption::Ipv6Subnet(subnet) => {
            let path: Vec<String> = resource(&["show", "rc", "ipv6", "subnet"]);
            let key = pointer::escape(subnet.name.as_str());
            let mut specs = Vec::new();
            if part != Part::Build {
                specs.push(VerificationSpec::new(
                    path.clone(),
                    format!("/{key}/bind"),
                    json!(subnet.bind.as_str()),
                ));
            }
            if let Some(mode) = subnet.mode {
                specs.push(VerificationSpec::new(
                    path.clone(),
                    format!("/{key}/mode/{}", mode.keyword()),
                    json!(true),
                ));
            }
            if let Some(length) = subnet.prefix_length {
                specs.push(VerificationSpec::new(
                    path,
                    format!("/{key}/prefix/length"),
                    json!(length),
                ));
            }
            specs
        }
        SegmentOption::IgmpRole {
            interface,
            role,
            enabled: true,
        } => vec![VerificationSpec::new(
            resource(&["show", "rc", "interface"]),
            format!(
                "/{}/igmp/{}",
                pointer::escape(interface.as_str()),
                role.keyword()
            ),
            json!(true),
        )],
        SegmentOption::MdnsRelay { enabled: _ }
        | SegmentOption::MdnsEnforce { enabled: _ }
        | SegmentOption::IgmpFastLeave { enabled: _ }
        | SegmentOption::IgmpForce(_)
        | SegmentOption::IgmpRole {
            interface: _,
            role: _,
            enabled: false,
        }
        | SegmentOption::PppoePass { wan: _, lan: _ }
        | SegmentOption::RemovePppoePass
        | SegmentOption::RemoveIpv6Subnet { name: _ } => Vec::new(),
    }
}
