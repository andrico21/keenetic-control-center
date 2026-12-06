//! The read of the multicast, IPv6, speed-limit and content-filter options of a router.

use alloc::collections::BTreeMap;
use core::result::Result as CoreResult;

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

use super::model::{IgmpRoles, IgmpState, Ipv6SubnetRow, MdnsState, Options, PppoePass};
use crate::{
    DomainError, Result, RouterCtx, decode,
    dns::configured::interface_filters,
    lenient::{self, lists::one_or_many},
    rc_nodes,
    traffic_shape::model::Shapes,
};

/// The one member of a keyword object (`{"slaac": true}`) that is set.
///
/// # Errors
///
/// Returns the deserializer's error for a value that is not an object of flags.
pub(super) fn keyword<'de, D>(deserializer: D) -> CoreResult<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<BTreeMap<String, bool>>::deserialize(deserializer)?;
    Ok(value.and_then(|flags| {
        flags
            .into_iter()
            .find_map(|(word, set)| set.then_some(word))
    }))
}

/// The `mdns` node.
#[derive(Default, Deserialize)]
#[serde(default)]
struct MdnsNode {
    /// The relay's switches.
    reflector: Reflector,
}

/// The switches of the multicast DNS relay.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Reflector {
    /// The relay is off.
    #[serde(deserialize_with = "lenient::boolean")]
    disable: bool,
    /// The relay is enforced.
    #[serde(deserialize_with = "lenient::boolean")]
    enforce: bool,
}

/// The `igmp-proxy` node.
#[derive(Default, Deserialize)]
#[serde(default)]
struct IgmpNode {
    /// Fast leave is on.
    #[serde(rename = "fast-leave", deserialize_with = "lenient::boolean")]
    fast_leave: bool,
    /// The pinned version, as the one keyword set.
    #[serde(deserialize_with = "keyword")]
    force: Option<String>,
}

/// The `pppoe` node.
#[derive(Default, Deserialize)]
#[serde(default)]
struct PppoeNode {
    /// The pass-through.
    pass: PassNode,
}

/// The `pppoe.pass` node: the pairs of `through`, none while nothing is set.
#[derive(Default, Deserialize)]
#[serde(default)]
struct PassNode {
    /// The pass-through pairs.
    #[serde(deserialize_with = "one_or_many")]
    through: Vec<PppoePass>,
}

/// One interface of the `interface` node, for its IGMP roles.
#[derive(Default, Deserialize)]
#[serde(default)]
struct InterfaceRow {
    /// The interface's id.
    name: String,
    /// Its IGMP roles.
    igmp: IgmpFlags,
}

/// The IGMP roles of an interface.
#[derive(Default, Deserialize)]
#[serde(default)]
struct IgmpFlags {
    /// Faces the multicast source.
    #[serde(deserialize_with = "lenient::boolean")]
    upstream: bool,
    /// Faces the viewers.
    #[serde(deserialize_with = "lenient::boolean")]
    downstream: bool,
    /// Forks the group.
    #[serde(deserialize_with = "lenient::boolean")]
    fork: bool,
}

/// The `ipv6` node.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Ipv6Node {
    /// The subnets, keyed by name.
    subnet: Option<Value>,
}

/// Decodes the node `node` of `show rc <resource>`, the default for a node the router lacks.
///
/// # Errors
///
/// Returns [`DomainError::UnreadableAnswer`] naming the first member that does not decode.
fn node<T>(router: &RouterCtx, resource: &str, node: Option<&Value>) -> Result<T>
where
    T: Default + DeserializeOwned,
{
    node.map_or_else(
        || Ok(T::default()),
        |found| decode::value(router.client.log_id(), resource, found),
    )
}

/// Reads every multicast, IPv6, speed-limit and content-filter option in one batch.
///
/// # Errors
///
/// Returns [`DomainError::Rci`] when the read fails and [`DomainError::UnreadableAnswer`]
/// when an answer does not decode.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
pub(super) async fn options(router: &RouterCtx) -> Result<Options> {
    let nodes = rc_nodes::read(
        router,
        &[
            ("mdns", json!({})),
            ("igmp-proxy", json!({})),
            ("pppoe", json!({"pass": {}})),
            ("ipv6", json!({"subnet": {}})),
            ("interface", json!({})),
            ("dns-proxy", json!({})),
            ("ip", json!({"traffic-shape": {}})),
        ],
    )
    .await?;
    let [
        mdns_tree,
        igmp_tree,
        pppoe_tree,
        ipv6_tree,
        interface,
        dns,
        ip,
    ] = nodes.as_slice()
    else {
        return Err(DomainError::InvalidResponse);
    };
    let mdns: MdnsNode = node(router, "show rc mdns", mdns_tree.as_ref())?;
    let igmp: IgmpNode = node(router, "show rc igmp-proxy", igmp_tree.as_ref())?;
    let pppoe: PppoeNode = node(router, "show rc pppoe pass", pppoe_tree.as_ref())?;
    let ipv6: Ipv6Node = node(router, "show rc ipv6 subnet", ipv6_tree.as_ref())?;
    let subnets: Vec<Ipv6SubnetRow> = ipv6.subnet.as_ref().map_or_else(
        || Ok(Vec::new()),
        |tree| {
            decode::value(
                router.client.log_id(),
                "show rc ipv6 subnet",
                &lenient::keyed_rows(tree, "name"),
            )
        },
    )?;
    let named: Vec<InterfaceRow> = interface.as_ref().map_or_else(
        || Ok(Vec::new()),
        |tree| {
            decode::value(
                router.client.log_id(),
                "show rc interface",
                &lenient::keyed_rows(tree, "name"),
            )
        },
    )?;
    Ok(Options {
        mdns: MdnsState {
            disabled: mdns.reflector.disable,
            enforced: mdns.reflector.enforce,
        },
        igmp: IgmpState {
            fast_leave: igmp.fast_leave,
            force: igmp.force,
        },
        igmp_roles: named
            .into_iter()
            .filter(|row| row.igmp.upstream || row.igmp.downstream || row.igmp.fork)
            .map(|row| IgmpRoles {
                interface: row.name,
                upstream: row.igmp.upstream,
                downstream: row.igmp.downstream,
                fork: row.igmp.fork,
            })
            .collect(),
        pppoe_pass: pppoe.pass.through.into_iter().next(),
        ipv6_subnets: subnets,
        filters: interface_filters(router.client.log_id(), dns.as_ref())?,
        shapes: Shapes::decode(router.client.log_id(), ip.as_ref(), interface.as_ref())?,
    })
}
