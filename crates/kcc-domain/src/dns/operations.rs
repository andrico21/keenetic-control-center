//! The DNS domain's operation tables and its read of the running configuration.

use serde_json::Value;

use super::DnsConfiguration;
use crate::{OperationDescriptor, Result, RouterCtx, decode, descriptor, rc_nodes};

/// DNS reads.
pub(super) const READS: &[OperationDescriptor] = &[
    descriptor::read("dns_proxy", "show dns-proxy"),
    descriptor::read("running_configuration", "dns-proxy"),
    descriptor::read("nextdns", "nextdns"),
];

/// DNS writes.
pub(super) const WRITES: &[OperationDescriptor] = &[
    descriptor::write("tls_upstream", "dns-proxy tls upstream"),
    descriptor::write("https_upstream", "dns-proxy https upstream"),
    descriptor::write("filter_engine", "dns-proxy filter engine"),
    descriptor::write("filter_profile", "dns-proxy filter profile"),
    descriptor::write("intercept", "dns-proxy intercept enable"),
    descriptor::write("rebind_protect", "dns-proxy rebind-protect"),
    descriptor::write("max_ttl", "dns-proxy max-ttl"),
    descriptor::write("route", "dns-proxy route object-group"),
    descriptor::write("name_server", "ip name-server"),
    descriptor::write("static_host", "ip host"),
    descriptor::write("fqdn_group", "object-group fqdn"),
    descriptor::write("nextdns_assign", "nextdns assign"),
];

/// Reads the DNS roots of the running configuration and the custom filter profile list.
///
/// Each is its own item of one batch; a node the router lacks ("not found") is absent. The
/// list is asked by its own node, as the router's web page asks it, and is put into
/// `dns-proxy` as `filter.profile`.
///
/// # Errors
///
/// Returns the read's error, or [`crate::DomainError::UnreadableAnswer`] when the tree
/// does not decode.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(super) async fn read_configuration(router: &RouterCtx) -> Result<DnsConfiguration> {
    let requested = [
        ("dns-proxy", serde_json::json!({})),
        ("ip", serde_json::json!({"host": {}, "name-server": {}})),
        ("object-group", serde_json::json!({"fqdn": {}})),
        ("nextdns", serde_json::json!({})),
        ("dns-proxy", serde_json::json!({"filter": {"profile": {}}})),
    ];
    let mut nodes = rc_nodes::read(router, &requested).await?;
    let listed = nodes
        .pop()
        .flatten()
        .and_then(|mut proxy| proxy.pointer_mut("/filter/profile").map(Value::take));
    let mut tree: serde_json::Map<String, Value> = requested
        .iter()
        .zip(nodes)
        .filter_map(|((name, _), node)| Some(((*name).to_owned(), node?)))
        .collect();
    if let Some(profiles) = listed {
        merge_profiles(&mut tree, profiles);
    }
    decode::value(
        router.client.log_id(),
        "show rc dns-proxy ip object-group nextdns",
        &Value::Object(tree),
    )
}

/// Puts the router's custom filter profile list into the `dns-proxy` node of `tree`.
fn merge_profiles(tree: &mut serde_json::Map<String, Value>, profiles: Value) {
    let proxy = tree
        .entry("dns-proxy")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if let Some(members) = proxy.as_object_mut()
        && let Some(filter) = members
            .entry("filter")
            .or_insert_with(|| Value::Object(serde_json::Map::new()))
            .as_object_mut()
    {
        drop(filter.insert("profile".to_owned(), profiles));
    }
}
