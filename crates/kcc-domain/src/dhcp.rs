//! DHCP pools, static leases, bindings, and ARP neighbours.

mod binding;
mod command;
mod lease;
pub mod model;

use core::{net::Ipv4Addr, ptr, result::Result as CoreResult, slice, str::from_utf8};

use kcc_app::workflow::{ChangeSet, CliChangeResult, WorkflowError};
use kcc_catalog::ValidationIssue;
use kcc_rci::{ConfigKind, Mac};
use secrecy::ExposeSecret as _;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use self::model::{Binding, Neighbour, Pool, PoolConfig, StaticLease};
use crate::{
    ChangeOp, DomainDescriptor, DomainError, DomainId, OperationDescriptor, Result, RouterCtx,
    cli_token, decode, descriptor, planning, read_show, read_show_with,
};

/// DHCP read inventory.
const READS: &[OperationDescriptor] = &[
    descriptor::read("pools", "ip dhcp pool"),
    descriptor::read("static_leases", "ip dhcp host"),
    descriptor::read("bindings", "show ip dhcp bindings"),
    descriptor::read("neighbours", "show ip arp"),
];

/// DHCP write inventory.
const WRITES: &[OperationDescriptor] = &[
    descriptor::write("pool", "ip dhcp pool"),
    descriptor::write("static_lease", "ip dhcp host"),
];

/// DHCP domain metadata.
pub const DESCRIPTOR: DomainDescriptor = DomainDescriptor {
    id: DomainId::Dhcp,
    read_ops: READS,
    write_ops: WRITES,
    required_components: &[],
};

/// Reads DHCP pools from the running configuration text.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`]), or when a reply or a plan
/// does not have the expected shape ([`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn read_pools(router: &RouterCtx) -> Result<Vec<Pool>> {
    let bytes = router.client.download_config(ConfigKind::Running).await?;
    let text = from_utf8(bytes.expose_secret()).map_err(|_error| DomainError::InvalidResponse)?;
    Ok(model::parse_pools(text))
}

/// Reads running static leases through `show rc ip dhcp host`.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn read_static_leases(router: &RouterCtx) -> Result<Vec<StaticLease>> {
    let answer = router
        .client
        .show_rc(json!({"ip":{"dhcp":{"host":{}}}}))
        .await?;
    decode_config_rows(router.client.log_id(), &answer, "/ip/dhcp/host")
}

/// Reads current DHCP bindings.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn read_bindings(router: &RouterCtx) -> Result<Vec<Binding>> {
    read_show_with(
        &router.client,
        &["show", "ip", "dhcp", "bindings"],
        lease::rows,
    )
    .await
}

/// Reads current ARP neighbours.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn read_neighbours(router: &RouterCtx) -> Result<Vec<Neighbour>> {
    read_show(&router.client, &["show", "ip", "arp"]).await
}

/// Plans a complete DHCP pool configuration; the pool name is one router object name, and
/// more than one DNS server is refused before any request.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_pool(router: &RouterCtx, pool: &PoolConfig) -> Result<ChangeOp> {
    let name = cli_token::object_name(&pool.name)?;
    let mut inputs = vec![
        ("ip dhcp pool", json!({"name":name})),
        (
            "ip dhcp pool range",
            json!({"begin":pool.range_begin.to_string(),"end":pool.range_end.to_string()}),
        ),
        (
            "ip dhcp pool default-router",
            json!({"address":pool.default_router.to_string()}),
        ),
        ("ip dhcp pool lease", json!({"lease":pool.lease_seconds})),
        (
            "ip dhcp pool enable",
            if pool.enabled {
                json!({})
            } else {
                json!({"no":true})
            },
        ),
    ];
    match pool.dns_servers.as_deref() {
        None => {}
        Some([]) => inputs.push(("ip dhcp pool dns-server", json!({"no":true}))),
        Some([address]) => inputs.push((
            "ip dhcp pool dns-server",
            json!({"address1":address.to_string()}),
        )),
        Some(_) => {
            return Err(DomainError::Validation {
                issues: vec![ValidationIssue::InvalidValue {
                    field: "dns".to_owned(),
                }],
            });
        }
    }
    if !pool.interface.is_empty() {
        inputs.push(("ip dhcp pool bind", json!({"interface":pool.interface})));
    }
    command::plan(router, &inputs)
}

/// Plans a static lease only after validating the bound pool subnet and duplicate address.
///
/// A pool binds its interface by the interface's id or by its name (`interface-name` in
/// `show interface`), as a real KN-1811 on 5.1.10 does for a renamed interface.
///
/// # Errors
///
/// Returns an error when the lease is outside its pool
/// ([`DomainError::StaticLeaseOutsidePool`]), when a pool binds a name that no single
/// interface answers to and no other pool holds the address
/// ([`DomainError::UnreadableAnswer`]), when the address is leased to another MAC
/// ([`DomainError::StaticLeaseAddressInUse`]), when the catalog refuses a planned request
/// ([`DomainError::Validation`]), or when a router request fails or its reply does not
/// decode ([`DomainError::Rci`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan_static_lease(
    router: &RouterCtx,
    mac: Mac,
    address: Ipv4Addr,
) -> Result<ChangeOp> {
    let lease_mac = mac.to_string();
    let pools = read_pools(router).await?;
    let bindings = read_bindings(router).await?;
    let leases = read_static_leases(router).await?;
    let interfaces: Value = read_show(&router.client, &["show", "interface"]).await?;
    if !binding::contains(&pools, &interfaces, address)? {
        return Err(DomainError::StaticLeaseOutsidePool);
    }
    let address_text = address.to_string();
    let assigned_elsewhere = bindings
        .iter()
        .map(|binding| (binding.mac.as_deref(), binding.address.as_deref()))
        .chain(
            leases
                .iter()
                .map(|lease| (lease.mac.as_deref(), lease.address.as_deref())),
        )
        .any(|(assigned_mac, assigned_address)| {
            assigned_address == Some(address_text.as_str())
                && assigned_mac.is_some_and(|value| !value.eq_ignore_ascii_case(&lease_mac))
        });
    if assigned_elsewhere {
        return Err(DomainError::StaticLeaseAddressInUse);
    }
    command::plan(
        router,
        &[(
            "ip dhcp host",
            json!({"host":lease_mac,"ip":address.to_string()}),
        )],
    )
}

/// Plans removing the static lease of `mac`: the one row the router keeps for it, named by
/// its whole key (the MAC address as the router lists it).
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no lease of `mac`,
/// [`DomainError::ItemAmbiguous`] when it lists more than one, the read's error
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`], [`DomainError::InvalidResponse`]),
/// and [`DomainError::Validation`] when the catalog refuses the request.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_remove_static_lease(router: &RouterCtx, mac: Mac) -> Result<ChangeOp> {
    let wanted = mac.to_string();
    let leases = read_static_leases(router).await?;
    let held = planning::only(leases.iter().filter_map(|lease| {
        lease
            .mac
            .as_deref()
            .filter(|found| found.eq_ignore_ascii_case(&wanted))
    }))?;
    command::plan(router, &[("ip dhcp host", json!({"host":held,"no":true}))])
}

/// Plans removing the DHCP pool `name`, named by its whole key.
///
/// A pool that still serves a static lease is refused: when no other pool holds the address
/// of a static lease, removing the pool would leave the lease outside every pool, which a
/// new lease is refused for as well.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no pool `name`,
/// [`DomainError::ItemAmbiguous`] when it lists more than one, [`DomainError::DhcpPoolInUse`]
/// when a static lease would be left outside every pool, [`DomainError::UnreadableAnswer`]
/// when a pool binds a name that no single interface answers to, the reads' errors
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`]), and [`DomainError::Validation`]
/// when the catalog refuses the request.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan_remove_pool(router: &RouterCtx, name: &str) -> Result<ChangeOp> {
    let pools = read_pools(router).await?;
    let held = planning::only(
        pools
            .iter()
            .filter(|pool| pool.name.as_deref() == Some(name)),
    )?;
    let others: Vec<Pool> = pools
        .iter()
        .filter(|pool| !ptr::eq(*pool, held))
        .cloned()
        .collect();
    let leases = read_static_leases(router).await?;
    let interfaces: Value = read_show(&router.client, &["show", "interface"]).await?;
    for address in leases
        .iter()
        .filter_map(|lease| lease.address.as_deref()?.parse::<Ipv4Addr>().ok())
    {
        let serves = binding::contains(slice::from_ref(held), &interfaces, address)?;
        if serves && !binding::contains(&others, &interfaces, address)? {
            return Err(DomainError::DhcpPoolInUse);
        }
    }
    command::plan(
        router,
        &[(
            "ip dhcp pool",
            json!({"name":cli_token::object_name(name)?,"no":true}),
        )],
    )
}

/// Executes a DHCP plan through the protected workflow, which reads every line and static
/// lease back before it audits the change.
///
/// # Errors
///
/// Returns an error when the change workflow fails: dispatch, read-back or audit (a
/// [`WorkflowError`]).
// NOT cancel-safe: cancelled after the CLI request is sent, the router stays changed
// and the read-back verification never runs.
#[inline]
pub async fn apply(
    changes: &mut ChangeSet,
    _router: &RouterCtx,
    operation: &ChangeOp,
) -> CoreResult<CliChangeResult, WorkflowError> {
    changes.apply_cli(command::request(operation)?).await
}

/// Decodes the configuration rows at `pointer` of the router logged as `router`.
///
/// # Errors
///
/// Returns an error when `pointer` is absent ([`DomainError::InvalidResponse`]) or its
/// rows do not decode ([`DomainError::UnreadableAnswer`]).
fn decode_config_rows<T>(
    router: &str,
    answer: &kcc_rci::ConfigurationAnswer,
    pointer: &str,
) -> Result<Vec<T>>
where
    T: DeserializeOwned,
{
    let rows = answer
        .configuration_tree()
        .pointer(pointer)
        .ok_or(DomainError::InvalidResponse)?;
    let resource = format!("show rc{}", pointer.replace('/', " "));
    decode::value(router, &resource, rows)
}
