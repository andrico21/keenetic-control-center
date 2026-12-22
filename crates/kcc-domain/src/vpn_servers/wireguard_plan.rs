//! Planning the WireGuard server changes: validated and listed first, built from the VPN client
//! planner's own lines, and read back with the neighbours that must stay.

use kcc_app::workflow::{PresencePredicate, VerificationSpec};
use kcc_catalog::ValidationIssue;
use serde_json::json;

use super::{
    read::servers,
    wireguard::{DEFAULT_V4, PeerRouting, WireGuardServer, WireGuardServerChange},
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    vpn_clients::{self, VpnClientChange, peer_readback},
};

/// The most neighbours of one change that are read back; a longer list keeps its own peer only.
const MAX_NEIGHBOURS: usize = 32;

/// A refusal of the value of `field`.
fn invalid(field: &str) -> DomainError {
    DomainError::Validation {
        issues: vec![ValidationIssue::InvalidValue {
            field: field.to_owned(),
        }],
    }
}

/// The server bound to exactly `interface`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such server, and the read's
/// errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only.
async fn listed(
    router: &RouterCtx,
    interface: &str,
) -> Result<(WireGuardServer, Vec<WireGuardServer>)> {
    let (mut found, others): (Vec<_>, Vec<_>) = servers(router)
        .await?
        .wireguard_servers
        .into_iter()
        .partition(|server| server.interface == interface);
    Ok((found.pop().ok_or(DomainError::ItemAbsent)?, others))
}

/// The read-back that the running configuration holds `words` as one line.
fn line(words: &[&str], path: &str) -> VerificationSpec {
    let mut spec = VerificationSpec::presence(
        Vec::new(),
        path.to_owned(),
        PresencePredicate::ConfigCommand,
    );
    spec.expected = json!(words);
    spec
}

/// Plans one change of a WireGuard server.
///
/// A listen port change is a management change whatever the topology says (the VPN client
/// planner floors the port of a bound server): the port is where the remote clients, kcc's own
/// connection possibly among them, reach the router.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such server or peer,
/// [`DomainError::Validation`] for a port of 0, a value the server or another server already has,
/// and a refusal of the catalog, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only.
pub(super) async fn plan(router: &RouterCtx, change: &WireGuardServerChange) -> Result<ChangeOp> {
    match change {
        WireGuardServerChange::ListenPort { interface, port } => {
            let (server, others) = listed(router, interface).await?;
            if *port == 0
                || server.listen_port == Some(*port)
                || others.iter().any(|other| other.listen_port == Some(*port))
            {
                return Err(invalid("port"));
            }
            let mut operation = vpn_clients::plan_change(
                router,
                &VpnClientChange::WireGuardListenPort {
                    name: server.interface.clone(),
                    port: *port,
                },
            )
            .await?;
            let port_text = port.to_string();
            operation.verify = vec![line(
                &[
                    "interface",
                    &server.interface,
                    "wireguard",
                    "listen-port",
                    &port_text,
                ],
                "interface wireguard listen-port",
            )];
            operation.verify.extend(others.iter().filter_map(|other| {
                let held = other.listen_port?.to_string();
                Some(line(
                    &[
                        "interface",
                        &other.interface,
                        "wireguard",
                        "listen-port",
                        &held,
                    ],
                    "interface wireguard listen-port",
                ))
            }));
            Ok(operation)
        }
        WireGuardServerChange::PeerRouting {
            interface,
            public_key,
            routing,
        } => {
            let (server, _others) = listed(router, interface).await?;
            let peer = server
                .peers
                .iter()
                .find(|peer| &peer.public_key == public_key)
                .ok_or(DomainError::ItemAbsent)?;
            if peer.routing == *routing {
                return Err(invalid("routing"));
            }
            let (name, own_key) = (server.interface.clone(), peer.public_key.clone());
            let (address, mask) = (DEFAULT_V4.0.to_owned(), DEFAULT_V4.1.to_owned());
            let step = match routing {
                PeerRouting::AllTraffic => VpnClientChange::WireGuardAllowedIp {
                    name,
                    public_key: own_key,
                    address,
                    mask,
                },
                PeerRouting::LocalAndCustom => VpnClientChange::WireGuardAllowedIpRemove {
                    name,
                    public_key: own_key,
                    address,
                    mask,
                },
            };
            let mut operation = vpn_clients::plan_change(router, &step).await?;
            operation.verify.extend(
                server
                    .peers
                    .iter()
                    .filter(|other| &other.public_key != public_key)
                    .take(MAX_NEIGHBOURS)
                    .flat_map(|other| {
                        peer_readback::range_kept(
                            &server.interface,
                            &other.public_key,
                            DEFAULT_V4,
                            other.routing == PeerRouting::AllTraffic,
                        )
                    }),
            );
            Ok(operation)
        }
    }
}
