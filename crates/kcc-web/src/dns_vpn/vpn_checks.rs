//! How the VPN dialogs' values are checked before anything is sent, and the VPN client
//! or server changes each plans.

use kcc_domain::{
    vpn_clients::{VpnClientChange, WireGuardPeerStatus},
    vpn_servers::VpnServerChange,
};
use kcc_i18n::{bundle::MessageKey, keys};

use super::{
    check,
    check::Optional,
    vpn_forms::{Server, VpnForm},
    vpn_peer_allowed::{self, Difference},
    vpn_peer_edit::{CHANGED, Edited},
    vpn_planned, vpn_read, vpn_wireguard,
};
use crate::page_kit::{form::Errors, request::Params};

/// Checked VPN changes, ready to plan.
pub(crate) type Planned = vpn_planned::Planned;

/// The changes `values` ask for in the dialog `form`, or the field errors that stop them.
///
/// `edited` is the peer an edit names, as the router lists it now; an edit without one
/// names no peer, which is the finding [`CHANGED`].
///
/// # Errors
///
/// Returns every field whose value is not valid.
pub(crate) fn check(
    form: VpnForm,
    values: &Params,
    edited: Option<&Edited>,
) -> Result<Planned, Errors> {
    let mut errors = Errors::new();
    let planned = match form {
        VpnForm::Create | VpnForm::Import => created(values, &mut errors),
        VpnForm::Peer => peer_added(values, &mut errors),
        VpnForm::PeerEdit => peer_edited(values, &mut errors, edited),
        VpnForm::Pool(server) => {
            let begin = required(
                &mut errors,
                ("begin", keys::WEB_DNS_ERROR_ADDRESS),
                check::ip(values.text("begin")),
            );
            let size = optional(
                &mut errors,
                ("size", keys::WEB_VPN_ERROR_SIZE),
                check::optional_number(values.text("size"), 1),
            );
            Planned::Servers(vec![match server {
                Server::Vpn => VpnServerChange::VpnPool { begin, size },
                Server::Sstp => VpnServerChange::SstpPool { begin, size },
                Server::OpenConnect => VpnServerChange::OpenConnectPool { begin, size },
            }])
        }
        VpnForm::Dns(server) => {
            let primary = required(
                &mut errors,
                ("primary", keys::WEB_DNS_ERROR_ADDRESS),
                check::ip(values.text("primary")),
            );
            let secondary = optional_ip(&mut errors, "secondary", values);
            Planned::Servers(vec![match server {
                Server::Vpn => VpnServerChange::VpnDns { primary, secondary },
                Server::Sstp => VpnServerChange::SstpDns { primary, secondary },
                Server::OpenConnect => VpnServerChange::OpenConnectDns { primary, secondary },
            }])
        }
        VpnForm::Ipsec => ipsec(values, &mut errors),
        VpnForm::WireGuardPort => vpn_wireguard::port(values, &mut errors),
        VpnForm::WireGuardRouting => vpn_wireguard::routing(values, &mut errors),
    };
    if errors.is_empty() {
        Ok(planned)
    } else {
        Err(errors)
    }
}

/// `parsed`, or the field error `(name, error)` recorded in `errors`.
pub(super) fn required(
    errors: &mut Errors,
    (name, error): (&'static str, MessageKey),
    parsed: Option<String>,
) -> String {
    if parsed.is_none() {
        errors.push((name, error));
    }
    parsed.unwrap_or_default()
}

/// The optional `parsed`, or the field error `(name, error)` recorded in `errors`.
pub(super) fn optional<T>(
    errors: &mut Errors,
    (name, error): (&'static str, MessageKey),
    parsed: Optional<T>,
) -> Option<T> {
    parsed.unwrap_or_else(|_invalid| {
        errors.push((name, error));
        None
    })
}

/// The optional IP address in the field `name`.
fn optional_ip(errors: &mut Errors, name: &'static str, values: &Params) -> Option<String> {
    let parsed = check::optional(values.text(name), check::ip);
    optional(errors, (name, keys::WEB_DNS_ERROR_ADDRESS), parsed)
}

/// A new WireGuard connection: created, with a router-generated key and the optional port.
fn created(values: &Params, errors: &mut Errors) -> Planned {
    let name = required(
        errors,
        ("name", keys::WEB_VPN_ERROR_NAME),
        check::tunnel(values.text("name")),
    );
    let port = optional(
        errors,
        ("port", keys::WEB_DNS_ERROR_PORT),
        check::port(values.text("port")),
    );
    let mut changes = vec![
        VpnClientChange::Create { name: name.clone() },
        VpnClientChange::GenerateWireGuardPrivateKey { name: name.clone() },
    ];
    if let Some(number) = port {
        changes.push(VpnClientChange::WireGuardListenPort { name, port: number });
    }
    Planned::Clients(changes)
}

/// A WireGuard peer added with the key typed in the dialog.
fn peer_added(values: &Params, errors: &mut Errors) -> Planned {
    let key = required(
        errors,
        ("key", keys::WEB_VPN_ERROR_KEY),
        check::wireguard_key(values.text("key")),
    );
    peer(values, errors, key, None)
}

/// A WireGuard peer edited: the peer `edited` names, as the router lists it now; an edit that
/// names no peer is the finding [`CHANGED`].
fn peer_edited(values: &Params, errors: &mut Errors, edited: Option<&Edited>) -> Planned {
    let Some(Edited { key, peer: held }) = edited else {
        errors.push(CHANGED);
        return Planned::Clients(Vec::new());
    };
    peer(values, errors, key.clone(), Some(held))
}

/// A WireGuard peer `public_key`: its creation, its endpoint, allowed addresses and keepalive.
///
/// The allowed ranges to add come before those to remove. `held` is an edited peer, whose
/// allowed addresses the typed list replaces and whose endpoint, when the field still shows it,
/// is not sent again: the router can keep it as a host name, which only a field left as it was
/// can carry.
fn peer(
    values: &Params,
    errors: &mut Errors,
    public_key: String,
    held: Option<&WireGuardPeerStatus>,
) -> Planned {
    let name = required(
        errors,
        ("tunnel", keys::WEB_VPN_ERROR_NAME),
        check::tunnel(values.text("tunnel")),
    );
    let typed = values.text("endpoint").trim();
    let endpoint = if held.and_then(vpn_read::configured_endpoint).as_deref() == Some(typed) {
        None
    } else {
        let parsed = check::optional(typed, check::endpoint);
        optional(errors, ("endpoint", keys::WEB_VPN_ERROR_ENDPOINT), parsed)
    };
    let Difference { add, remove } = vpn_peer_allowed::changes(values, errors, held);
    let keepalive = optional(
        errors,
        ("keepalive", keys::WEB_VPN_ERROR_KEEPALIVE),
        check::optional_number(values.text("keepalive"), 1),
    );
    let mut changes = vec![VpnClientChange::WireGuardPeer {
        name: name.clone(),
        public_key: public_key.clone(),
    }];
    if let Some((address, port)) = endpoint {
        changes.push(VpnClientChange::WireGuardEndpoint {
            name: name.clone(),
            public_key: public_key.clone(),
            address,
            port,
        });
    }
    for (address, mask) in add {
        changes.push(VpnClientChange::WireGuardAllowedIp {
            name: name.clone(),
            public_key: public_key.clone(),
            address,
            mask,
        });
    }
    for (address, mask) in remove {
        changes.push(VpnClientChange::WireGuardAllowedIpRemove {
            name: name.clone(),
            public_key: public_key.clone(),
            address,
            mask,
        });
    }
    if let Some(seconds) = keepalive {
        changes.push(VpnClientChange::WireGuardKeepalive {
            name,
            public_key,
            seconds,
        });
    }
    Planned::Clients(changes)
}

/// The IPsec/IKEv2 virtual IP settings of one crypto map.
fn ipsec(values: &Params, errors: &mut Errors) -> Planned {
    let name = required(
        errors,
        ("map", keys::WEB_VPN_ERROR_MAP),
        check::object(values.text("map")),
    );
    let enabled = values.text("enabled") != "off";
    let begin = optional_ip(errors, "begin", values);
    let size = optional(
        errors,
        ("size", keys::WEB_VPN_ERROR_SIZE),
        check::optional_number(values.text("size"), 1),
    );
    let primary = optional_ip(errors, "primary", values);
    let secondary = optional_ip(errors, "secondary", values);
    let mut changes = vec![VpnServerChange::IpsecVirtualIp {
        name: name.clone(),
        enabled,
    }];
    match (begin, size) {
        (Some(first), Some(count)) => changes.push(VpnServerChange::IpsecVirtualIpPool {
            name: name.clone(),
            begin: first,
            end: None,
            size: Some(count),
        }),
        (Some(_), None) => errors.push(("size", keys::WEB_VPN_ERROR_SIZE)),
        (None, Some(_)) => errors.push(("begin", keys::WEB_DNS_ERROR_ADDRESS)),
        (None, None) => {}
    }
    match (primary, secondary) {
        (Some(first), second) => changes.push(VpnServerChange::IpsecVirtualIpDns {
            name,
            primary: first,
            secondary: second,
        }),
        (None, Some(_)) => errors.push(("primary", keys::WEB_DNS_ERROR_ADDRESS)),
        (None, None) => {}
    }
    Planned::Servers(changes)
}
