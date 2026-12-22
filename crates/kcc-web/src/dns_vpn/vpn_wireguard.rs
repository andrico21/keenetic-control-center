//! The WireGuard server dialogs: what each asks for and how its values are checked before
//! anything is sent.

use kcc_domain::vpn_servers::{
    self,
    wireguard::{PeerRouting, WireGuardServerChange},
};
use kcc_i18n::{keys, locale::Locale};

use super::{
    check,
    vpn_checks::{Planned, optional, required},
};
use crate::page_kit::{
    action::Operation,
    form::{Choice, Errors, FormDialog, Input},
    request::Params,
};

/// A server's listen port changed, audited as `web.vpn_wireguard_port`.
pub(super) const PORT: Operation = Operation::write(
    &vpn_servers::DESCRIPTOR,
    "wireguard_listen_port",
    "web.vpn_wireguard_port",
);

/// A client peer's routing changed, audited as `web.vpn_wireguard_routing`.
pub(super) const ROUTING: Operation = Operation::write(
    &vpn_servers::DESCRIPTOR,
    "wireguard_peer_routing",
    "web.vpn_wireguard_routing",
);

/// The dialog of a server's listen port, posting to `post_to`.
pub(super) fn port_dialog(locale: Locale, post_to: String) -> FormDialog {
    FormDialog::new(locale, keys::WEB_VPN_WIREGUARD_PORT_TITLE, post_to)
        .refusing_in_dialog()
        .with_input(Input::hidden("server", String::new()))
        .with_input(
            Input::text("port", keys::WEB_VPN_WIREGUARD_PORT)
                .help(keys::WEB_VPN_WIREGUARD_PORT_HELP),
        )
}

/// The dialog of a client peer's routing, posting to `post_to`.
pub(super) fn routing_dialog(locale: Locale, post_to: String) -> FormDialog {
    let modes = vec![
        Choice::word(locale, "all_traffic", keys::WEB_VPN_ROUTING_ALL),
        Choice::word(locale, "local_and_custom", keys::WEB_VPN_ROUTING_LOCAL),
    ];
    FormDialog::new(locale, keys::WEB_VPN_ROUTING_TITLE, post_to)
        .refusing_in_dialog()
        .with_input(Input::hidden("server", String::new()))
        .with_input(Input::hidden("peer", String::new()))
        .with_input(Input::text("routing", keys::WEB_VPN_WIREGUARD_ROUTING).radio(modes))
}

/// The listen port change `values` ask for, recording the finding of each bad field in
/// `errors`.
pub(super) fn port(values: &Params, errors: &mut Errors) -> Planned {
    let interface = required(
        errors,
        ("server", keys::WEB_VPN_ERROR_NAME),
        check::object(values.text("server")),
    );
    let port = optional(
        errors,
        ("port", keys::WEB_DNS_ERROR_PORT),
        check::port(values.text("port")),
    );
    if port.is_none() && errors.is_empty() {
        errors.push(("port", keys::WEB_DNS_ERROR_PORT));
    }
    Planned::WireGuard(vec![WireGuardServerChange::ListenPort {
        interface,
        port: port.unwrap_or_default(),
    }])
}

/// The routing change `values` ask for, recording the finding of each bad field in `errors`.
pub(super) fn routing(values: &Params, errors: &mut Errors) -> Planned {
    let interface = required(
        errors,
        ("server", keys::WEB_VPN_ERROR_NAME),
        check::object(values.text("server")),
    );
    let public_key = required(
        errors,
        ("peer", keys::WEB_VPN_ERROR_KEY),
        check::wireguard_key(values.text("peer")),
    );
    let routing = match values.text("routing") {
        "all_traffic" => PeerRouting::AllTraffic,
        "local_and_custom" => PeerRouting::LocalAndCustom,
        _ => {
            errors.push(("routing", keys::WEB_DNS_ERROR_CHOICE));
            PeerRouting::LocalAndCustom
        }
    };
    Planned::WireGuard(vec![WireGuardServerChange::PeerRouting {
        interface,
        public_key,
        routing,
    }])
}
