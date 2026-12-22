//! The Add tunnel dialog and the checks its values pass before the VPN domain plans the connection.

use kcc_domain::vpn_clients::tunnel::{
    TunnelKind,
    spec::{TunnelField, TunnelSpec},
};
use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};
use secrecy::SecretString;

use crate::{
    page_kit::{
        form::{Choice, FormDialog, Input},
        request::Params,
        submit::Invalid,
    },
    secret_pages::dialog::{REPEAT, SECRET, take},
};

/// The kinds the dialog offers, each with its label.
const KINDS: [(TunnelKind, MessageKey); 9] = [
    (TunnelKind::Pptp, keys::WEB_VPN_TUNNEL_KIND_PPTP),
    (TunnelKind::L2tp, keys::WEB_VPN_TUNNEL_KIND_L2TP),
    (TunnelKind::Sstp, keys::WEB_VPN_TUNNEL_KIND_SSTP),
    (TunnelKind::OpenVpn, keys::WEB_VPN_TUNNEL_KIND_OPENVPN),
    (TunnelKind::WireGuard, keys::WEB_VPN_TUNNEL_KIND_WIREGUARD),
    (TunnelKind::Ipip, keys::WEB_VPN_TUNNEL_KIND_IPIP),
    (TunnelKind::Gre, keys::WEB_VPN_TUNNEL_KIND_GRE),
    (TunnelKind::Eoip, keys::WEB_VPN_TUNNEL_KIND_EOIP),
    (TunnelKind::Ipv6In4, keys::WEB_VPN_TUNNEL_KIND_IPV6IN4),
];

/// The dialog field and the message of a field a rule refuses.
const fn finding(field: TunnelField) -> (&'static str, MessageKey) {
    match field {
        TunnelField::Kind => ("kind", keys::WEB_VPN_TUNNEL_KIND_ERROR),
        TunnelField::Id => ("name", keys::WEB_VPN_TUNNEL_NAME_ERROR),
        TunnelField::Description => ("description", keys::WEB_VPN_TUNNEL_DESCRIPTION_ERROR),
        TunnelField::Peer => ("peer", keys::WEB_VPN_TUNNEL_PEER_ERROR),
        TunnelField::Url => ("url", keys::WEB_VPN_TUNNEL_URL_ERROR),
        TunnelField::Login => ("login", keys::WEB_VPN_TUNNEL_LOGIN_ERROR),
        TunnelField::Password => (SECRET, keys::WEB_VPN_TUNNEL_PASSWORD_RULE),
        TunnelField::Source => ("source", keys::WEB_VPN_TUNNEL_SOURCE_ERROR),
        TunnelField::Address => ("address", keys::WEB_VPN_TUNNEL_ADDRESS_ERROR),
        TunnelField::Mask => ("mask", keys::WEB_VPN_TUNNEL_MASK_ERROR),
        TunnelField::EoipId => ("eoip_id", keys::WEB_VPN_TUNNEL_EOIP_ERROR),
        TunnelField::Via => ("via", keys::WEB_VPN_TUNNEL_VIA_ERROR),
    }
}

/// The server, far end or profile URL the dialog's `pairs` carry for the kind they choose.
///
/// It is the URL field for an OpenVPN or WireGuard connection and the peer field for any other.
/// Both are taken out of `pairs`, so neither reaches the page again.
pub(super) fn chosen_peer(pairs: &mut Vec<(String, String)>) -> SecretString {
    let imports = pairs
        .iter()
        .find(|(field, _)| field == "kind")
        .and_then(|(_, word)| TunnelKind::from_word(word))
        .is_some_and(TunnelKind::imports);
    let (peer, url) = (take(pairs, "peer"), take(pairs, "url"));
    SecretString::from(if imports { url } else { peer })
}

/// The text of `params` for `name`, or none when it is blank.
fn optional(params: &Params, name: &str) -> Option<String> {
    let text = params.text(name).trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// The dialog showing the values of `params` on `router` in `locale`; `names` are the interfaces a
/// PPP connection may be made through.
pub(super) fn form(params: &Params, router: &str, locale: Locale, names: &[String]) -> FormDialog {
    tunnel_inputs(ppp_inputs(params, router, locale, names), params)
}

/// The dialog with the inputs every connection has and those of a PPP connection.
fn ppp_inputs(params: &Params, router: &str, locale: Locale, names: &[String]) -> FormDialog {
    let mut through = vec![Choice::word(locale, "", keys::WEB_DNS_NONE)];
    through.extend(names.iter().map(|name| Choice::plain(name)));
    FormDialog::new(
        locale,
        keys::WEB_VPN_TUNNEL_ADD_TITLE,
        format!("/ui/r/{router}/vpn/tunnel/add"),
    )
    .with_input(
        Input::new(
            "kind",
            keys::WEB_VPN_TUNNEL_KIND,
            params.text("kind").to_owned(),
        )
        .select(
            KINDS
                .iter()
                .map(|(kind, label)| Choice::word(locale, kind.word(), *label))
                .collect(),
        )
        .rule(keys::WEB_VPN_TUNNEL_KIND_ERROR),
    )
    .with_input(
        Input::new(
            "name",
            keys::WEB_VPN_NAME,
            params.text("name").trim().to_owned(),
        )
        .max_chars(32)
        .rule(keys::WEB_VPN_TUNNEL_NAME_ERROR)
        .help(keys::WEB_VPN_TUNNEL_NAME_HELP),
    )
    .with_input(
        Input::secret("peer", keys::WEB_VPN_TUNNEL_PEER)
            .optional()
            .rule(keys::WEB_VPN_TUNNEL_PEER_ERROR)
            .help(keys::WEB_VPN_TUNNEL_PEER_HELP),
    )
    .with_input(
        Input::secret("url", keys::WEB_VPN_TUNNEL_URL)
            .optional()
            .rule(keys::WEB_VPN_TUNNEL_URL_ERROR)
            .help(keys::WEB_VPN_TUNNEL_URL_HELP),
    )
    .with_input(
        Input::new(
            "description",
            keys::WEB_VPN_TUNNEL_DESCRIPTION,
            params.text("description").to_owned(),
        )
        .optional()
        .max_chars(64),
    )
    .with_input(
        Input::new(
            "login",
            keys::WEB_VPN_TUNNEL_LOGIN,
            params.text("login").to_owned(),
        )
        .optional()
        .max_chars(64),
    )
    .with_input(Input::secret(SECRET, keys::WEB_VPN_TUNNEL_PASSWORD).optional())
    .with_input(Input::secret(REPEAT, keys::WEB_SECRET_REPEAT).optional())
    .with_input(
        Input::new(
            "via",
            keys::WEB_VPN_TUNNEL_VIA,
            params.text("via").to_owned(),
        )
        .select(through)
        .optional(),
    )
}

/// `dialog` with the inputs of an IP tunnel: its near end, the address of its own interface,
/// the number of an `EoIP` tunnel, and whether to bring it up.
fn tunnel_inputs(dialog: FormDialog, params: &Params) -> FormDialog {
    dialog
        .with_input(
            Input::new(
                "source",
                keys::WEB_VPN_TUNNEL_SOURCE,
                params.text("source").trim().to_owned(),
            )
            .optional()
            .help(keys::WEB_VPN_TUNNEL_SOURCE_HELP),
        )
        .with_input(
            Input::new(
                "address",
                keys::WEB_VPN_TUNNEL_ADDRESS,
                params.text("address").trim().to_owned(),
            )
            .optional(),
        )
        .with_input(
            Input::new(
                "mask",
                keys::WEB_VPN_TUNNEL_MASK,
                params.text("mask").trim().to_owned(),
            )
            .optional(),
        )
        .with_input(
            Input::new(
                "eoip_id",
                keys::WEB_VPN_TUNNEL_EOIP_ID,
                params.text("eoip_id").trim().to_owned(),
            )
            .number(1, i64::from(u16::MAX))
            .optional(),
        )
        .with_input(Input::check(
            "up",
            keys::WEB_VPN_TUNNEL_UP,
            params.text("up") == "on",
        ))
        .submit(keys::WEB_INTERNET_ADD)
}

/// The connection `params` describe, when every value passes the domain's rules.
///
/// # Errors
///
/// Returns each refused field with the message saying what a valid value is.
pub(super) fn spec(
    params: &Params,
    (peer, password): (SecretString, Result<SecretString, Invalid>),
) -> Result<TunnelSpec, Vec<(&'static str, MessageKey)>> {
    let Some(kind) = TunnelKind::from_word(params.text("kind")) else {
        return Err(vec![finding(TunnelField::Kind)]);
    };
    let mut spec = TunnelSpec::new(kind, params.text("name").trim().to_owned(), peer);
    spec.description = optional(params, "description");
    spec.login = optional(params, "login");
    spec.via = optional(params, "via");
    spec.source = optional(params, "source");
    spec.address = optional(params, "address").zip(optional(params, "mask"));
    spec.eoip_id = optional(params, "eoip_id").and_then(|number| number.parse().ok());
    spec.enabled = params.text("up") == "on";
    let mut problems = Vec::new();
    match password {
        Ok(secret) => spec.password = Some(secret),
        Err(invalid) if kind.is_ppp() => problems.extend(invalid.into_findings()),
        Err(_unused) => {}
    }
    if params.text("address").trim().is_empty() != params.text("mask").trim().is_empty() {
        problems.push(finding(TunnelField::Mask));
    }
    problems.extend(spec.invalid_fields().into_iter().map(finding));
    if problems.is_empty() {
        Ok(spec)
    } else {
        Err(problems)
    }
}
