//! The link settings of a port's drawer: speed, duplex, flow control and link aggregation.

use kcc_domain::interfaces::Interface;
use kcc_i18n::{bundle::MessageKey, keys};
use serde_json::Value;

use super::About;
use crate::{net_change::scalar, net_settings::Fact};

/// The link facts of `interface`, with Edit where `edit` gives an address for the setting.
///
/// A port shows its four link settings; any other interface shows them empty and without Edit.
/// The pair holds whether the interface is a port and the function that builds the address of
/// the page action.
pub(super) fn facts(
    about: &About<'_>,
    interface: &Interface,
    (port, edit): (bool, &impl Fn(&str, &str) -> Option<String>),
) -> Vec<Fact> {
    let link_edit = |operation: &str, setting: &str| {
        port.then(|| edit(operation, &format!("link/{setting}")))
            .flatten()
    };
    let fact = |id, key, value| Fact::new(id, about.text(key), value);
    vec![
        fact(
            "iface-speed",
            keys::WEB_NETWORK_LINK_SPEED,
            port.then(|| scalar(interface.extra.get("speed"))).flatten(),
        )
        .editable(link_edit("speed", "speed")),
        fact(
            "iface-duplex",
            keys::WEB_NETWORK_LINK_DUPLEX,
            port.then(|| scalar(interface.extra.get("duplex")))
                .flatten(),
        )
        .editable(link_edit("duplex", "duplex")),
        fact(
            "iface-flowcontrol",
            keys::WEB_NETWORK_LINK_FLOWCONTROL,
            port.then(|| on_off(about, interface.extra.get("flow-control")))
                .flatten(),
        )
        .editable(link_edit("flowcontrol", "flowcontrol")),
        fact(
            "iface-link-group",
            keys::WEB_NETWORK_LINK_GROUP,
            port.then(|| link_group(about, interface)).flatten(),
        )
        .editable(link_edit("link_group", "link-group").filter(|_| aggregable(interface))),
    ]
}

/// The localized `on` or `off` of a port's `flow-control` member, as `show interface` reports it.
fn on_off(about: &About<'_>, state: Option<&Value>) -> Option<String> {
    match state?.as_str()? {
        "on" => Some(about.text(keys::WEB_SYSTEM_OPTIONS_ON)),
        "off" => Some(about.text(keys::WEB_SYSTEM_OPTIONS_OFF)),
        _ => None,
    }
}

/// Whether a port is in the link aggregation group, as `show interface` reports it.
fn link_group(about: &About<'_>, interface: &Interface) -> Option<String> {
    let on = interface
        .extra
        .get("link-group")?
        .get("enabled")?
        .as_bool()?;
    let key: MessageKey = if on {
        keys::WEB_SYSTEM_OPTIONS_ON
    } else {
        keys::WEB_SYSTEM_OPTIONS_OFF
    };
    Some(about.text(key))
}

/// Whether the port can join the link aggregation group, as `show interface` reports it.
fn aggregable(interface: &Interface) -> bool {
    interface
        .extra
        .get("link-group")
        .and_then(|group| group.get("supported"))
        .and_then(Value::as_bool)
        == Some(true)
}
