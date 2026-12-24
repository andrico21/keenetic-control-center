//! Non-secret VPN server configuration expectations.

use kcc_app::workflow::{PresencePredicate, VerificationSpec};
use serde_json::{Value, json};

use super::VpnServerChange;
use crate::{pointer, services};

/// Keeps context names in the read-back identity rather than relying on row order.
pub(super) fn specs(
    change: &VpnServerChange,
    catalog_path: &str,
    body: &Value,
) -> Vec<VerificationSpec> {
    let path = vec!["show".to_owned(), "rc".to_owned()];
    let spec = match change {
        VpnServerChange::Service {
            service: _,
            enabled,
        } => services::verification::toggled(
            catalog_path
                .strip_prefix("service ")
                .unwrap_or(catalog_path),
            *enabled,
        ),
        VpnServerChange::WireGuardInterface { interface, enabled } => VerificationSpec::collection(
            path,
            "/wireguard-server/interface".to_owned(),
            json!({"interface":interface}),
            *enabled,
        ),
        VpnServerChange::IpsecMap { name } => VerificationSpec::presence(
            path,
            format!("/crypto/map/{}", pointer::escape(name)),
            PresencePredicate::Present,
        ),
        VpnServerChange::IpsecVirtualIp { name, enabled } => VerificationSpec::new(
            path,
            format!("/crypto/map/{}/virtual-ip/enable", pointer::escape(name)),
            json!(enabled),
        ),
        VpnServerChange::IpsecVirtualIpPool {
            name,
            begin: _,
            end: _,
            size: _,
        } => VerificationSpec::new(
            path,
            format!("/crypto/map/{}/virtual-ip/range", pointer::escape(name)),
            body.clone(),
        ),
        VpnServerChange::IpsecVirtualIpDns {
            name,
            primary: _,
            secondary: _,
        } => VerificationSpec::new(
            path,
            format!(
                "/crypto/map/{}/virtual-ip/dns-servers",
                pointer::escape(name)
            ),
            body.clone(),
        ),
        VpnServerChange::OpenConnectRoute {
            address: _,
            mask: _,
        } => VerificationSpec::collection(path, "/oc-server/route".to_owned(), body.clone(), true),
        VpnServerChange::VpnInterface { interface }
        | VpnServerChange::SstpInterface { interface }
        | VpnServerChange::OpenConnectInterface { interface } => {
            VerificationSpec::new(path, pointer_of(catalog_path), json!(interface))
        }
        VpnServerChange::VpnPool { begin, size }
        | VpnServerChange::SstpPool { begin, size }
        | VpnServerChange::OpenConnectPool { begin, size } => {
            VerificationSpec::new(path, pointer_of(catalog_path), pool_shown(begin, *size))
        }
        VpnServerChange::VpnDns {
            primary: _,
            secondary: _,
        }
        | VpnServerChange::SstpDns {
            primary: _,
            secondary: _,
        }
        | VpnServerChange::OpenConnectDns {
            primary: _,
            secondary: _,
        } => VerificationSpec::new(path, pointer_of(catalog_path), body.clone()),
    };
    vec![spec]
}

/// The `show rc` node of a server setting: the command words as a path.
fn pointer_of(catalog_path: &str) -> String {
    format!("/{}", catalog_path.replace(' ', "/"))
}

/// A server pool as `show rc` answers it: the size is text, not the number the write sends.
fn pool_shown(begin: &str, size: Option<u16>) -> Value {
    size.map_or_else(
        || json!({"begin":begin}),
        |pool_size| json!({"begin":begin,"size":pool_size.to_string()}),
    )
}
