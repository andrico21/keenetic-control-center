//! `kcc_wifi_write` and `kcc_mesh_write`.

use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    mesh::{self, settings::MeshSetting},
    wifi::{
        self, Encryption,
        acl::{AclAddress, AclType},
        acl_plan,
    },
};
use kcc_rci::ObjectName;
use schemars::JsonSchema;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::{Value, json};

use super::common::{
    apply_cli, apply_registered, check_op, check_remove, needed, object, open, secret, text,
};

mod options;
mod uplink;
use crate::{
    KccMcp, McpFailure,
    domains::table::Area,
    support::{errors::map_workflow, route::parse},
};

/// Wi-Fi write operations.
pub(super) const WIFI_OPS: &[&str] = &[
    "ssid",
    "wpa_psk",
    "encryption_enable",
    "encryption_wpa2",
    "encryption_wpa3",
    "hide_ssid",
    "up",
    "schedule",
    "channel",
    "channel_width",
    "power",
    "country_code",
    "band_steering",
    "standard",
    "tx_burst",
    "beamforming_explicit",
    "beamforming_implicit",
    "downlink_mumimo",
    "uplink_mumimo",
    "downlink_ofdma",
    "uplink_ofdma",
    "target_waketime",
    "spatial_reuse",
    "network_add",
    "network_remove",
    "network_band_steering",
    "network_ft",
    "network_ft_mdid",
    "network_ft_key",
    "network_mlo",
    "network_isolation",
    "network_rrm",
    "network_wps",
    "acl_type",
    "acl_address",
    "acl_clear",
    "uplink_connect",
    "uplink_forget",
    "uplink_wps",
];

/// Mesh write operations.
pub(super) const MESH_OPS: &[&str] = &[
    "acquire",
    "member_reboot",
    "member_remove",
    "update_check",
    "update_start",
    "backhaul_shutdown",
    "auto_ap_shutdown",
    "member_update_channel",
];

/// Mesh write operations that remove what they set when `remove` is true.
const MESH_REMOVING: &[&str] = &["member_update_channel"];

/// Arguments of `kcc_wifi_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct WifiInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a management change.
    #[serde(default)]
    confirm: bool,
    /// Access point, radio interface, station of an `uplink_*` operation or Wi-Fi network
    /// (`mws wlan` group) name.
    name: String,
    /// SSID (the network an `uplink_connect` joins), schedule name, channel, channel width, country code, Wi-Fi standard (the
    /// compatibility annex), 802.11r mobility domain, access-list type (`none`, `permit` or
    /// `deny`) or client MAC address.
    #[serde(default)]
    value: Option<String>,
    /// Removes the client address of `acl_address` instead of adding it.
    #[serde(default)]
    remove: bool,
    /// Transmit power.
    #[serde(default)]
    number: Option<i64>,
    /// Flag for `hide_ssid`, `up`, `band_steering`, the radio option and network switch
    /// operations; for `network_ft_mdid` and `network_ft_key`, `false` clears the value.
    #[serde(default)]
    enabled: Option<bool>,
    /// WPA pre-shared key for `wpa_psk`, the Wi-Fi password of `network_add` or `uplink_connect`
    /// or the 802.11r key of `network_ft_key`; never returned or logged.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    secret: Option<SecretString>,
    /// The segment a `network_add` binds the new network to, e.g. `Bridge0`.
    #[serde(default)]
    segment: Option<String>,
    /// The security of a `network_add`: `wpa2` (default) or `wpa3`; of an `uplink_connect`:
    /// `wpa2` (default), `wpa3`, `owe` or `open`; the direction of an `uplink_wps`: `receive`
    /// (default) or `send`.
    #[serde(default)]
    mode: Option<String>,
    /// The provider's name an `uplink_connect` keeps as the station's description.
    #[serde(default)]
    provider: Option<String>,
}

/// Arguments of `kcc_mesh_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct MeshInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms `member_reboot` and `member_remove`.
    #[serde(default)]
    confirm: bool,
    /// Candidate or member id; not used by `backhaul_shutdown` and `auto_ap_shutdown`.
    #[serde(default)]
    member: Option<String>,
    /// The member id typed again to confirm `member_reboot`.
    #[serde(default)]
    confirm_name: Option<String>,
    /// On or off for `backhaul_shutdown` and `auto_ap_shutdown`; switching one on needs
    /// `confirm`.
    #[serde(default)]
    enabled: Option<bool>,
    /// The update channel for `member_update_channel`.
    #[serde(default)]
    value: Option<String>,
    /// With `member_update_channel`, removes the member's channel instead of setting it.
    #[serde(default)]
    remove: bool,
}

/// Plans one Wi-Fi change.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn plan_wifi(
    ctx: &RouterCtx,
    name: &ObjectName,
    input: WifiInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let value = input.value.as_deref();
    Ok(match input.op.as_str() {
        "ssid" => wifi::plan_ssid(ctx, name, text(value)?),
        "wpa_psk" => wifi::plan_wpa_psk(ctx, name, secret(input.secret)?),
        "encryption_enable" => wifi::plan_encryption(ctx, name, Encryption::Enable),
        "encryption_wpa2" => wifi::plan_encryption(ctx, name, Encryption::Wpa2),
        "encryption_wpa3" => wifi::plan_encryption(ctx, name, Encryption::Wpa3),
        "hide_ssid" => wifi::plan_hide_ssid(ctx, name, needed(input.enabled)?),
        "up" | "schedule" => return Err(McpFailure::InvalidArguments),
        "channel" => wifi::plan_channel(ctx, name, text(value)?),
        "channel_width" => wifi::plan_channel_width(ctx, name, text(value)?),
        "power" => wifi::plan_power(ctx, name, needed(input.number)?),
        "country_code" => wifi::plan_country_code(ctx, name, text(value)?),
        _ => wifi::plan_band_steering(ctx, name, needed(input.enabled)?),
    })
}

/// Plans one access-list change of the segment or access point `name`.
///
/// # Errors
///
/// Returns an `McpFailure` for a missing or malformed argument; the planning error is the
/// inner result.
// cancel-safe: planning only reads router state; cancellation changes nothing on the router.
async fn plan_acl(
    ctx: &RouterCtx,
    name: &ObjectName,
    input: &WifiInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let address =
        || AclAddress::parse(text(input.value.as_deref())?).ok_or(McpFailure::InvalidArguments);
    Ok(match (input.op.as_str(), input.remove) {
        ("acl_type", _) => {
            let mode = AclType::from_word(text(input.value.as_deref())?)
                .ok_or(McpFailure::InvalidArguments)?;
            acl_plan::plan_acl_type(ctx, name, mode).await
        }
        ("acl_address", true) => acl_plan::plan_acl_remove(ctx, name, &address()?).await,
        ("acl_address", false) => acl_plan::plan_acl_add(ctx, name, &address()?).await,
        _ => acl_plan::plan_acl_clear(ctx, name).await,
    })
}

/// Runs one Wi-Fi write.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends the planned change through `apply_cli`; dropped mid-way, the change may
// be applied before its read-back or timer cleanup.
pub(super) async fn wifi(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: WifiInput = parse(arguments)?;
    check_op(WIFI_OPS, &input.op)?;
    check_remove(&["acl_address"], &input.op, input.remove)?;
    let opened = open(
        server,
        Area::Wifi,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    let name = object(Some(&input.name))?;
    if input.op == "network_add" {
        return options::add(server, &opened, &name, input).await;
    }
    if uplink::handles(&input.op) {
        return uplink::run(server, &opened, &name, input).await;
    }
    let confirm = input.confirm;
    if input.op.starts_with("acl_") {
        let planned = plan_acl(&opened.2, &name, &input).await?;
        return apply_cli(
            server,
            &opened,
            (planned, confirm, |operation: &ChangeOp| {
                Ok(acl_plan::acl_change_request(&name, operation))
            }),
        )
        .await;
    }
    let planned = match input.op.as_str() {
        "up" => wifi::plan_up(&opened.2, &name, needed(input.enabled)?).await,
        "schedule" => wifi::plan_schedule(&opened.2, &name, text(input.value.as_deref())?).await,
        op if options::handles(op) => options::plan(&opened.2, &name, input).await?,
        _ => plan_wifi(&opened.2, &name, input)?,
    };
    apply_cli(
        server,
        &opened,
        (planned, confirm, |operation: &ChangeOp| {
            wifi::change_request(&name, operation)
        }),
    )
    .await
}

/// Runs one mesh write.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: transmitted work may precede verification or recovery cleanup.
pub(super) async fn mesh(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: MeshInput = parse(arguments)?;
    check_op(MESH_OPS, &input.op)?;
    let opened = open(
        server,
        Area::Mesh,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    let ctx = &opened.2;
    check_remove(MESH_REMOVING, &input.op, input.remove)?;
    let setting = match input.op.as_str() {
        "backhaul_shutdown" => Some(MeshSetting::BackhaulShutdown(needed(input.enabled)?)),
        "auto_ap_shutdown" => Some(MeshSetting::AutoApShutdown(needed(input.enabled)?)),
        "member_update_channel" => Some(MeshSetting::MemberChannel {
            member: text(input.member.as_deref())?.to_owned(),
            channel: if input.remove {
                None
            } else {
                Some(text(input.value.as_deref())?.to_owned())
            },
        }),
        _ => None,
    };
    if let Some(wanted) = setting {
        let planned = mesh::settings::plan_setting(ctx, &wanted).await;
        return apply_cli(
            server,
            &opened,
            (planned, input.confirm, mesh::change_request),
        )
        .await;
    }
    let member = text(input.member.as_deref())?;
    let planned = match input.op.as_str() {
        "acquire" => mesh::plan_acquire(ctx, member),
        "update_check" => mesh::plan_update_check(ctx, member),
        "update_start" => mesh::plan_update_start(ctx, member),
        "member_remove" => mesh::removal::plan_remove(ctx, member).await,
        _ => {
            let typed = text(input.confirm_name.as_deref())?;
            drop(
                apply_registered(
                    server,
                    &opened,
                    (Area::Mesh, &input.op, input.confirm, async |changes| {
                        mesh::reboot_member(changes, ctx, member, typed)
                            .await
                            .map_err(|error| map_workflow(error.into()))
                    }),
                )
                .await?,
            );
            return Ok(json!({ "applied": true, "rebooting": member }));
        }
    };
    apply_cli(
        server,
        &opened,
        (planned, input.confirm, mesh::change_request),
    )
    .await
}
