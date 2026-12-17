//! Wi-Fi commands.

use kcc_app::permissions::Permission;
use kcc_domain::{
    ChangeOp, RouterCtx,
    wifi::{self, Encryption},
};
use kcc_rci::ObjectName;

use super::{
    args_dom_link::{EncryptionChoice, WifiCommand},
    args_dom_wifi::RadioOptionChoice,
    args_domains::Toggle,
    context::Ctx,
    dom_acl, dom_charts,
    dom_net::new_secret,
    dom_wifi_network, dom_wifi_uplink,
    dom_wire::object,
    domains::Session,
    exit::Outcome,
};

/// Runs a `wifi` command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn wifi(ctx: &Ctx, command: WifiCommand) -> Outcome {
    let session = Session::open(ctx, permission(&command)).await?;
    let router = session.router();
    let (name, operation) = match command {
        WifiCommand::Acl { command: acl } => return dom_acl::acl(&session, acl).await,
        WifiCommand::Radios => return session.show(&wifi::read_radios(router).await?),
        WifiCommand::Stations => return session.show(&wifi::read_stations(router).await?),
        WifiCommand::Monitor(monitor) => return dom_charts::radio(&session, monitor).await,
        WifiCommand::Ap { ap } => {
            return session.show(&wifi::read_access_point(router, &object(&ap)?).await?);
        }
        WifiCommand::SetSsid { ap, ssid } => {
            let name = object(&ap)?;
            let operation = wifi::plan_ssid(router, &name, &ssid)?;
            (name, operation)
        }
        WifiCommand::SetPsk { ap } => {
            let name = object(&ap)?;
            let key = new_secret(ctx, &ap)?;
            let operation = wifi::plan_wpa_psk(router, &name, key)?;
            (name, operation)
        }
        WifiCommand::Hide { ap, state } => {
            let name = object(&ap)?;
            let operation = wifi::plan_hide_ssid(router, &name, state.enabled())?;
            (name, operation)
        }
        WifiCommand::Enable { ap, state } => {
            let name = object(&ap)?;
            let operation = wifi::plan_up(router, &name, state.enabled()).await?;
            (name, operation)
        }
        WifiCommand::Channel { ap, channel } => {
            let name = object(&ap)?;
            let operation = wifi::plan_channel(router, &name, &channel)?;
            (name, operation)
        }
        WifiCommand::Power { ap, power } => {
            let name = object(&ap)?;
            let operation = wifi::plan_power(router, &name, power)?;
            (name, operation)
        }
        WifiCommand::Country { ap, code } => {
            let name = object(&ap)?;
            let operation = wifi::plan_country_code(router, &name, &code)?;
            (name, operation)
        }
        WifiCommand::Encryption { ap, mode } => {
            let name = object(&ap)?;
            let encryption = match mode {
                EncryptionChoice::Enable => Encryption::Enable,
                EncryptionChoice::Wpa2 => Encryption::Wpa2,
                EncryptionChoice::Wpa3 => Encryption::Wpa3,
            };
            let operation = wifi::plan_encryption(router, &name, encryption)?;
            (name, operation)
        }
        WifiCommand::Schedule { ap, schedule } => {
            let name = object(&ap)?;
            let operation = wifi::plan_schedule(router, &name, &schedule).await?;
            (name, operation)
        }
        WifiCommand::ChannelWidth { ap, width } => {
            let name = object(&ap)?;
            let operation = wifi::plan_channel_width(router, &name, &width)?;
            (name, operation)
        }
        WifiCommand::BandSteering { ap, state } => {
            let name = object(&ap)?;
            let operation = wifi::plan_band_steering(router, &name, state.enabled())?;
            (name, operation)
        }
        WifiCommand::RadioOption {
            radio,
            option,
            state,
        } => radio_option(router, &radio, option, state).await?,
        WifiCommand::RadioStandard { radio, annex } => {
            radio_standard(router, &radio, &annex).await?
        }
        WifiCommand::Network { command: network } => {
            return dom_wifi_network::network(ctx, &session, network).await;
        }
        WifiCommand::Uplink { command: uplink } => {
            return dom_wifi_uplink::uplink(ctx, &session, uplink).await;
        }
    };
    session
        .cli(&operation, wifi::change_request(&name, &operation)?)
        .await
}

/// The permission `command` needs: a read for the listings, a write for every change.
const fn permission(command: &WifiCommand) -> Permission {
    match command {
        WifiCommand::Network { command: network } => network.permission(),
        WifiCommand::Uplink { command: uplink } => uplink.permission(),
        WifiCommand::Acl { command: acl } => acl.permission(),
        WifiCommand::Radios
        | WifiCommand::Ap { ap: _ }
        | WifiCommand::Stations
        | WifiCommand::Monitor(_) => Permission::Read,
        WifiCommand::SetSsid { ap: _, ssid: _ }
        | WifiCommand::SetPsk { ap: _ }
        | WifiCommand::Hide { ap: _, state: _ }
        | WifiCommand::Enable { ap: _, state: _ }
        | WifiCommand::Channel { ap: _, channel: _ }
        | WifiCommand::Power { ap: _, power: _ }
        | WifiCommand::Country { ap: _, code: _ }
        | WifiCommand::Encryption { ap: _, mode: _ }
        | WifiCommand::Schedule { ap: _, schedule: _ }
        | WifiCommand::ChannelWidth { ap: _, width: _ }
        | WifiCommand::BandSteering { ap: _, state: _ }
        | WifiCommand::RadioOption {
            radio: _,
            option: _,
            state: _,
        }
        | WifiCommand::RadioStandard { radio: _, annex: _ } => Permission::Write,
    }
}

/// The plan that turns the option `option` of the radio `radio` on or off.
///
/// # Errors
///
/// Returns the failure of an unknown radio or a refused plan.
// NOT cancel-safe: it reads the router.
async fn radio_option(
    router: &RouterCtx,
    radio: &str,
    option: RadioOptionChoice,
    state: Toggle,
) -> Outcome<(ObjectName, ChangeOp)> {
    let name = object(radio)?;
    let operation =
        wifi::radio_options::plan_radio_switch(router, &name, option.switch(), state.enabled())
            .await?;
    Ok((name, operation))
}

/// The plan that sets the Wi-Fi standard of the radio `radio` to the annex `annex`.
///
/// # Errors
///
/// Returns the failure of an unknown radio or a refused plan.
// NOT cancel-safe: it reads the router.
async fn radio_standard(
    router: &RouterCtx,
    radio: &str,
    annex: &str,
) -> Outcome<(ObjectName, ChangeOp)> {
    let name = object(radio)?;
    let operation = wifi::radio_options::plan_radio_standard(router, &name, annex).await?;
    Ok((name, operation))
}
