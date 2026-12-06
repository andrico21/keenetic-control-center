//! The two-state dialogs of the Wi-Fi page: an option of a radio and an option of a network.
//!
//! A radio's options are transmit burst, beamforming, MU-MIMO, OFDMA, target wake time and
//! spatial reuse; a network's are band steering, 802.11r, 802.11k, client isolation, WPS and
//! multi-link operation.
//!
//! `GET` shows the dialog with the option's state, `POST` checks the chosen state, plans it
//! with the Wi-Fi domain and runs it. The radio or network is read first: a name the router
//! does not list is a 404 and nothing is sent.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use fluent_bundle::FluentArgs;
use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    wifi::{self, NetworkSwitch, RadioSwitch, network_plan::plan_network_switch},
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};
use kcc_rci::ObjectName;

use crate::{
    WebState,
    authz::CurrentUser,
    net_change::unread,
    net_pages::{Call, Tab},
    net_wifi,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::Resubmit,
        form::{Choice, FormDialog, Input},
        read_failure::domain_problem,
        request::{Params, missing, with_query},
        respond::Answer,
        submit::{Invalid, Planned, Submission, rejected::Rejected},
    },
};

/// Changing a radio option, audited as `web.wifi_radio_option`.
const RADIO_ACTION: &str = "web.wifi_radio_option";

/// Changing a Wi-Fi network option, audited as `web.wifi_network_option`.
const NETWORK_ACTION: &str = "web.wifi_network_option";

/// The option a dialog changes, on a radio or on a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WifiOption {
    /// A switch of a radio.
    Radio(RadioSwitch),
    /// A switch of a Wi-Fi network.
    Network(NetworkSwitch),
}

impl WifiOption {
    /// The option of the page `kind` with the route word `slug`.
    pub(crate) fn from_slug(network: bool, slug: &str) -> Option<Self> {
        if network {
            NetworkSwitch::from_slug(slug).map(Self::Network)
        } else {
            RadioSwitch::from_slug(slug).map(Self::Radio)
        }
    }

    /// The route word.
    pub(crate) const fn slug(self) -> &'static str {
        match self {
            Self::Radio(switch) => switch.slug(),
            Self::Network(switch) => switch.slug(),
        }
    }

    /// The write the dialog opens.
    const fn open_operation(self) -> Operation {
        match self {
            Self::Radio(switch) => {
                Operation::write(&wifi::DESCRIPTOR, switch.operation(), RADIO_ACTION)
            }
            Self::Network(switch) => {
                Operation::write(&wifi::DESCRIPTOR, switch.operation(), NETWORK_ACTION)
            }
        }
    }

    /// The route the dialog posts to.
    pub(crate) const fn route(self) -> &'static str {
        match self {
            Self::Radio(_) => "wifi/radio-option",
            Self::Network(_) => "wifi/network-option",
        }
    }

    /// The label of the option.
    pub(crate) const fn label(self) -> MessageKey {
        match self {
            Self::Radio(switch) => match switch {
                RadioSwitch::TxBurst => keys::WEB_WIFI_OPTION_TX_BURST,
                RadioSwitch::BeamformingExplicit => keys::WEB_WIFI_OPTION_BEAMFORMING_EXPLICIT,
                RadioSwitch::BeamformingImplicit => keys::WEB_WIFI_OPTION_BEAMFORMING_IMPLICIT,
                RadioSwitch::DownlinkMuMimo => keys::WEB_WIFI_OPTION_DOWNLINK_MU_MIMO,
                RadioSwitch::UplinkMuMimo => keys::WEB_WIFI_OPTION_UPLINK_MU_MIMO,
                RadioSwitch::DownlinkOfdma => keys::WEB_WIFI_OPTION_DOWNLINK_OFDMA,
                RadioSwitch::UplinkOfdma => keys::WEB_WIFI_OPTION_UPLINK_OFDMA,
                RadioSwitch::TargetWakeTime => keys::WEB_WIFI_OPTION_TARGET_WAKE_TIME,
                RadioSwitch::SpatialReuse => keys::WEB_WIFI_OPTION_SPATIAL_REUSE,
            },
            Self::Network(switch) => match switch {
                NetworkSwitch::BandSteering => keys::WEB_WIFI_NETWORK_BAND_STEERING,
                NetworkSwitch::FastTransition => keys::WEB_WIFI_NETWORK_FAST_TRANSITION,
                NetworkSwitch::MultiLink => keys::WEB_WIFI_NETWORK_MULTI_LINK,
                NetworkSwitch::ClientIsolation => keys::WEB_WIFI_NETWORK_CLIENT_ISOLATION,
                NetworkSwitch::RadioMeasurement => keys::WEB_WIFI_NETWORK_RADIO_MEASUREMENT,
                NetworkSwitch::ProtectedSetup => keys::WEB_WIFI_NETWORK_PROTECTED_SETUP,
            },
        }
    }

    /// The option's state on the radio or network `name`: `None` when the router lists
    /// none of that name, else the state its configuration names, if any.
    ///
    /// # Errors
    ///
    /// Returns the router's error.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    async fn state(
        self,
        domain: &RouterCtx,
        name: &ObjectName,
    ) -> Result<Option<Option<bool>>, DomainError> {
        Ok(match self {
            Self::Radio(switch) => wifi::read_radios(domain)
                .await?
                .get(name.as_str())
                .map(|radio| radio.options.switches.get(&switch).copied()),
            Self::Network(switch) => wifi::networks::read(domain)
                .await?
                .iter()
                .find(|network| network.id == name.as_str())
                .map(|network| network.switches.get(&switch).copied()),
        })
    }

    /// The Wi-Fi domain's plan setting the option on `name`.
    ///
    /// # Errors
    ///
    /// Returns the planner's refusal.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    async fn plan(
        self,
        domain: &RouterCtx,
        name: &ObjectName,
        enabled: bool,
    ) -> Result<ChangeOp, DomainError> {
        match self {
            Self::Radio(switch) => {
                wifi::radio_options::plan_radio_switch(domain, name, switch, enabled).await
            }
            Self::Network(switch) => plan_network_switch(domain, name, switch, enabled).await,
        }
    }
}

/// The dialog of `option` on `name`, showing `state`.
fn dialog(
    router: &str,
    (option, name): (WifiOption, &ObjectName),
    (locale, state): (Locale, &str),
) -> FormDialog {
    let mut args = FluentArgs::new();
    args.set("option", tr(locale, option.label(), None));
    args.set("name", name.as_str().to_owned());
    let post_to = with_query(
        &format!("/ui/r/{router}/{}", option.route()),
        &[("name", name.as_str()), ("option", option.slug())],
    );
    FormDialog::network(
        locale,
        tr(locale, keys::WEB_WIFI_OPTION_TITLE, Some(&args)),
        post_to,
    )
    .with_input(
        Input::new("value", option.label(), state.to_owned())
            .select(vec![
                Choice::word(locale, "on", keys::COMMON_ENABLED),
                Choice::word(locale, "off", keys::COMMON_DISABLED),
            ])
            .rule(keys::WEB_WIFI_OPTION_ERROR),
    )
    .refusing_at("value")
}

/// The word a dialog preselects for `state`.
const fn word(state: Option<bool>) -> &'static str {
    match state {
        Some(true) => "on",
        Some(false) => "off",
        None => "",
    }
}

/// The query and form pairs of a request.
type Pairs = Vec<(String, String)>;

/// The option and the object a request names.
///
/// # Errors
///
/// Answers 404 for an option the page does not have or a missing name.
fn target(network: bool, params: &Params) -> Result<(WifiOption, ObjectName), Answer> {
    let option = WifiOption::from_slug(network, params.text("option")).ok_or_else(missing)?;
    Ok((option, params.object("name")?))
}

/// The dialog of an option, shown with its state.
///
/// # Errors
///
/// Answers 404 for an unknown option or an object the router does not list, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
async fn show(
    state: &WebState,
    router: &str,
    user: &CurrentUser,
    (network, query): (bool, Pairs),
) -> Result<Response, Answer> {
    let (option, name) = target(network, &Params::new(query, Vec::new()))?;
    let action = option.open_operation().open(state, user, router).await?;
    let domain = action.context().await?;
    let found = option
        .state(&domain, &name)
        .await
        .map_err(|error| unread(action.locale(), &error))?;
    let shown = found.ok_or_else(missing)?;
    Ok(dialog(router, (option, &name), (action.locale(), word(shown))).show())
}

/// Checks the chosen state, plans it and runs it.
///
/// # Errors
///
/// Answers the dialog with its error (422), 404 for an unknown option or an object the router
/// does not list, and what the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
async fn change(
    state: &WebState,
    router: &str,
    (headers, user): (&HeaderMap, &CurrentUser),
    (network, query, form): (bool, Pairs, Pairs),
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let (option, name) = target(network, &params)?;
    let action = option.open_operation().open(state, user, router).await?;
    let locale = action.locale();
    let typed = params.text("value");
    let shown = dialog(router, (option, &name), (locale, typed));
    let call = Call::new(state, user, router, headers).on(Tab::Wifi);
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/{}", option.route())),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, shown, resubmit)
        .submit_reading(
            async |submitted, domain| {
                match option.state(domain, &name).await {
                    Ok(Some(_)) => {}
                    Ok(None) => return Err(Rejected::Missing),
                    Err(error) => {
                        return Err(Rejected::Failed(
                            domain_problem(&error).failure(locale, "unreachable"),
                        ));
                    }
                }
                match submitted.text("value") {
                    "on" => Ok(true),
                    "off" => Ok(false),
                    _ => Err(Invalid::at("value", keys::WEB_WIFI_OPTION_ERROR).into()),
                }
            },
            async |enabled, domain| {
                let operation = option.plan(domain, &name, enabled).await?;
                let request = wifi::change_request(&name, &operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| net_wifi::refreshed(call, domain).await,
        )
        .await)
}

/// `GET /ui/r/{router}/wifi/radio-option?name=&option=`: a radio option's dialog.
///
/// # Errors
///
/// As [`show`].
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn radio_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    show(&state, &router, &user, (false, query)).await
}

/// `POST /ui/r/{router}/wifi/radio-option?name=&option=`: changes a radio option.
///
/// # Errors
///
/// As [`change`].
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn radio_change(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    change(&state, &router, (&headers, &user), (false, query, form)).await
}

/// `GET /ui/r/{router}/wifi/network-option?name=&option=`: a network option's dialog.
///
/// # Errors
///
/// As [`show`].
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn network_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    show(&state, &router, &user, (true, query)).await
}

/// `POST /ui/r/{router}/wifi/network-option?name=&option=`: changes a network option.
///
/// # Errors
///
/// As [`change`].
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn network_change(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    change(&state, &router, (&headers, &user), (true, query, form)).await
}
