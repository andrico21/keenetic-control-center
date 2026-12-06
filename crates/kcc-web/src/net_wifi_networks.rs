//! A Wi-Fi network's settings dialog on the Wi-Fi page: what the router reports for the
//! network, an Edit for each option the role may change, and the button that removes the
//! 802.11r key.
//!
//! The Wi-Fi password and the 802.11r key are shown as set or not set, never as a value.

use axum::{
    extract::{Path, Query, State},
    response::Response,
};
use kcc_domain::{
    DomainError,
    wifi::{self, Network, NetworkSwitch},
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use crate::{
    WebState,
    authz::CurrentUser,
    net_change::{Subject, reader, unusable},
    net_settings::{Button, Fact, SettingsDialog},
    net_wifi_option::WifiOption,
    page_kit::{
        context::fragment_shell,
        gate::Controls,
        read_failure::domain_problem,
        request::{Params, missing},
        respond::Answer,
    },
};

/// The state of an option in `locale`: on, off, or the router's default when its
/// configuration does not name it.
pub(crate) fn state_text(locale: Locale, state: Option<bool>) -> String {
    tr(
        locale,
        match state {
            Some(true) => keys::COMMON_ENABLED,
            Some(false) => keys::COMMON_DISABLED,
            None => keys::WEB_WIFI_OPTION_DEFAULT,
        },
        None,
    )
}

/// Whether a stored value is set, in `locale`.
fn set_text(locale: Locale, set: bool) -> String {
    tr(
        locale,
        if set {
            keys::WEB_INTERNET_SET
        } else {
            keys::WEB_INTERNET_NOT_SET
        },
        None,
    )
}

/// The settings dialog of `network`, with Edit where `controls` allow.
fn dialog(subject: Subject<'_>, network: &Network, controls: &Controls) -> SettingsDialog {
    let locale = subject.locale();
    let edit = |operation: &str, route: &str, extra: &[(&str, &str)]| {
        controls
            .allows(operation)
            .then(|| subject.url(route, extra))
    };
    let fact = |id: &str, key, value: Option<String>| Fact::new(id, subject.text(key), value);
    let mut facts = vec![
        fact(
            "network-ssid",
            keys::DOMAINS_WIFI_SSID,
            network.ssid.clone(),
        ),
        fact(
            "network-security",
            keys::WEB_WIFI_SECURITY,
            network.encryption.clone(),
        ),
        fact(
            "network-segment",
            keys::WEB_WIFI_SEGMENT,
            network.segment.clone(),
        ),
        fact(
            "network-bands",
            keys::WEB_WIFI_BANDS,
            (!network.bands.is_empty()).then(|| network.bands.join(", ")),
        ),
        fact(
            "network-password",
            keys::WEB_WIFI_PSK,
            Some(set_text(locale, network.password_set)),
        ),
        fact(
            "network-state",
            keys::WEB_WIFI_STATE,
            network
                .enabled
                .map(|enabled| state_text(locale, Some(enabled))),
        ),
    ];
    for switch in NetworkSwitch::ALL {
        let option = WifiOption::Network(switch);
        facts.push(
            fact(
                &format!("network-{}", switch.slug()),
                option.label(),
                Some(state_text(locale, network.switches.get(&switch).copied())),
            )
            .editable(edit(
                switch.operation(),
                option.route(),
                &[("option", switch.slug())],
            )),
        );
    }
    facts.push(
        fact(
            "network-mdid",
            keys::WEB_WIFI_MDID,
            network.mobility_domain.clone(),
        )
        .editable(edit("network_ft_mdid", "wifi/network-mdid", &[])),
    );
    facts.push(
        fact(
            "network-ft-key",
            keys::WEB_WIFI_FT_KEY,
            Some(set_text(locale, network.ft_key_set)),
        )
        .editable(edit("network_ft_key", "wifi/network-ft-key", &[])),
    );
    let mut dialog = SettingsDialog::new(
        fragment_shell(locale),
        subject.title(keys::WEB_WIFI_NETWORK_TITLE),
        facts,
    );
    if network.ft_key_set && controls.allows("network_ft_key") {
        dialog = dialog.with_button(Button::new(
            subject.url("wifi/network-ft-key/clear", &[]),
            subject.text(keys::WEB_WIFI_FT_KEY_CLEAR),
        ));
    }
    dialog
}

/// `GET /ui/r/{router}/wifi/network?name=`: a Wi-Fi network's settings.
///
/// # Errors
///
/// Answers 404 for a missing name or a network the router does not list, and the failure in
/// the page's outcome region when the router cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn settings(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = Params::new(query, Vec::new()).object("name")?;
    let (facts, domain) = reader(&state, &user, &router).await?;
    let controls = Controls::new(user.role(), &router)
        .with_operations(wifi::DESCRIPTOR.write_ops, Some(facts.catalog()));
    let unread = |error: DomainError| unusable(user.locale(), &domain_problem(&error));
    let network = wifi::networks::read(&domain)
        .await
        .map_err(unread)?
        .into_iter()
        .find(|found| found.id == name.as_str())
        .ok_or_else(missing)?;
    let subject = Subject::new(&router, &name, user.locale());
    Ok(dialog(subject, &network, &controls).show())
}
