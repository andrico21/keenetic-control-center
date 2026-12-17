//! The values typed into the Connect dialog of a Wi-Fi uplink station, the dialog they are
//! shown in and the checks they pass before the Wi-Fi domain plans the connection.

use kcc_domain::wifi::uplink::{
    Uplink,
    spec::{UplinkField, UplinkSecurity, UplinkSpec},
};
use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};
use kcc_rci::ObjectName;
use secrecy::SecretString;

use crate::{
    page_kit::{
        form::{Choice, FormDialog, Input},
        request::Params,
        submit::Invalid,
    },
    secret_pages::dialog::{REPEAT, SECRET},
};

/// Longest network name accepted, in bytes.
const SSID_BYTES: usize = 32;

/// Longest provider name accepted, in characters.
const PROVIDER_CHARS: usize = 64;

/// The values typed into the dialog, the password aside.
#[derive(Debug, Default)]
pub(super) struct Draft {
    /// The station.
    station: String,
    /// The network name.
    ssid: String,
    /// The security word.
    security: String,
    /// The provider's name.
    provider: String,
}

impl Draft {
    /// The values a dialog opens with: WPA2 chosen.
    pub(super) fn opening() -> Self {
        Self {
            security: UplinkSecurity::Wpa2.word().to_owned(),
            ..Self::default()
        }
    }

    /// The values of `params`.
    pub(super) fn from_params(params: &Params) -> Self {
        Self {
            station: params.text("station").to_owned(),
            ssid: params.text("ssid").to_owned(),
            security: params.text("security").to_owned(),
            provider: params.text("provider").trim().to_owned(),
        }
    }

    /// The dialog showing these values on `router` in `locale`; `free` are the stations that
    /// hold no connection.
    pub(super) fn form(&self, router: &str, locale: Locale, free: &[String]) -> FormDialog {
        let security =
            |security: UplinkSecurity, key: MessageKey| Choice::word(locale, security.word(), key);
        FormDialog::new(
            locale,
            keys::WEB_WIFI_UPLINK_CONNECT_TITLE,
            format!("/ui/r/{router}/wifi/uplink-connect"),
        )
        .with_input(
            Input::new(
                "station",
                keys::WEB_WIFI_UPLINK_STATION,
                self.station.clone(),
            )
            .select(free.iter().map(|name| Choice::plain(name)).collect())
            .rule(keys::WEB_WIFI_UPLINK_STATION_ERROR),
        )
        .with_input(
            Input::new("ssid", keys::DOMAINS_WIFI_SSID, self.ssid.clone())
                .max_chars(SSID_BYTES)
                .rule(keys::WEB_WIFI_SSID_ERROR),
        )
        .with_input(
            Input::new("security", keys::WEB_WIFI_SECURITY, self.security.clone())
                .select(vec![
                    security(UplinkSecurity::Wpa2, keys::WEB_WIFI_SECURITY_WPA2),
                    security(UplinkSecurity::Wpa3, keys::WEB_WIFI_SECURITY_WPA3),
                    security(UplinkSecurity::Owe, keys::WEB_WIFI_UPLINK_SECURITY_OWE),
                    security(UplinkSecurity::Open, keys::WEB_WIFI_UPLINK_SECURITY_OPEN),
                ])
                .rule(keys::WEB_WIFI_SECURITY_ERROR),
        )
        .with_input(Input::secret(SECRET, keys::WEB_WIFI_PSK).help(keys::WEB_WIFI_NETWORK_PSK_HELP))
        .with_input(Input::secret(REPEAT, keys::WEB_SECRET_REPEAT))
        .with_input(
            Input::new(
                "provider",
                keys::WEB_WIFI_UPLINK_PROVIDER,
                self.provider.clone(),
            )
            .max_chars(PROVIDER_CHARS)
            .rule(keys::WEB_WIFI_UPLINK_PROVIDER_ERROR),
        )
        .submit(keys::WEB_WIFI_UPLINK_CONNECT)
    }

    /// The connection to make, when every value is valid. `free` are the stations that hold
    /// no connection.
    ///
    /// # Errors
    ///
    /// Returns each invalid field with the message saying what a valid value is.
    pub(super) fn check(
        &self,
        password: Result<SecretString, Invalid>,
        free: &[String],
    ) -> Result<UplinkSpec, Vec<(&'static str, MessageKey)>> {
        let mut problems = Vec::new();
        let station = free
            .contains(&self.station)
            .then(|| ObjectName::try_from(self.station.clone()).ok())
            .flatten();
        if station.is_none() {
            problems.push(("station", keys::WEB_WIFI_UPLINK_STATION_ERROR));
        }
        let security = UplinkSecurity::from_word(&self.security);
        if security.is_none() {
            problems.push(("security", keys::WEB_WIFI_SECURITY_ERROR));
        }
        let secret = match (password, security.is_some_and(UplinkSecurity::has_password)) {
            (Ok(secret), true) => Some(secret),
            (Ok(_secret), false) => {
                problems.push((SECRET, keys::WEB_WIFI_UPLINK_PSK_UNUSED));
                None
            }
            (Err(_keep), false) => None,
            (Err(invalid), true) => {
                problems.extend(invalid.into_findings());
                None
            }
        };
        let (Some(found), Some(chosen)) = (station, security) else {
            return Err(problems);
        };
        let mut spec = UplinkSpec::new(found, self.ssid.clone(), chosen);
        spec.password = secret;
        spec.description = (!self.provider.is_empty()).then(|| self.provider.clone());
        problems.extend(spec.invalid_fields().into_iter().filter_map(|field| {
            match (field, spec.password.is_some()) {
                (UplinkField::Ssid, _) => Some(("ssid", keys::WEB_WIFI_SSID_ERROR)),
                (UplinkField::Password, true) => Some((SECRET, keys::WEB_WIFI_NETWORK_PSK_RULE)),
                (UplinkField::Password, false) => None,
                (UplinkField::Description, _) => {
                    Some(("provider", keys::WEB_WIFI_UPLINK_PROVIDER_ERROR))
                }
            }
        }));
        if problems.is_empty() {
            Ok(spec)
        } else {
            Err(problems)
        }
    }
}

/// The stations that hold no connection: the ones a connection can be made on.
pub(super) fn free(rows: &[Uplink]) -> Vec<String> {
    rows.iter()
        .filter(|row| !row.is_configured())
        .map(|row| row.id.clone())
        .collect()
}
