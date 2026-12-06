//! The values typed into the Add network dialog, the dialog they are shown in and the checks
//! they pass before the Wi-Fi domain plans the network.

use kcc_domain::wifi::{
    Network,
    network_spec::{NetworkEncryption, NetworkSpec},
};
use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};
use kcc_rci::ObjectName;
use secrecy::{ExposeSecret as _, SecretString};

use crate::{
    page_kit::{
        form::{Choice, FormDialog, Input},
        request::Params,
        submit::Invalid,
    },
    secret_pages::dialog::{Length, REPEAT, SECRET},
};

/// Longest network id accepted, in characters.
const ID_CHARS: usize = 32;

/// Longest network name accepted, in bytes.
const SSID_BYTES: usize = 32;

/// A Wi-Fi password: 8 to 63 characters.
pub(super) const LENGTH: Length = Length::new(8, 63, keys::WEB_SECRET_WIFI_RULE);

/// The values typed into the Add network dialog, the password aside.
#[derive(Debug, Default)]
pub(super) struct Draft {
    /// The group id.
    id: String,
    /// The network name.
    ssid: String,
    /// The segment.
    segment: String,
    /// `wpa2` or `wpa3`.
    encryption: String,
}

impl Draft {
    /// The values a dialog opens with: WPA2 chosen.
    pub(super) fn opening() -> Self {
        Self {
            encryption: "wpa2".to_owned(),
            ..Self::default()
        }
    }

    /// The values of `params`.
    pub(super) fn from_params(params: &Params) -> Self {
        Self {
            id: params.text("id").trim().to_owned(),
            ssid: params.text("ssid").to_owned(),
            segment: params.text("segment").to_owned(),
            encryption: params.text("encryption").to_owned(),
        }
    }

    /// The dialog showing these values on `router` in `locale`; `segments` are the bridges
    /// a network may be bound to.
    pub(super) fn form(&self, router: &str, locale: Locale, segments: &[String]) -> FormDialog {
        FormDialog::new(
            locale,
            keys::WEB_WIFI_NETWORK_ADD_TITLE,
            format!("/ui/r/{router}/wifi/network-add"),
        )
        .with_input(
            Input::new("id", keys::WEB_WIFI_NETWORK_ID, self.id.clone())
                .max_chars(ID_CHARS)
                .rule(keys::WEB_WIFI_NETWORK_ID_ERROR)
                .help(keys::WEB_WIFI_NETWORK_ID_HELP),
        )
        .with_input(
            Input::new("ssid", keys::DOMAINS_WIFI_SSID, self.ssid.clone())
                .max_chars(SSID_BYTES)
                .rule(keys::WEB_WIFI_SSID_ERROR),
        )
        .with_input(Input::secret(SECRET, keys::WEB_WIFI_PSK).help(keys::WEB_SECRET_WIFI_HELP))
        .with_input(Input::secret(REPEAT, keys::WEB_SECRET_REPEAT))
        .with_input(
            Input::new("segment", keys::WEB_WIFI_SEGMENT, self.segment.clone())
                .select(segments.iter().map(|name| Choice::plain(name)).collect())
                .rule(keys::WEB_WIFI_NETWORK_SEGMENT_ERROR),
        )
        .with_input(
            Input::new(
                "encryption",
                keys::WEB_WIFI_SECURITY,
                self.encryption.clone(),
            )
            .select(vec![
                Choice::word(locale, "wpa2", keys::WEB_WIFI_SECURITY_WPA2),
                Choice::word(locale, "wpa3", keys::WEB_WIFI_SECURITY_WPA3),
            ])
            .rule(keys::WEB_WIFI_SECURITY_ERROR),
        )
        .submit(keys::WEB_INTERNET_ADD)
    }

    /// The network to add, when every value is valid. `listed` are the networks the router
    /// holds and `segments` the bridges a network may be bound to.
    ///
    /// # Errors
    ///
    /// Returns each invalid field with the message saying what a valid value is.
    pub(super) fn check(
        &self,
        password: Result<SecretString, Invalid>,
        (listed, segments): (&[Network], &[String]),
    ) -> Result<NetworkSpec, Vec<(&'static str, MessageKey)>> {
        let mut problems = Vec::new();
        let id = ObjectName::try_from(self.id.clone())
            .ok()
            .filter(|id| NetworkSpec::id_is_valid(id.as_str()));
        match &id {
            None => problems.push(("id", keys::WEB_WIFI_NETWORK_ID_ERROR)),
            Some(found) if NetworkSpec::id_clashes(found.as_str(), listed) => {
                problems.push(("id", keys::WEB_WIFI_NETWORK_ID_EXISTS));
            }
            Some(_) => {}
        }
        match (
            NetworkSpec::ssid_is_valid(&self.ssid),
            NetworkSpec::ssid_clashes(&self.ssid, listed),
        ) {
            (false, _) => problems.push(("ssid", keys::WEB_WIFI_SSID_ERROR)),
            (true, true) => problems.push(("ssid", keys::WEB_WIFI_NETWORK_SSID_EXISTS)),
            (true, false) => {}
        }
        let secret = match password {
            Ok(secret) if NetworkSpec::password_is_valid(secret.expose_secret()) => Some(secret),
            Ok(_other) => {
                problems.push((SECRET, keys::WEB_SECRET_WIFI_RULE));
                None
            }
            Err(invalid) => {
                problems.extend(invalid.into_findings());
                None
            }
        };
        let segment = segments
            .contains(&self.segment)
            .then(|| ObjectName::try_from(self.segment.clone()).ok())
            .flatten();
        if segment.is_none() {
            problems.push(("segment", keys::WEB_WIFI_NETWORK_SEGMENT_ERROR));
        }
        let encryption = match self.encryption.as_str() {
            "wpa2" => Some(NetworkEncryption::Wpa2),
            "wpa3" => Some(NetworkEncryption::Wpa3),
            _ => None,
        };
        if encryption.is_none() {
            problems.push(("encryption", keys::WEB_WIFI_SECURITY_ERROR));
        }
        match (id, secret, segment, encryption) {
            (Some(found), Some(protected), Some(bound), Some(security)) if problems.is_empty() => {
                Ok(NetworkSpec::new(
                    found,
                    self.ssid.clone(),
                    protected,
                    bound,
                    security,
                ))
            }
            _ => Err(problems),
        }
    }
}
