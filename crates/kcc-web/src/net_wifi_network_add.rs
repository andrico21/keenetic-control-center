//! Add a Wi-Fi network on the Wi-Fi page: its id, name, password, security and the segment it
//! is bound to, as one change.
//!
//! The password is typed twice in write-only fields: it never shows a value, travels only in
//! the form body into a `SecretString` and reaches the router through the Wi-Fi domain's plan.

use axum::{
    Form,
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::{
    DomainError, RouterCtx, interfaces,
    wifi::{
        self,
        network_spec::{NetworkEncryption, NetworkSpec},
    },
};
use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};
use kcc_rci::ObjectName;

use crate::{
    WebState,
    authz::CurrentUser,
    net_change::{unread, unread_change},
    net_pages::{Call, Tab},
    net_wifi,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::Resubmit,
        form::{Choice, FormDialog, Input},
        read_failure::domain_problem,
        request::Params,
        respond::Answer,
        submit::{Invalid, Planned, Submission, rejected::Rejected},
    },
    secret_pages::dialog::{Entry, Length, REPEAT, SECRET, entry},
};

/// Adding a network, audited as `web.wifi_network_add`.
const ADD: Operation = Operation::write(&wifi::DESCRIPTOR, "network_add", "web.wifi_network_add");

/// Longest network id accepted, in characters.
const ID_CHARS: usize = 32;

/// Longest network name accepted, in bytes.
const SSID_BYTES: usize = 32;

/// A Wi-Fi password: 8 to 63 characters.
const LENGTH: Length = Length::new(8, 63, keys::WEB_SECRET_WIFI_RULE);

/// The values typed into the Add network dialog, the password aside.
#[derive(Debug, Default)]
struct Draft {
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
    /// The values of `params`.
    fn from_params(params: &Params) -> Self {
        Self {
            id: params.text("id").trim().to_owned(),
            ssid: params.text("ssid").to_owned(),
            segment: params.text("segment").to_owned(),
            encryption: params.text("encryption").to_owned(),
        }
    }

    /// The dialog showing these values on `router` in `locale`; `segments` are the bridges
    /// a network may be bound to.
    fn form(&self, router: &str, locale: Locale, segments: &[String]) -> FormDialog {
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

    /// The network to add, when every value is valid. `taken` are the ids the router lists
    /// and `segments` the bridges a network may be bound to.
    ///
    /// # Errors
    ///
    /// Returns each invalid field with the message saying what a valid value is.
    fn check(
        &self,
        password: Result<secrecy::SecretString, Invalid>,
        (taken, segments): (&[String], &[String]),
    ) -> Result<NetworkSpec, Vec<(&'static str, MessageKey)>> {
        let mut problems = Vec::new();
        let id = ObjectName::try_from(self.id.clone()).ok().filter(|id| {
            (1..=ID_CHARS).contains(&id.as_str().len())
                && id
                    .as_str()
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        });
        match &id {
            None => problems.push(("id", keys::WEB_WIFI_NETWORK_ID_ERROR)),
            Some(found) if taken.iter().any(|other| other == found.as_str()) => {
                problems.push(("id", keys::WEB_WIFI_NETWORK_ID_EXISTS));
            }
            Some(_) => {}
        }
        if !(1..=SSID_BYTES).contains(&self.ssid.len()) || self.ssid.chars().any(char::is_control) {
            problems.push(("ssid", keys::WEB_WIFI_SSID_ERROR));
        }
        let secret = match password {
            Ok(secret) => Some(secret),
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

/// The bridges of the router of `domain`: the segments a network may be bound to.
///
/// # Errors
///
/// Returns the router's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn bridges(domain: &RouterCtx) -> Result<Vec<String>, DomainError> {
    Ok(interfaces::read_interfaces(domain)
        .await?
        .into_iter()
        .filter(|(_, interface)| interface.kind.as_deref() == Some("Bridge"))
        .map(|(name, _)| name)
        .collect())
}

/// `GET /ui/r/{router}/wifi/network-add`: the Add network dialog.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn add_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = ADD.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let segments = bridges(&domain)
        .await
        .map_err(|error| unread(action.locale(), &error))?;
    let draft = Draft {
        encryption: "wpa2".to_owned(),
        ..Draft::default()
    };
    Ok(draft.form(&router, action.locale(), &segments).show())
}

/// `POST /ui/r/{router}/wifi/network-add`: checks the new network, plans its lines with the
/// Wi-Fi domain and runs them as one change.
///
/// # Errors
///
/// Answers the dialog with its field errors (422) when a value is invalid, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn add(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(mut form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let password = match entry(&mut form) {
        Entry::New(secret) => LENGTH.checked(secret),
        Entry::Mismatch => Err(Invalid::at(REPEAT, keys::WEB_SECRET_MISMATCH)),
        Entry::Keep => Err(Invalid::at(SECRET, keys::WEB_SECRET_WIFI_RULE)),
    };
    let params = Params::new(Vec::new(), form);
    let draft = Draft::from_params(&params);
    let action = ADD.open(&state, &user, &router).await?;
    let locale = action.locale();
    let reading = action.context().await?;
    let segments = match bridges(&reading).await {
        Ok(found) => found,
        Err(error) => return Err(unread_change(action, &error).await),
    };
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Wifi);
    let resubmit = Resubmit::new(format!("/ui/r/{router}/wifi/network-add"), "#page-outcome");
    Ok(Submission::new(
        action,
        &params,
        draft.form(&router, locale, &segments),
        resubmit,
    )
    .submit_reading(
        async |_params, domain| {
            let taken = match wifi::networks::read(domain).await {
                Ok(found) => found
                    .into_iter()
                    .map(|network| network.id)
                    .collect::<Vec<_>>(),
                Err(error) => {
                    return Err(Rejected::Failed(
                        domain_problem(&error).failure(locale, "unreachable"),
                    ));
                }
            };
            draft
                .check(password, (&taken, &segments))
                .map_err(|problems| Rejected::Invalid(Invalid::from(problems)))
        },
        async |spec, domain| {
            let operation = wifi::network_plan::plan_network_add(domain, &spec).await?;
            let request = wifi::change_request(&spec.id, &operation)?;
            Ok(Planned::of(&[operation], Change::Cli(request)))
        },
        async |domain| net_wifi::refreshed(call, domain).await,
    )
    .await)
}
