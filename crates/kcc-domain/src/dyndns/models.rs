//! What the router reports about its dynamic DNS: the profiles it holds, how each updates
//! and the services it can update.
//!
//! A 5.1.10 router keeps the profiles in `show rc dyndns`, as an object keyed by profile
//! name, answers the update state as a list in `show dyndns` and the services as
//! `{"updater": [...]}` in `show dyndns updaters`. The profile password is never decoded:
//! the model says only whether the router holds one.

use serde::{Deserialize, Serialize, de::IgnoredAny};
use serde_json::Value;

use super::values::Interval;
use crate::lenient;

/// A dynamic DNS profile.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub struct Profile {
    /// The profile's name.
    pub name: String,
    /// The service the profile updates (`type`); none while the profile is not set up, which
    /// is a profile the router does not update.
    pub service: Option<String>,
    /// The domain name the profile keeps up to date.
    pub domain: Option<String>,
    /// The account name at the service.
    pub username: Option<String>,
    /// The update URL of a custom service.
    pub url: Option<String>,
    /// Whether the router sends its address in the update request, when the configuration
    /// says.
    pub send_address: Option<bool>,
    /// How often the profile updates.
    pub update_interval: Option<Interval>,
    /// Whether the router holds a password; the password itself is never read.
    pub password_set: bool,
}

impl Profile {
    /// Whether the profile has an option set: a profile with none holds nothing the
    /// configuration prints.
    #[inline]
    #[must_use]
    pub const fn is_set_up(&self) -> bool {
        self.service.is_some()
            || self.domain.is_some()
            || self.username.is_some()
            || self.url.is_some()
            || self.send_address.is_some()
            || self.update_interval.is_some()
            || self.password_set
    }
}

/// One group of the `dyndns profile` node.
#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct Row {
    /// The profile's name: the node's key.
    name: String,
    /// The service.
    #[serde(rename = "type", deserialize_with = "lenient::opt_text")]
    service: Option<String>,
    /// The domain name.
    #[serde(deserialize_with = "lenient::opt_text")]
    domain: Option<String>,
    /// The account name.
    #[serde(deserialize_with = "lenient::opt_text")]
    username: Option<String>,
    /// The update URL.
    #[serde(deserialize_with = "lenient::opt_text")]
    url: Option<String>,
    /// The address switch.
    #[serde(rename = "send-address", deserialize_with = "lenient::opt_boolean")]
    send_address: Option<bool>,
    /// The interval, in the shape the router uses.
    #[serde(rename = "update-interval")]
    update_interval: Option<Value>,
    /// The password: only its presence is read.
    password: Option<IgnoredAny>,
}

impl From<Row> for Profile {
    #[inline]
    fn from(row: Row) -> Self {
        Self {
            name: row.name,
            service: row.service.filter(|text| !text.is_empty()),
            domain: row.domain.filter(|text| !text.is_empty()),
            username: row.username.filter(|text| !text.is_empty()),
            url: row.url.filter(|text| !text.is_empty()),
            send_address: row.send_address,
            update_interval: row.update_interval.as_ref().and_then(interval),
            password_set: row.password.is_some(),
        }
    }
}

/// The interval `value` says: an object of `days`, `hours`, `minutes` and `seconds` (numbers
/// or numeric texts), or a number of seconds.
fn interval(value: &Value) -> Option<Interval> {
    let number = |item: &Value| match item {
        Value::Number(count) => count.as_u64(),
        Value::String(text) => text.parse().ok(),
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
    };
    let part = |name: &str| {
        let found = value.get(name).map(number);
        found.map_or(Some(0), |count| u32::try_from(count?).ok())
    };
    match value {
        Value::Object(_) => Some(Interval::reported(
            part("days")?,
            part("hours")?,
            part("minutes")?,
            part("seconds")?,
        )),
        Value::Number(_) | Value::String(_) => {
            let total = u32::try_from(number(value)?).ok()?;
            Some(Interval::reported(
                total.div_euclid(86_400),
                total.rem_euclid(86_400).div_euclid(3_600),
                total.rem_euclid(3_600).div_euclid(60),
                total.rem_euclid(60),
            ))
        }
        Value::Null | Value::Bool(_) | Value::Array(_) => None,
    }
}

/// How the router's last update of a profile went.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case")]
#[non_exhaustive]
pub struct State {
    /// The profile the update was for.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub profile: Option<String>,
    /// The service of the profile.
    #[serde(rename = "type", deserialize_with = "lenient::opt_text")]
    pub service: Option<String>,
    /// The domain name.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub domain: Option<String>,
    /// The result of the IPv4 update, as the router words it.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub status: Option<String>,
    /// The router's message about the IPv4 update.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub message: Option<String>,
    /// The result of the IPv6 update.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub status6: Option<String>,
    /// The router's message about the IPv6 update.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub message6: Option<String>,
    /// When the address was last registered, as the router words it.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub regtime: Option<String>,
}

/// A service the router can update.
///
/// The `api` and the `url` are public templates of the service's update interface, data to
/// show and choose from, not credentials.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Updater {
    /// The service's type, the word a profile's `type` takes.
    #[serde(rename = "type", deserialize_with = "lenient::opt_text")]
    pub service: Option<String>,
    /// The service's address.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub url: Option<String>,
    /// The template of the service's update interface.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub api: Option<String>,
}
