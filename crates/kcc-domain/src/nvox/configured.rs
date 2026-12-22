//! What the router's `nvox` configuration holds: every option of the table, for the node as a
//! whole and for each SIP line, phone port and handset.
//!
//! Captured on KN-1811 5.1.10 (`show rc nvox`): `call-history{length}`, `dect.base{encryption,
//! pin, serial, handset-poll-interval{interval}}`, `dect.handset[]{ipui, name, deny-*}`,
//! `fxs{country, init-timer{timer}, ..., port.<id>{..}}`, `parallel{<key>{<key>}, disable}`,
//! `phone{cadence[], intercom-cadence[], paging-cadence[]}`, `phonebook{..}`, `postdial{..}`,
//! `sip.<id>{login, password, domain, proxy, codec[], disable, ..}` and `sip-common{..}`. An
//! option with an argument is its value, or an object holding the value under the argument's
//! name; a switch is a boolean. Assumed, because the capture holds nothing under them: the
//! handset `profile` and the members of a SIP line the capture's two lines do not set.
//!
//! A credential (a SIP password, the DECT PIN) is never kept: the model says only that it is set.

use alloc::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Map, Value, json};

use super::{arg::Arg, scope::Scope, spec::Spec, specs};
use crate::{DomainError, Result, RouterCtx, decode, rc_nodes};

/// The most items of one kind (SIP lines, phone ports, handsets) a read keeps.
pub const MAX_ITEMS: usize = 64;

/// The longest text value a read keeps, in characters.
const MAX_TEXT: usize = 256;

/// What an option is set to.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum Held {
    /// A switch is on (`true`), or a credential is set; `false` is a switch the router prints
    /// as off.
    Flag(bool),
    /// The value of each argument that takes one, in order.
    Values(Vec<String>),
    /// One row of values per row the router keeps.
    Rows(Vec<Vec<String>>),
}

impl Held {
    /// Whether the option is set: a switch is on, a credential is there, a value or a row is held.
    #[inline]
    #[must_use]
    pub const fn is_set(&self) -> bool {
        match self {
            Self::Flag(on) => *on,
            Self::Values(values) => !values.is_empty(),
            Self::Rows(rows) => !rows.is_empty(),
        }
    }

    /// The values as one text: the arguments of a value joined by a space, the rows of a list
    /// joined by `; `; none for a switch or a credential.
    #[inline]
    #[must_use]
    pub fn words(&self) -> Option<String> {
        match self {
            Self::Flag(_) => None,
            Self::Values(values) => Some(values.join(" ")),
            Self::Rows(rows) => Some(
                rows.iter()
                    .map(|row| row.join(" "))
                    .collect::<Vec<_>>()
                    .join("; "),
            ),
        }
    }
}

/// The options of one scope, by key.
pub type Settings = BTreeMap<String, Held>;

/// One item of a list: a SIP line, a phone port or a handset.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Item {
    /// The router's id of the item: the line's id, the port's number or the handset's `ipui`.
    pub id: String,
    /// The options the router reports for it.
    pub settings: Settings,
    /// The keys of the options the router sets to a value kcc cannot keep (a text over the bound of
    /// a read, or a member of another kind): they are not in `settings`, and a change that would
    /// replace them is refused.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unread: Vec<String>,
}

impl Item {
    /// Whether the option `spec` is on, for a switch.
    #[inline]
    #[must_use]
    pub fn is_on(&self, spec: &Spec) -> bool {
        self.settings.get(&spec.key()) == Some(&Held::Flag(true))
    }
}

/// Everything `nvox` configures.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Configuration {
    /// The options that belong to no item: the station's, the DECT base's, the phone ports' and
    /// the SIP lines' shared ones.
    pub settings: Settings,
    /// The SIP lines.
    pub lines: Vec<Item>,
    /// The phone ports.
    pub ports: Vec<Item>,
    /// The DECT handsets.
    pub handsets: Vec<Item>,
}

impl Configuration {
    /// The items of `scope`; none for a scope that names no item.
    #[inline]
    #[must_use]
    pub fn items(&self, scope: Scope) -> &[Item] {
        match scope {
            Scope::Sip => &self.lines,
            Scope::FxsPort => &self.ports,
            Scope::Handset => &self.handsets,
            Scope::Station | Scope::Base | Scope::Fxs | Scope::SipCommon => &[],
        }
    }

    /// The item of `scope` whose id is exactly `id`.
    #[inline]
    #[must_use]
    pub fn item(&self, scope: Scope, id: &str) -> Option<&Item> {
        self.items(scope).iter().find(|item| item.id == id)
    }

    /// What the option `spec` is set to, for the item `item` when the scope names one.
    #[inline]
    #[must_use]
    pub fn held<'cfg>(&'cfg self, spec: &Spec, item: Option<&'cfg Item>) -> Option<&'cfg Held> {
        let settings = item.map_or(&self.settings, |found| &found.settings);
        settings.get(&spec.key())
    }

    /// The configuration of the `nvox` node `node` of `show rc`, read from the router logged as
    /// `router`; an absent or `null` node is an empty configuration.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::UnreadableAnswer`] when the node is not an object.
    pub(crate) fn decode(router: &str, node: Option<&Value>) -> Result<Self> {
        let Some(found) = node.filter(|value| !value.is_null()) else {
            return Ok(Self::default());
        };
        let members: Map<String, Value> = decode::value(router, "show rc nvox", found)?;
        let root = Value::Object(members);
        let mut configuration = Self {
            settings: Settings::new(),
            lines: items(root.pointer("/sip"), Scope::Sip),
            ports: items(root.pointer("/fxs/port"), Scope::FxsPort),
            handsets: items(root.pointer("/dect/handset"), Scope::Handset),
        };
        for spec in specs::all().filter(|spec| !spec.scope.is_item()) {
            let pointer = match spec.scope {
                Scope::Base => "/dect/base",
                Scope::Fxs => "/fxs",
                Scope::SipCommon => "/sip-common",
                Scope::Station | Scope::Handset | Scope::FxsPort | Scope::Sip => "",
            };
            if let Some(held) = root
                .pointer(pointer)
                .and_then(|section| held(section, spec))
            {
                drop(configuration.settings.insert(spec.key(), held));
            }
        }
        Ok(configuration)
    }
}

/// The items of `scope` the node `list` holds, as a list of rows naming themselves (a handset
/// by `ipui`) or a map keyed by id, at most [`MAX_ITEMS`].
fn items(list: Option<&Value>, scope: Scope) -> Vec<Item> {
    let keyed: Vec<(String, &Value)> = match list {
        Some(Value::Object(members)) => members
            .iter()
            .filter(|(_, value)| value.is_object())
            .map(|(id, value)| (id.clone(), value))
            .collect(),
        Some(Value::Array(rows)) => rows
            .iter()
            .filter_map(|row| Some((text(row.get("ipui").or_else(|| row.get("id"))?)?, row)))
            .collect(),
        Some(Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)) | None => {
            Vec::new()
        }
    };
    keyed
        .into_iter()
        .take(MAX_ITEMS)
        .map(|(id, node)| Item {
            settings: specs::all()
                .filter(|spec| spec.scope == scope)
                .filter_map(|spec| Some((spec.key(), held(node, spec)?)))
                .collect(),
            unread: specs::all()
                .filter(|spec| spec.scope == scope)
                .filter(|spec| {
                    held(node, spec).is_none()
                        && leaf(node, spec).is_some_and(|found| !found.is_null())
                })
                .map(Spec::key)
                .collect(),
            id,
        })
        .collect()
}

/// A scalar as text: a text, a number or a flag; nothing for any other kind, or a text over
/// [`MAX_TEXT`] characters.
fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if text.chars().count() <= MAX_TEXT => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Null | Value::String(_) | Value::Array(_) | Value::Object(_) => None,
    }
}

/// The values of one row of `spec` in `row`: each argument that takes a value, read from the
/// member of its name when `row` is an object, or from `row` itself when the option has one.
fn values(row: &Value, spec: &Spec) -> Option<Vec<String>> {
    let names: Vec<&str> = spec.values().filter_map(Arg::name).collect();
    match (row, names.as_slice()) {
        (Value::Object(members), wanted) => wanted
            .iter()
            .map(|name| members.get(*name).and_then(text))
            .collect(),
        (scalar, [_only]) => text(scalar).map(|one| vec![one]),
        (_, _) => None,
    }
}

/// The member of `node`, the node of the spec's scope (or of one item), that holds the option.
fn leaf<'node>(node: &'node Value, spec: &Spec) -> Option<&'node Value> {
    spec.words
        .iter()
        .try_fold(node, |current, word| current.get(*word))
}

/// What the option `spec` is set to in `node`, the node of the spec's scope (or of one item).
fn held(node: &Value, spec: &Spec) -> Option<Held> {
    let leaf = leaf(node, spec)?;
    if spec.is_secret() {
        return (!leaf.is_null()).then_some(Held::Flag(true));
    }
    if spec.is_switch() {
        return Some(Held::Flag(
            leaf.as_bool().unwrap_or_else(|| !leaf.is_null()),
        ));
    }
    if spec.many {
        let rows = match leaf {
            Value::Array(rows) => rows
                .iter()
                .take(MAX_ITEMS)
                .filter_map(|row| values(row, spec))
                .collect(),
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Object(_) => values(leaf, spec).into_iter().collect(),
        };
        return Some(Held::Rows(rows));
    }
    values(leaf, spec).map(Held::Values)
}

/// Reads the `nvox` configuration.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
pub(super) async fn read(router: &RouterCtx) -> Result<Configuration> {
    let nodes = rc_nodes::read(router, &[("nvox", json!({}))]).await?;
    let [node] = nodes.as_slice() else {
        return Err(DomainError::InvalidResponse);
    };
    Configuration::decode(router.client.log_id(), node.as_ref())
}
