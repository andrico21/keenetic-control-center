//! Where a JSON value sits in an answer, as far as the anonymizer's map rules care: the
//! fidelity check and the self-check read the same places.

use serde_json::Value;

use crate::{
    anonymize::{names_below, secret_key},
    capture::Request,
};

/// Where a JSON value sits, as far as the anonymizer's map rules care.
#[derive(Clone, Copy)]
pub(in crate::capture) struct Holder<'value> {
    /// The key holding the value, `None` for a root, an array member or a map entry.
    key: Option<&'value str>,
    /// Whether the value, when an object, is a name-keyed map.
    named: bool,
    /// Whether the value is inside a secret, where no map is name-keyed.
    secret: bool,
}

impl<'value> Holder<'value> {
    /// The root of the answer of `request`: the root of `show schedule` (or the object under
    /// its single `schedule` key) is keyed by schedule names, the root of `show mws wlan` by the
    /// ids of the mesh Wi-Fi networks.
    pub(super) fn root(request: &Request, value: &Value) -> Self {
        let wrapped = |object: &serde_json::Map<String, Value>| {
            object.len() == 1
                && object
                    .get("schedule")
                    .is_some_and(|inner| inner.is_object() || inner.is_array())
        };
        let schedule = matches!(request, Request::Show("show/schedule"))
            && value.as_object().is_some_and(|object| !wrapped(object));
        Self {
            key: None,
            named: schedule || request.lists_wlans(),
            secret: false,
        }
    }

    /// Whether the value, when an object, is a name-keyed map.
    pub(in crate::capture) const fn is_name_keyed(self) -> bool {
        self.named
    }

    /// Whether the value is a secret or inside one.
    pub(in crate::capture) const fn is_secret(self) -> bool {
        self.secret
    }

    /// An array member inside a secret or not.
    pub(in crate::capture) const fn element(secret: bool) -> Self {
        Self {
            key: None,
            named: false,
            secret,
        }
    }

    /// The holder of `member`, held under `key` in this value.
    pub(in crate::capture) fn below(self, key: &'value str, member: &Value) -> Self {
        if self.named {
            return Self::element(self.secret);
        }
        let secret = self.secret || secret_key(key);
        Self {
            key: Some(key),
            named: !secret && member.is_object() && names_below(self.key, key),
            secret,
        }
    }
}
