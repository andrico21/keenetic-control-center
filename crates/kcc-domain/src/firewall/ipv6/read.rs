//! The IPv6 access lists and bindings of the running configuration.

use serde_json::{Value, json};

use super::model::Rule;
use crate::{
    Result, RouterCtx,
    firewall::{
        lists::{AccessList, Binding, Firewall},
        model::Direction,
    },
    system::setting::{Lines, running_lines},
};

/// The IPv6 access lists, in configuration order, and the lists applied to interfaces.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct Listing {
    /// The lists.
    lists: Vec<AccessList>,
    /// The bindings, in configuration order.
    bindings: Vec<Binding>,
}

impl Listing {
    /// The listing of the configuration `lines`.
    pub(crate) fn from_lines(lines: &Lines) -> Self {
        let bindings = lines
            .iter()
            .filter_map(|words| match words.as_slice() {
                [interface, name, ipv6, group, list, way]
                    if interface == "interface" && ipv6 == "ipv6" && group == "access-group" =>
                {
                    let direction = match way.as_str() {
                        "in" => Direction::In,
                        "out" => Direction::Out,
                        _ => return None,
                    };
                    Some(Binding::new(name.clone(), list.clone(), direction))
                }
                _ => None,
            })
            .collect();
        Self {
            lists: Firewall::from_lines(lines).ipv6().to_vec(),
            bindings,
        }
    }

    /// The lists, in configuration order.
    #[inline]
    #[must_use]
    pub fn lists(&self) -> &[AccessList] {
        &self.lists
    }

    /// The lists applied to interfaces, in configuration order.
    #[inline]
    #[must_use]
    pub fn bindings(&self) -> &[Binding] {
        &self.bindings
    }

    /// The list named `name`, spelled exactly.
    #[inline]
    #[must_use]
    pub fn list(&self, name: &str) -> Option<&AccessList> {
        self.lists.iter().find(|list| list.name() == name)
    }

    /// The listing as one JSON value: each list with its rules in order (position, the
    /// words as stored, whether the rule is disabled) and the bindings.
    #[inline]
    #[must_use]
    pub fn to_value(&self) -> Value {
        let lists: Vec<Value> = self
            .lists
            .iter()
            .map(|list| {
                let rules: Vec<Value> = list
                    .entries()
                    .iter()
                    .map(|entry| {
                        json!({
                            "position": entry.position(),
                            "rule": entry.rule().words().join(" "),
                            "modelled": Rule::from_words(entry.rule().words()).is_some(),
                            "disabled": entry.disabled(),
                            "description": entry.description(),
                        })
                    })
                    .collect();
                json!({"name": list.name(), "rules": rules})
            })
            .collect();
        let bindings: Vec<Value> = self
            .bindings
            .iter()
            .map(|binding| {
                json!({
                    "interface": binding.interface(),
                    "list": binding.list(),
                    "direction": binding.direction().name(),
                })
            })
            .collect();
        json!({"lists": lists, "bindings": bindings})
    }
}

/// Reads the IPv6 access lists and bindings from the running configuration.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single download; cancellation changes nothing on the router.
#[inline]
pub async fn listing(router: &RouterCtx) -> Result<Listing> {
    Ok(Listing::from_lines(&running_lines(router).await?))
}
