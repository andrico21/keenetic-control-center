//! The options of the telephony node: where each lives in the configuration, the words of the
//! line that sets it and what each of its arguments may hold.
//!
//! An option is one catalog command below `nvox`. The table of the options (the module `specs`)
//! names the command's path words and its arguments; every value is bounded here, in the domain,
//! so the Web, the CLI and MCP refuse the same inputs before any request is built.

use kcc_catalog::Catalog;
use serde_json::{Value, json};

use super::{
    arg::Arg,
    scope::{Group, Scope},
    specs,
};

/// One option of the telephony node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Spec {
    /// Where the option lives.
    pub scope: Scope,
    /// The command's words after the scope's.
    pub words: &'static [&'static str],
    /// The arguments of its line, in order; none for a switch.
    pub args: &'static [Arg],
    /// The heading it is shown under.
    pub group: Group,
    /// Whether the router keeps a row per value (a codec, a dial rule): a set adds a row and a
    /// reset takes every row of the option away.
    pub many: bool,
}

impl Spec {
    /// An option of `scope` with the command words `words` and the arguments `args`.
    pub(super) const fn new(
        scope: Scope,
        words: &'static [&'static str],
        args: &'static [Arg],
        group: Group,
    ) -> Self {
        Self {
            scope,
            words,
            args,
            group,
            many: false,
        }
    }

    /// The same option, with a row per value.
    pub(super) const fn rows(mut self) -> Self {
        self.many = true;
        self
    }

    /// The key of the option on every surface: the scope's word and the command's words.
    #[inline]
    #[must_use]
    pub fn key(&self) -> String {
        format!("{}.{}", self.scope.slug(), self.words.join("."))
    }

    /// The option's name inside its scope: the command's words.
    #[inline]
    #[must_use]
    pub fn name(&self) -> String {
        self.words.join(" ")
    }

    /// The catalog path of the option's command.
    #[inline]
    #[must_use]
    pub fn path(&self) -> String {
        self.scope
            .path()
            .iter()
            .chain(self.words)
            .copied()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Whether the option is a switch: a line with no argument.
    #[inline]
    #[must_use]
    pub const fn is_switch(&self) -> bool {
        self.args.is_empty()
    }

    /// Whether the option carries a credential.
    #[inline]
    #[must_use]
    pub fn is_secret(&self) -> bool {
        self.args
            .iter()
            .any(|arg| matches!(arg, Arg::Secret { name: _ }))
    }

    /// Whether the router's catalog has the option's command.
    #[inline]
    #[must_use]
    pub fn offered(&self, catalog: &Catalog) -> bool {
        catalog.lookup(&self.path()).is_some()
    }

    /// Whether the option can be changed: the catalog has its command, and a switch has a `no`
    /// form too (a switch that could be switched on and never off is not offered).
    #[inline]
    #[must_use]
    pub fn can_set(&self, catalog: &Catalog) -> bool {
        catalog
            .lookup(&self.path())
            .is_some_and(|command| !self.is_switch() || command.prefix_no)
    }

    /// Whether the option can be returned to its default: the catalog has a `no` form of it.
    #[inline]
    #[must_use]
    pub fn can_reset(&self, catalog: &Catalog) -> bool {
        catalog
            .lookup(&self.path())
            .is_some_and(|command| command.prefix_no)
    }

    /// The keywords the catalog lists for the option's keyword argument; none for any other
    /// option.
    #[inline]
    #[must_use]
    pub fn choices(&self, catalog: &Catalog) -> Vec<String> {
        let Some(command) = catalog.lookup(&self.path()) else {
            return Vec::new();
        };
        self.args
            .iter()
            .find_map(|arg| match arg {
                Arg::Word { name } => command.arguments.get(*name),
                Arg::Number {
                    name: _,
                    min: _,
                    max: _,
                }
                | Arg::Token { name: _, max: _ }
                | Arg::Text { name: _, max: _ }
                | Arg::Secret { name: _ }
                | Arg::Literal(_) => None,
            })
            .map_or_else(Vec::new, |argument| argument.values.clone())
    }

    /// The option as a client needs to set it: its key (as the member `option`: a member named
    /// `key` is masked as a secret in every MCP answer), where it lives, what each argument takes
    /// and whether this router lets it be set and returned to its default.
    #[inline]
    #[must_use]
    pub fn view(&self, catalog: &Catalog) -> Value {
        let arguments: Vec<Value> = self
            .args
            .iter()
            .map(|arg| match arg {
                Arg::Number { name, min, max } => {
                    json!({"name": name, "kind": "number", "min": min, "max": max})
                }
                Arg::Token { name, max } => {
                    json!({"name": name, "kind": "word", "max_bytes": max})
                }
                Arg::Text { name, max } => json!({"name": name, "kind": "text", "max_bytes": max}),
                Arg::Word { name } => {
                    json!({"name": name, "kind": "keyword", "values": self.choices(catalog)})
                }
                Arg::Secret { name } => json!({"name": name, "kind": "secret"}),
                Arg::Literal(word) => json!({"literal": word}),
            })
            .collect();
        json!({
            "option": self.key(),
            "scope": self.scope.slug(),
            "group": self.group.slug(),
            "arguments": arguments,
            "rows": self.many,
            "can_set": self.can_set(catalog),
            "can_reset": self.can_reset(catalog),
        })
    }

    /// The arguments that take a value: every one but the fixed words.
    #[inline]
    pub fn values(&self) -> impl Iterator<Item = &'static Arg> {
        self.args
            .iter()
            .filter(|arg| !matches!(arg, Arg::Literal(_)))
    }
}

/// Every option, the phone station's first.
#[inline]
pub fn all() -> impl Iterator<Item = &'static Spec> {
    specs::all()
}

/// The option with the key `key`.
#[inline]
#[must_use]
pub fn find(key: &str) -> Option<&'static Spec> {
    specs::all().find(|spec| spec.key() == key)
}
