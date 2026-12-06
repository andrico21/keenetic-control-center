//! Ethernet port link settings: speed, duplex, flow control and link aggregation.
//!
//! Evidence (run-9 capture of a KN-1811 on 5.1.10): `show interface` rows of `type` `Port`
//! carry `speed` and `duplex` while the link is up and a `link-group` object `{supported,
//! enabled, group-id, master}` on the ports that can be aggregated. Catalog: `interface
//! <port> speed <10|100|1000|auto>`, `duplex <full|half|auto>`, `flowcontrol on` and
//! `switchport link-group`, each with a `no` form that returns the port to the router's
//! default. A link setting renegotiates the link, so it can cut a client off, kcc included:
//! it is classified like the security level (management when the port carries kcc's own
//! connection or the router cannot tell) and the caller runs it under the fail-safe timer.
//! The `show interface ethernet capabilities` read was refused by the router in the capture
//! and nothing documents its answer, so the catalog's keyword sets are the bounds.

use kcc_app::{permissions::Permission, workflow::CliChangeRequest};
use kcc_rci::ObjectName;
use serde::Serialize;
use serde_json::{Value, json};

use super::{ManagementVerdict, read_interfaces};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    system::setting::{self, Lines, checked, invalid, without, words},
};

/// A port speed the catalog documents.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum Speed {
    /// 10 Mbit/s.
    Mbit10,
    /// 100 Mbit/s.
    Mbit100,
    /// 1 Gbit/s.
    Mbit1000,
    /// Negotiated.
    Auto,
}

impl Speed {
    /// Every speed, in the order a picker lists them.
    pub const ALL: [Self; 4] = [Self::Auto, Self::Mbit10, Self::Mbit100, Self::Mbit1000];

    /// The router's word for the speed.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Mbit10 => "10",
            Self::Mbit100 => "100",
            Self::Mbit1000 => "1000",
            Self::Auto => "auto",
        }
    }

    /// The speed the router's `word` names.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|speed| speed.word() == word)
    }
}

/// A port duplex mode the catalog documents.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum Duplex {
    /// Full duplex.
    Full,
    /// Half duplex.
    Half,
    /// Negotiated.
    Auto,
}

impl Duplex {
    /// Every mode, in the order a picker lists them.
    pub const ALL: [Self; 3] = [Self::Auto, Self::Full, Self::Half];

    /// The router's word for the mode.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Half => "half",
            Self::Auto => "auto",
        }
    }

    /// The mode the router's `word` names.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.word() == word)
    }
}

/// One link setting of a port.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum Kind {
    /// The link speed.
    Speed,
    /// The duplex mode.
    Duplex,
    /// Flow control.
    FlowControl,
    /// Membership of the link aggregation group.
    Aggregation,
}

impl Kind {
    /// The write operation's name in the interfaces descriptor.
    #[inline]
    #[must_use]
    pub const fn operation(self) -> &'static str {
        match self {
            Self::Speed => "speed",
            Self::Duplex => "duplex",
            Self::FlowControl => "flowcontrol",
            Self::Aggregation => "link_group",
        }
    }

    /// The words of the setting after the interface name.
    const fn tail(self) -> &'static [&'static str] {
        match self {
            Self::Speed => &["speed"],
            Self::Duplex => &["duplex"],
            Self::FlowControl => &["flowcontrol"],
            Self::Aggregation => &["switchport", "link-group"],
        }
    }
}

/// A link setting and its value.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum Setting {
    /// The link speed.
    Speed(Speed),
    /// The duplex mode.
    Duplex(Duplex),
    /// Flow control on.
    FlowControl,
    /// Membership of the link aggregation group.
    Aggregation,
}

impl Setting {
    /// The kind of setting.
    #[inline]
    #[must_use]
    pub const fn kind(self) -> Kind {
        match self {
            Self::Speed(_) => Kind::Speed,
            Self::Duplex(_) => Kind::Duplex,
            Self::FlowControl => Kind::FlowControl,
            Self::Aggregation => Kind::Aggregation,
        }
    }

    /// The words of the setting after the interface name.
    fn tail(self) -> Vec<&'static str> {
        let mut tail = self.kind().tail().to_vec();
        match self {
            Self::Speed(speed) => tail.push(speed.word()),
            Self::Duplex(mode) => tail.push(mode.word()),
            Self::FlowControl => tail.push("on"),
            Self::Aggregation => {}
        }
        tail
    }
}

/// Requires the interface `name` to be an Ethernet port that can take a `kind` of setting.
///
/// The row is found in the router's whole interface list by the `id` it carries, or its key:
/// a real router keys its port rows by number and holds the name in `id`.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the interface is not an Ethernet port, or for
/// aggregation when the router does not mark the port as able to join a group; and the
/// read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
async fn require_port(router: &RouterCtx, name: &ObjectName, kind: Kind) -> Result<()> {
    let listed = read_interfaces(router).await?;
    let interface = listed
        .iter()
        .find(|(key, row)| {
            key.as_str() == name.as_str() || row.id.as_deref() == Some(name.as_str())
        })
        .map(|(_key, row)| row)
        .filter(|row| row.kind.as_deref() == Some("Port"))
        .ok_or_else(|| invalid("name"))?;
    let supported = interface
        .extra
        .get("link-group")
        .and_then(|group| group.get("supported"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if kind == Kind::Aggregation && !supported {
        return Err(invalid("name"));
    }
    Ok(())
}

/// The link lines of every port other than `name`: the neighbours a change must not touch.
fn others(lines: &Lines, name: &str) -> Vec<Vec<String>> {
    lines
        .iter()
        .filter(|line| line.first().is_some_and(|word| word == "interface"))
        .filter(|line| line.get(1).is_some_and(|port| port != name))
        .filter(|line| {
            matches!(
                (
                    line.get(2).map(String::as_str),
                    line.get(3).map(String::as_str)
                ),
                (Some("speed" | "duplex" | "flowcontrol"), _)
                    | (Some("switchport"), Some("link-group"))
            )
        })
        .cloned()
        .collect()
}

/// Plans giving the port `name` the link `setting`, classified by the management verdict.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for an interface that is not a port (or cannot join a
/// link group), or when the catalog refuses the line, and the reads' errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan(router: &RouterCtx, name: &ObjectName, setting: Setting) -> Result<ChangeOp> {
    require_port(router, name, setting.kind()).await?;
    let verdict = super::detect_management(router, name).await?;
    let lines = setting::running_lines(router).await?;
    let line = format!("interface {name} {}", setting.tail().join(" "));
    let mut operation = setting::plan(router, &line, Permission::Write)?;
    operation.risk = operation.risk.max(verdict.risk());
    checked(operation, &others(&lines, name.as_str()))
}

/// Plans returning the port `name`'s `kind` of setting to the router's default (its `no`
/// form), leaving every other port as it is.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the port has no such setting configured
/// (nothing is sent), [`DomainError::Validation`] for an interface that is not a port, and
/// the reads' errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan_reset(router: &RouterCtx, name: &ObjectName, kind: Kind) -> Result<ChangeOp> {
    require_port(router, name, kind).await?;
    let verdict: ManagementVerdict = super::detect_management(router, name).await?;
    let lines = setting::running_lines(router).await?;
    let mut own = words(&["interface", name.as_str()]);
    own.extend(words(kind.tail()));
    if !lines.iter().any(|line| line.starts_with(&own)) {
        return Err(DomainError::ItemAbsent);
    }
    let line = format!("no {}", own.join(" "));
    let mut operation = setting::plan(router, &line, Permission::Write)?;
    operation.risk = operation.risk.max(verdict.risk());
    Ok(without(operation, &own, &others(&lines, name.as_str())))
}

/// The protected request that sends the line of `operation` for the port `name`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the plan holds no command.
#[inline]
pub fn request(name: &ObjectName, operation: &ChangeOp) -> Result<CliChangeRequest> {
    let path = operation
        .requests
        .first()
        .map(|validated| validated.path.clone())
        .ok_or(DomainError::InvalidResponse)?;
    Ok(CliChangeRequest::new(
        operation.commands.clone(),
        operation.verify.clone(),
        operation.permission,
        json!({"operation": path, "interface": name.as_str()}),
    ))
}
