//! Ethernet port link settings: speed, duplex, flow control and link aggregation.
//!
//! Evidence (run-9 capture of a KN-1811 on 5.1.10): `show interface` rows of `type` `Port`
//! carry `speed` and `duplex` while the link is up and a `link-group` object `{supported,
//! enabled, group-id, master}` on the ports that can be aggregated. Catalog: `interface
//! <port> speed <10|100|1000|auto>`, `duplex <full|half|auto>`, `flowcontrol on` and
//! `switchport link-group`, each with a `no` form that returns the port to the router's
//! default. A link setting renegotiates the link, so it can cut a client off, kcc included.
//! The router does not say which port carries kcc's connection (its bridges list VLAN
//! interfaces, not ports, and a port reaches its bridge only through the VLAN it carries), so
//! every link change is a management change whatever the topology reads: it needs
//! confirmation and runs under the fail-safe timer.
//! The `show interface ethernet capabilities` read was refused by the router in the capture
//! and nothing documents its answer, so the catalog's keyword sets are the bounds.

use kcc_app::{permissions::Permission, workflow::CliChangeRequest};
use kcc_catalog::Risk;
use kcc_rci::ObjectName;
use serde::Serialize;
use serde_json::{Value, json};

use self::lines::{longer, others};
use super::read_interfaces;
use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    system::setting::{self, checked, invalid, without, words},
};

mod lines;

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

/// Finds the Ethernet port `name` that can take a `kind` of setting and returns the name its
/// row carries.
///
/// The row is found in the router's whole interface list by the `id` it carries, or its key:
/// a real router keys its port rows by number and holds the name in `id`. Either spelling
/// names the same port, so the line, the read-back and the neighbours all use the row's `id`.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the interface is not an Ethernet port, or for
/// aggregation when the router does not mark the port as able to join a group,
/// [`DomainError::ItemAmbiguous`] when more than one row carries the name as its key or its
/// `id` (an inconsistent answer: nothing says which port is meant), and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
async fn require_port(router: &RouterCtx, name: &ObjectName, kind: Kind) -> Result<ObjectName> {
    let listed = read_interfaces(router).await?;
    let mut named = listed.iter().filter(|(key, row)| {
        key.as_str() == name.as_str() || row.id.as_deref() == Some(name.as_str())
    });
    let (key, interface) = named
        .next()
        .filter(|(_key, row)| row.kind.as_deref() == Some("Port"))
        .ok_or_else(|| invalid("name"))?;
    if named.next().is_some() {
        return Err(DomainError::ItemAmbiguous);
    }
    let supported = interface
        .extra
        .get("link-group")
        .and_then(|group| group.get("supported"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if kind == Kind::Aggregation && !supported {
        return Err(invalid("name"));
    }
    ObjectName::try_from(interface.id.clone().unwrap_or_else(|| key.clone()))
        .map_err(|_error| DomainError::InvalidResponse)
}

/// Plans giving the port `name` the link `setting`, as a management change.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for an interface that is not a port (or cannot join a
/// link group), or when the catalog refuses the line, and the reads' errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
#[inline]
pub async fn plan(router: &RouterCtx, name: &ObjectName, setting: Setting) -> Result<ChangeOp> {
    let port = require_port(router, name, setting.kind()).await?;
    let lines = setting::running_lines(router).await?;
    let line = format!("interface {port} {}", setting.tail().join(" "));
    let mut operation = setting::plan(router, &line, Permission::Write)?;
    operation.risk = operation.risk.max(Risk::Management);
    let mut planned = checked(operation, &others(&lines, port.as_str()))?;
    // A line that extends the written one (`flowcontrol on send` beside `flowcontrol on`) is a
    // different state that the prefix check of the written line already satisfies: it must be
    // gone, as the router keeps one line per setting. A router that kept both fails the check.
    planned.verify.extend(
        longer(&lines, port.as_str(), setting)
            .iter()
            .map(|extended| setting::present(extended, false)),
    );
    Ok(planned)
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
    let port = require_port(router, name, kind).await?;
    let lines = setting::running_lines(router).await?;
    let mut own = words(&["interface", port.as_str()]);
    own.extend(words(kind.tail()));
    if !lines.iter().any(|line| line.starts_with(&own)) {
        return Err(DomainError::ItemAbsent);
    }
    let line = format!("no {}", own.join(" "));
    let mut operation = setting::plan(router, &line, Permission::Write)?;
    operation.risk = operation.risk.max(Risk::Management);
    Ok(without(operation, &own, &others(&lines, port.as_str())))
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
