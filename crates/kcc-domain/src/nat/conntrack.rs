//! The connection tracking tables: `show ipv6 conntrack` and `show ip conntrack`.
//!
//! Captured on KN-1811 5.1.10 for IPv6: the answer is `{"ipv6": "<text>"}`, one line per
//! tracked connection, `<PROTOCOL> <number> ` then the original direction's `src= dst= sport=
//! dport= packets= bytes=`, the reply direction's same six, a `[ASSURED]` or `[UNREPLIED]`
//! flag and the router's own marks (`app=`, `grp=`, `ifl=`, ...); an `ICMPv6` line carries
//! `type= code= id=` where the others carry ports, and IPv6 addresses are in brackets.
//!
//! ASSUMED, not captured: the IPv4 table. `show ip conntrack` is not in the catalog and no
//! run read it, so it is read as the same text under the member `ip`, in the same line
//! format with plain addresses; any other answer is refused as unreadable.
//!
//! The router sends the whole table at once, so the page is cut here (as for the NAT
//! sessions); a line kcc cannot read is counted, never shown and never dropped silently.

use alloc::collections::BTreeMap;
use core::result::Result as CoreResult;

use kcc_rci::{DecodeDetail, DecodeProblem, JsonKind};
use serde::Serialize;
use serde_json::Value;

use super::model::{NatPage, NatSession};
use crate::{Result, RouterCtx, read_show_with};

/// Maximum number of connections of one page: the NAT sessions' page size.
pub const PAGE_SIZE: usize = super::read::PAGE_SIZE;

/// The longest line kcc reads, in bytes; a longer one counts as unreadable.
const MAX_LINE_BYTES: usize = 2_048;

/// Which table is read.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Family {
    /// `show ip conntrack` (assumed shape).
    Ipv4,
    /// `show ipv6 conntrack`.
    Ipv6,
}

impl Family {
    /// The stable word of the table in URLs, commands and tool operations.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }

    /// The table a stable word names.
    #[inline]
    #[must_use]
    pub fn from_name(word: &str) -> Option<Self> {
        [Self::Ipv4, Self::Ipv6]
            .into_iter()
            .find(|family| family.name() == word)
    }

    /// The segments of the show resource.
    const fn segments(self) -> [&'static str; 3] {
        match self {
            Self::Ipv4 => ["show", "ip", "conntrack"],
            Self::Ipv6 => ["show", "ipv6", "conntrack"],
        }
    }
}

/// One direction of a tracked connection.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Tuple {
    /// Source address.
    pub source: Option<String>,
    /// Destination address.
    pub destination: Option<String>,
    /// Source port (none for ICMP).
    pub source_port: Option<u16>,
    /// Destination port (none for ICMP).
    pub destination_port: Option<u16>,
    /// Packets seen in this direction.
    pub packets: Option<u64>,
    /// Bytes seen in this direction.
    pub bytes: Option<u64>,
}

/// One tracked connection.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Connection {
    /// The protocol as the router names it (`TCP`, `UDP`, `ICMPv6`).
    pub protocol: String,
    /// The direction that opened the connection.
    pub original: Tuple,
    /// The direction of the answers.
    pub reply: Tuple,
    /// The router's flag (`ASSURED`, `UNREPLIED`), when it prints one.
    pub state: Option<String>,
    /// The application the router recognised, when it did.
    pub application: Option<String>,
    /// The interface of the connection's local side (`ifl`).
    pub interface: Option<String>,
}

impl Connection {
    /// The connection in the field names of a `show ip nat` row (`src`, `sport`, `src-out`,
    /// `bytes-out`, ...), so the NAT connections view shows it; an IPv6 address is bracketed
    /// so that its port can follow.
    fn to_session(&self) -> NatSession {
        let mut fields = BTreeMap::new();
        let mut put = |name: &str, value: Option<Value>| {
            if let Some(found) = value {
                drop(fields.insert(name.to_owned(), found));
            }
        };
        let host = |value: &Option<String>| {
            value.as_ref().map(|text| {
                Value::String(if text.contains(':') {
                    format!("[{text}]")
                } else {
                    text.clone()
                })
            })
        };
        let number = |value: Option<u64>| value.map(Value::from);
        put("protocol", Some(Value::String(self.protocol.clone())));
        put("state", self.state.clone().map(Value::String));
        put("interface", self.interface.clone().map(Value::String));
        for (suffix, tuple) in [("", &self.original), ("-out", &self.reply)] {
            put(&format!("src{suffix}"), host(&tuple.source));
            put(&format!("dst{suffix}"), host(&tuple.destination));
            put(
                &format!("sport{suffix}"),
                number(tuple.source_port.map(u64::from)),
            );
            put(
                &format!("dport{suffix}"),
                number(tuple.destination_port.map(u64::from)),
            );
            put(&format!("packets{suffix}"), number(tuple.packets));
            put(&format!("bytes{suffix}"), number(tuple.bytes));
        }
        NatSession { fields }
    }
}

/// One page of a connection tracking table, cut by kcc from the whole table.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub struct ConntrackPage {
    /// The table.
    pub family: Family,
    /// Zero-based row offset.
    pub offset: usize,
    /// Connections the router listed that kcc read, in all.
    pub total: usize,
    /// Lines the router listed that kcc could not read.
    pub unread: usize,
    /// The rows of the page.
    pub rows: Vec<Connection>,
}

/// The address a value holds, without the brackets of an IPv6 one.
fn address(value: &str) -> Option<String> {
    let bare = value.trim_start_matches('[').trim_end_matches(']');
    (!bare.is_empty()).then(|| bare.to_owned())
}

/// The connection one line of the table describes, or `None` for a line that does not start
/// with a protocol and its number.
fn parse_line(line: &str) -> Option<Connection> {
    if line.len() > MAX_LINE_BYTES {
        return None;
    }
    let mut words = line.split_whitespace();
    let protocol = words.next()?;
    let _number: u16 = words.next()?.parse().ok()?;
    let mut row = Connection {
        protocol: protocol.to_owned(),
        ..Connection::default()
    };
    let mut answering = false;
    for word in words {
        if let Some(flag) = word
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
        {
            row.state = Some(flag.to_owned());
            continue;
        }
        let Some((key, value)) = word.split_once('=') else {
            continue;
        };
        if key == "src" && row.original.source.is_some() {
            answering = true;
        }
        let tuple = if answering {
            &mut row.reply
        } else {
            &mut row.original
        };
        match key {
            "src" => tuple.source = address(value),
            "dst" => tuple.destination = address(value),
            "sport" => tuple.source_port = value.parse().ok(),
            "dport" => tuple.destination_port = value.parse().ok(),
            "packets" => tuple.packets = value.parse().ok(),
            "bytes" => tuple.bytes = value.parse().ok(),
            "app" => row.application = Some(value.to_owned()).filter(|name| !name.is_empty()),
            "ifl" => row.interface = Some(value.to_owned()).filter(|name| !name.is_empty()),
            _ => {}
        }
    }
    Some(row)
}

/// The text of the table: the answer itself or its only member, a string.
///
/// # Errors
///
/// The value-free detail of an answer of another shape.
fn table_text(resource: &str, answer: &Value) -> CoreResult<String, Box<DecodeDetail>> {
    let text = match answer {
        Value::String(text) => Some(text.as_str()),
        Value::Object(members) if members.len() == 1 => {
            members.values().next().and_then(Value::as_str)
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            None
        }
    };
    text.map(str::to_owned).ok_or_else(|| {
        DecodeDetail::new(
            resource,
            "$",
            DecodeProblem::Mismatch {
                found: JsonKind::of(Some(answer)),
                expected: "a text table".to_owned(),
            },
        )
    })
}

/// Reads the page of the `family` table that starts at row `offset`, at most [`PAGE_SIZE`]
/// rows; an offset past the last row gives an empty page.
///
/// # Errors
///
/// Returns [`crate::DomainError::Rci`] when the request fails (a router without the table
/// answers an error), and [`crate::DomainError::UnreadableAnswer`] when the answer is not a
/// text table.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn read_page(router: &RouterCtx, family: Family, offset: usize) -> Result<ConntrackPage> {
    let text = read_show_with(&router.client, &family.segments(), table_text).await?;
    let lines = text.lines().filter(|line| !line.trim().is_empty());
    let mut listed = 0_usize;
    let mut parsed = Vec::new();
    for line in lines {
        listed = listed.saturating_add(1);
        parsed.extend(parse_line(line));
    }
    Ok(ConntrackPage {
        family,
        offset,
        total: parsed.len(),
        unread: listed.saturating_sub(parsed.len()),
        rows: parsed.into_iter().skip(offset).take(PAGE_SIZE).collect(),
    })
}

impl ConntrackPage {
    /// The page as a page of NAT sessions, which the connections view of the Web shows.
    #[inline]
    #[must_use]
    pub fn sessions(&self) -> NatPage {
        NatPage {
            offset: self.offset,
            rows: self.rows.iter().map(Connection::to_session).collect(),
            total: self.total,
        }
    }
}
