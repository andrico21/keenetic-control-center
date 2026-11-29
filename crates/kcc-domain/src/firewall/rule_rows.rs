//! Access-list rules as KN-1811 on 5.1.10 lists them in `show rc access-list`.
//!
//! The answer is one flat list of rows. A rule is a row with an `action`, its list's name
//! as `acl`, its own fields as text (`dst-port-operator` is `eq` or `range`, ports are
//! decimal text) and its properties `disable` and `description` (and, assumed, the same
//! spelling `schedule`). The row's `index` is an opaque router id, not the number the CLI
//! takes: the CLI's `rule <index>` is the rule's position counted from 0 (CLI manual
//! 3.3.4), so a rule's position is the number of its list's rule rows before it. A row
//! with only `acl` and `auto-delete` closes its list and is no rule.
//!
//! Every member a row may carry is named. Any other member, a row that is neither a rule
//! nor its list's `auto-delete`, and a rule whose words cannot be told refuse the read, so
//! no position shifts and no property goes unread.

use serde::{Deserialize, de::IgnoredAny};
use serde_json::Value;

use super::rule_list::{ListedRule, listed};
use crate::{DomainError, Result, decode, lenient};

/// One row of `show rc access-list`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Row {
    /// The list's name.
    #[serde(deserialize_with = "lenient::text")]
    acl: String,
    /// The router's own id of the rule; kcc does not address rules by it.
    #[serde(default, rename = "index")]
    _index: IgnoredAny,
    /// `permit` or `deny`.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    action: Option<String>,
    /// The protocol.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    protocol: Option<String>,
    /// The source address.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    source: Option<String>,
    /// The source mask.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    source_mask: Option<String>,
    /// The source port operator.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    src_port_operator: Option<String>,
    /// The source port, or the start of its range.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    source_port: Option<String>,
    /// The end of the source port range.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    source_end_port: Option<String>,
    /// The destination address.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    destination: Option<String>,
    /// The destination mask.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    destination_mask: Option<String>,
    /// The destination port operator.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    dst_port_operator: Option<String>,
    /// The destination port, or the start of its range.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    destination_port: Option<String>,
    /// The end of the destination port range.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    destination_end_port: Option<String>,
    /// The rule's description.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    description: Option<String>,
    /// The rule's schedule.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    schedule: Option<String>,
    /// Whether the rule is disabled.
    #[serde(default, deserialize_with = "lenient::opt_boolean")]
    disable: Option<bool>,
    /// Whether the router deletes the list once nothing uses it.
    #[serde(default, deserialize_with = "lenient::opt_boolean")]
    auto_delete: Option<bool>,
}

impl Row {
    /// Whether the row is its list's `auto-delete` and nothing else.
    fn closes_list(&self) -> bool {
        let rule_fields = [
            &self.protocol,
            &self.source,
            &self.source_mask,
            &self.src_port_operator,
            &self.source_port,
            &self.source_end_port,
            &self.destination,
            &self.destination_mask,
            &self.dst_port_operator,
            &self.destination_port,
            &self.destination_end_port,
            &self.description,
            &self.schedule,
        ];
        self.action.is_none()
            && self.disable.is_none()
            && self.auto_delete.is_some()
            && rule_fields.iter().all(|field| field.is_none())
    }

    /// The words the rule is stored as after `access-list <name>`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidResponse`] when a field a rule needs is missing or a
    /// port is not told whole.
    fn words(&self) -> Result<Vec<String>> {
        let field = |value: &Option<String>| value.clone().ok_or(DomainError::InvalidResponse);
        let mut words = vec![
            field(&self.action)?,
            field(&self.protocol)?,
            field(&self.source)?,
            field(&self.source_mask)?,
        ];
        words.extend(port(
            self.src_port_operator.as_deref(),
            self.source_port.as_deref(),
            self.source_end_port.as_deref(),
        )?);
        words.extend([field(&self.destination)?, field(&self.destination_mask)?]);
        words.extend(port(
            self.dst_port_operator.as_deref(),
            self.destination_port.as_deref(),
            self.destination_end_port.as_deref(),
        )?);
        Ok(words)
    }
}

/// The `port ...` words of one rule side from its operator, port and range end.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] for a port without its operator or range end,
/// or an operator or range end without a port.
fn port(operator: Option<&str>, start: Option<&str>, end: Option<&str>) -> Result<Vec<String>> {
    let words: &[&str] = match (operator, start, end) {
        (None, None, None) => &[],
        (Some("range") | None, Some(first), Some(last)) => &["port", "range", first, last],
        (Some(word), Some(value), None) if word != "range" => &["port", word, value],
        (Some(_) | None, Some(_) | None, Some(_) | None) => {
            return Err(DomainError::InvalidResponse);
        }
    };
    Ok(words.iter().map(|word| (*word).to_owned()).collect())
}

/// The rules of the list `list` among the `show rc access-list` `rows` of the router
/// logged as `router`, in order, each at its position counted from 0.
///
/// Only the rows of that list are decoded (and rows without a text `acl`, which could be
/// its own).
///
/// # Errors
///
/// Returns [`DomainError::UnreadableAnswer`] for a row that does not decode (its path names
/// the row's place, never a value) and [`DomainError::InvalidResponse`] for a row that is
/// neither a rule nor the list's `auto-delete`, or a rule whose words cannot be told.
pub(super) fn rules(router: &str, rows: &[Value], list: &str) -> Result<Vec<ListedRule>> {
    let own: Vec<Value> = rows
        .iter()
        .filter(|row| {
            row.get("acl")
                .and_then(Value::as_str)
                .is_none_or(|name| name == list)
        })
        .cloned()
        .collect();
    let decoded: Vec<Row> = decode::value(router, "show rc access-list", &Value::Array(own))?;
    let mut found = Vec::new();
    for row in decoded.iter().filter(|row| row.acl == list) {
        if row.action.is_none() {
            if row.closes_list() {
                continue;
            }
            return Err(DomainError::InvalidResponse);
        }
        let properties = (
            row.disable == Some(true),
            row.schedule.as_deref(),
            row.description.as_deref(),
        );
        found.push(listed(found.len(), row.words()?, properties));
    }
    Ok(found)
}
