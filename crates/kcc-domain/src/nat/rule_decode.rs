//! Reading a configured NAT row in the forms a router gives it.
//!
//! The members are read leniently (text or number, flag or `yes`), a port must fit 16 bits,
//! and a row with none of the members of a rule is refused. The rejections name only a kind
//! and what was expected, never a router value.

use serde::{
    Deserialize, Deserializer,
    de::{Error as _, Unexpected},
};

use super::model::ConfiguredRule;
use crate::lenient;

/// The members of a row, before the check that the row says something.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Row {
    /// The line as words.
    command: Vec<String>,
    /// The interface.
    #[serde(deserialize_with = "lenient::opt_text")]
    interface: Option<String>,
    /// The protocol keyword.
    #[serde(deserialize_with = "lenient::opt_text")]
    protocol: Option<String>,
    /// The incoming address.
    #[serde(deserialize_with = "lenient::opt_text")]
    address: Option<String>,
    /// The incoming mask.
    #[serde(deserialize_with = "lenient::opt_text")]
    mask: Option<String>,
    /// The first external port.
    #[serde(deserialize_with = "port")]
    port: Option<u16>,
    /// The last external port.
    #[serde(rename = "end-port", deserialize_with = "port")]
    end_port: Option<u16>,
    /// The target address.
    #[serde(rename = "to-address", deserialize_with = "lenient::opt_text")]
    to_address: Option<String>,
    /// The target host.
    #[serde(rename = "to-host", deserialize_with = "lenient::opt_text")]
    to_host: Option<String>,
    /// The target interface.
    #[serde(rename = "to-interface", deserialize_with = "lenient::opt_text")]
    to_interface: Option<String>,
    /// The port on the target.
    #[serde(rename = "to-port", deserialize_with = "port")]
    to_port: Option<u16>,
    /// The note.
    #[serde(deserialize_with = "lenient::opt_text")]
    comment: Option<String>,
    /// Whether the rule is off.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    disable: Option<bool>,
    /// The `ip nat sstp` flag.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    sstp: Option<bool>,
    /// The opaque id of the row.
    #[serde(deserialize_with = "lenient::opt_text")]
    index: Option<String>,
}

/// A port: a number or its decimal text that fits 16 bits.
///
/// # Errors
///
/// Returns a value-free `invalid_type` or `invalid_value`.
fn port<'de, D>(deserializer: D) -> Result<Option<u16>, D::Error>
where
    D: Deserializer<'de>,
{
    lenient::opt_number(deserializer)?
        .map(|number| {
            u16::try_from(number).map_err(|_overflow| {
                D::Error::invalid_value(
                    Unexpected::Other("a number of another form"),
                    &"a port number of 0 to 65535",
                )
            })
        })
        .transpose()
}

impl Row {
    /// Whether the row carries any member a rule or a NAT interface has.
    fn says_something(&self) -> bool {
        !self.command.is_empty()
            || [
                &self.interface,
                &self.protocol,
                &self.address,
                &self.to_address,
                &self.to_host,
                &self.to_interface,
            ]
            .iter()
            .any(|member| member.is_some())
            || self.sstp.is_some()
    }
}

impl<'de> Deserialize<'de> for ConfiguredRule {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let row = Row::deserialize(deserializer)?;
        if !row.says_something() {
            return Err(D::Error::invalid_value(
                Unexpected::Other("a row with no member of a NAT rule"),
                &"a row naming an interface, an address, a target or a flag, or the words of a line",
            ));
        }
        Ok(Self {
            command: row.command,
            interface: row.interface,
            protocol: row.protocol,
            address: row.address,
            mask: row.mask,
            port: row.port,
            end_port: row.end_port,
            to_address: row.to_address,
            to_host: row.to_host,
            to_interface: row.to_interface,
            to_port: row.to_port,
            comment: row.comment,
            disable: row.disable,
            sstp: row.sstp,
            index: row.index,
        })
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use kcc_rci::{DecodeDetail, decode_value};
    use serde_json::{Value, json};

    use super::ConfiguredRule;

    /// The rows decoded as a list, or the detail of the refusal.
    fn decoded(rows: &Value) -> Result<Vec<ConfiguredRule>, Box<DecodeDetail>> {
        decode_value("show rc ip static", rows)
    }

    /// Todo 33: the named members of a 5.1.10 `ip static` row read, in the order of the line.
    #[test]
    fn named_members_give_the_words_of_the_line() {
        let rows = json!([
            {"comment": "text-1", "index": "0", "interface": "ISP", "port": "8080",
             "protocol": "tcp", "to-host": "02:00:00:00:31:01", "to-port": "80"},
            {"comment": "", "index": "1", "interface": "Bridge0", "to-interface": "ISP"},
            {"address": "192.0.2.0", "comment": "", "index": "2", "mask": "255.255.255.0",
             "to-interface": "ISP", "disable": true},
            {"interface": "ISP", "port": 5000_u64, "end-port": "5010", "protocol": "udp",
             "to-address": "192.0.2.5"},
        ]);

        let read = decoded(&rows).ok().unwrap_or_default();

        let words: Vec<Vec<String>> = read.iter().map(ConfiguredRule::words).collect();
        assert_eq!(
            words,
            [
                vec!["tcp", "ISP", "8080", "02:00:00:00:31:01", "80"],
                vec!["Bridge0", "ISP"],
                vec!["192.0.2.0", "255.255.255.0", "ISP"],
                vec!["udp", "ISP", "5000", "through", "5010", "192.0.2.5"],
            ]
            .map(|line| line.into_iter().map(str::to_owned).collect::<Vec<_>>())
        );
        assert_eq!(read.get(2).and_then(|rule| rule.disable), Some(true));
        assert_eq!(read.first().and_then(|rule| rule.port), Some(8080));
        assert_eq!(
            read.first().and_then(|rule| rule.comment.as_deref()),
            Some("text-1")
        );
    }

    /// Todo 33: the older answer that gives the line as `command` words still reads.
    #[test]
    fn the_older_command_form_reads() {
        let rows = json!([{"command": ["tcp", "ISP", "8443", "192.0.2.44", "443"]}]);

        let read = decoded(&rows).ok().unwrap_or_default();

        assert_eq!(
            read.first().map(ConfiguredRule::words),
            Some(
                ["tcp", "ISP", "8443", "192.0.2.44", "443"]
                    .map(str::to_owned)
                    .to_vec()
            )
        );
    }

    /// Todo 33: the `ip nat sstp` flag row is a row of its own, not a blank one.
    #[test]
    fn a_flag_row_is_modelled() {
        let rows = json!([{"interface": "Bridge0"}, {"sstp": true}]);

        let read = decoded(&rows).ok().unwrap_or_default();

        assert_eq!(read.len(), 2);
        assert_eq!(read.get(1).and_then(|rule| rule.sstp), Some(true));
        assert_eq!(
            read.get(1).map(ConfiguredRule::words),
            Some(vec!["sstp".to_owned()])
        );
    }

    /// Todo 33: a row naming nothing a rule has, or a member of another kind, fails the
    /// read, and the failure carries no router value.
    #[test]
    fn an_unknown_shape_fails_without_its_value() {
        let planted = "planted-note-7";
        for rows in [
            json!([{"comment": planted}]),
            json!([{}]),
            json!([planted]),
            json!([{"interface": "ISP", "port": 70_000_u64}]),
            json!([{"interface": "ISP", "port": {"value": planted}}]),
            json!([{"interface": "ISP", "disable": planted}]),
        ] {
            let refused = decoded(&rows).err();
            assert!(
                refused.is_some(),
                "a row of an unknown shape was read: {rows}"
            );
            if let Some(detail) = refused {
                for text in [format!("{detail}"), format!("{detail:?}")] {
                    assert!(!text.contains(planted), "{text}");
                    assert!(!text.contains("70000"), "{text}");
                }
                assert!(detail.path.starts_with("$[0]"), "{detail}");
            }
        }
    }
}
