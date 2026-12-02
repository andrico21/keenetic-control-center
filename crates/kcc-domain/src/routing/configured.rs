//! Reading a configured static route in the forms a router gives it.
//!
//! A 5.1.10 router names the members of a row of `show rc ip route`: `network` and `mask`
//! (or `host`), `gateway`, `interface`, `auto`, `reject`, `comment` and `index`; the
//! `show rc ipv6 route` row is read by the catalog's argument names (`prefix`, `interface`,
//! `gateway`). An older answer gives the words of the line as `command`. A row that names no
//! destination is refused with no router value in the error.

use serde::{
    Deserialize, Deserializer,
    de::{Error as DeError, Unexpected},
};

use super::{
    change::restore::{ipv4_route, ipv6_route},
    model::{ConfiguredRoute, Ipv4Route, Ipv6Route},
};
use crate::lenient;

/// The address family a row is read as.
#[derive(Clone, Copy)]
pub(super) enum Family {
    /// `show rc ip route`.
    V4,
    /// `show rc ipv6 route`.
    V6,
}

/// The members of a row, before the check that the row names a destination.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Row {
    /// The line as words.
    command: Vec<String>,
    /// The IPv4 network.
    #[serde(deserialize_with = "lenient::opt_text")]
    network: Option<String>,
    /// The IPv4 mask.
    #[serde(deserialize_with = "lenient::opt_text")]
    mask: Option<String>,
    /// The IPv4 host.
    #[serde(deserialize_with = "lenient::opt_text")]
    host: Option<String>,
    /// The IPv6 prefix.
    #[serde(deserialize_with = "lenient::opt_text")]
    prefix: Option<String>,
    /// The next hop.
    #[serde(deserialize_with = "lenient::opt_text")]
    gateway: Option<String>,
    /// The egress interface.
    #[serde(deserialize_with = "lenient::opt_text")]
    interface: Option<String>,
    /// The metric.
    #[serde(deserialize_with = "lenient::opt_number")]
    metric: Option<u64>,
    /// Whether the route follows its interface.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    auto: Option<bool>,
    /// Whether the route rejects traffic.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    reject: Option<bool>,
    /// The note.
    #[serde(deserialize_with = "lenient::opt_text")]
    comment: Option<String>,
}

/// A row of `show rc ip route`.
pub(super) struct V4(ConfiguredRoute);

/// A row of `show rc ipv6 route`.
pub(super) struct V6(ConfiguredRoute);

impl V4 {
    /// The route of the row.
    pub(super) fn into_route(self) -> ConfiguredRoute {
        self.0
    }
}

impl V6 {
    /// The route of the row.
    pub(super) fn into_route(self) -> ConfiguredRoute {
        self.0
    }
}

impl<'de> Deserialize<'de> for V4 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        read(deserializer, Family::V4).map(Self)
    }
}

impl<'de> Deserialize<'de> for V6 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        read(deserializer, Family::V6).map(Self)
    }
}

/// The refusal of a row no member of which names a destination.
fn no_destination<E>() -> E
where
    E: DeError,
{
    E::invalid_value(
        Unexpected::Other("a row that names no destination"),
        &"a route row naming a network and mask, a host or a prefix, or the words of a line",
    )
}

/// One row of `family`: the named members, or the words of the line.
///
/// # Errors
///
/// Returns a value-free `invalid_type` or `invalid_value`.
fn read<'de, D>(deserializer: D, family: Family) -> Result<ConfiguredRoute, D::Error>
where
    D: Deserializer<'de>,
{
    let row = Row::deserialize(deserializer)?;
    let metric = row
        .metric
        .map(|number| {
            u32::try_from(number).map_err(|_overflow| {
                D::Error::invalid_value(
                    Unexpected::Other("a number of another form"),
                    &"a metric of 0 to 4294967295",
                )
            })
        })
        .transpose()?;
    let (destination, mask) = match (family, &row.network, &row.mask, &row.host, &row.prefix) {
        (Family::V4, Some(network), Some(mask), _, _) => (network.clone(), Some(mask.clone())),
        (Family::V4, None, _, Some(host), _) => (host.clone(), None),
        (Family::V6, _, _, _, Some(prefix)) => (prefix.clone(), None),
        (Family::V4 | Family::V6, _, _, _, _) => return from_words(family, &row, metric),
    };
    Ok(ConfiguredRoute {
        destination,
        mask,
        gateway: row.gateway,
        interface: row.interface,
        metric,
        auto: row.auto.unwrap_or_default(),
        reject: row.reject.unwrap_or_default(),
        comment: row.comment,
    })
}

/// The route of a row that gives the line as `command` words.
///
/// # Errors
///
/// Returns a value-free `invalid_value` when the row has no words or they are not a route.
fn from_words<E>(family: Family, row: &Row, metric: Option<u32>) -> Result<ConfiguredRoute, E>
where
    E: DeError,
{
    let words: Vec<&str> = row.command.iter().map(String::as_str).collect();
    if words.is_empty() {
        return Err(no_destination());
    }
    let (destination, mask, gateway, interface, number) = match family {
        Family::V4 => {
            let Ipv4Route {
                destination,
                mask,
                gateway,
                interface,
                metric: line_metric,
            } = ipv4_route(&words).map_err(|_error| no_destination::<E>())?;
            (destination, mask, gateway, interface, line_metric)
        }
        Family::V6 => {
            let Ipv6Route {
                prefix,
                gateway,
                interface,
            } = ipv6_route(&words).map_err(|_error| no_destination::<E>())?;
            (prefix, None, gateway, interface, None)
        }
    };
    Ok(ConfiguredRoute {
        destination,
        mask,
        gateway: row.gateway.clone().or(gateway),
        interface: row.interface.clone().or(interface),
        metric: metric.or(number),
        auto: row.auto.unwrap_or_default(),
        reject: row.reject.unwrap_or_default(),
        comment: row.comment.clone(),
    })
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

    use super::{V4, V6};
    use crate::routing::model::ConfiguredRoute;

    /// The IPv4 rows decoded, or the detail of the refusal.
    fn v4(rows: &Value) -> Result<Vec<ConfiguredRoute>, Box<DecodeDetail>> {
        let read: Vec<V4> = decode_value("show rc ip route", rows)?;
        Ok(read.into_iter().map(V4::into_route).collect())
    }

    /// The IPv6 rows decoded, or the detail of the refusal.
    fn v6(rows: &Value) -> Result<Vec<ConfiguredRoute>, Box<DecodeDetail>> {
        let read: Vec<V6> = decode_value("show rc ipv6 route", rows)?;
        Ok(read.into_iter().map(V6::into_route).collect())
    }

    /// Todo 33: the named members of 5.1.10 rows read: a network with its mask, a host,
    /// the flags and the note.
    #[test]
    fn named_ipv4_rows_read() {
        let rows = json!([
            {"auto": true, "comment": "route-1", "gateway": "192.0.2.254", "index": "0",
             "interface": "Bridge0", "mask": "255.255.255.0", "network": "203.0.113.0",
             "reject": true},
            {"auto": false, "comment": "", "host": "198.51.100.7", "index": "1",
             "interface": "ISP", "metric": "7", "reject": false},
        ]);

        let read = v4(&rows).ok().unwrap_or_default();

        let network = ConfiguredRoute {
            destination: "203.0.113.0".to_owned(),
            mask: Some("255.255.255.0".to_owned()),
            gateway: Some("192.0.2.254".to_owned()),
            interface: Some("Bridge0".to_owned()),
            metric: None,
            auto: true,
            reject: true,
            comment: Some("route-1".to_owned()),
        };
        let host = ConfiguredRoute {
            destination: "198.51.100.7".to_owned(),
            mask: None,
            gateway: None,
            interface: Some("ISP".to_owned()),
            metric: Some(7),
            auto: false,
            reject: false,
            comment: Some(String::new()),
        };
        assert_eq!(read, [network, host]);
    }

    /// Todo 33: an IPv6 row names its prefix like the catalog does.
    #[test]
    fn named_ipv6_rows_read() {
        let rows = json!([{"gateway": "2001:db8::1", "index": "0", "interface": "ISP",
                           "prefix": "2001:db8:7::/64"}]);

        let read = v6(&rows).ok().unwrap_or_default();

        assert_eq!(read.len(), 1);
        let first = read.first();
        assert_eq!(
            first.map(|route| route.destination.as_str()),
            Some("2001:db8:7::/64")
        );
        assert_eq!(
            first.and_then(|route| route.gateway.as_deref()),
            Some("2001:db8::1")
        );
        assert_eq!(
            first.and_then(|route| route.interface.as_deref()),
            Some("ISP")
        );
    }

    /// Todo 33: the older answer that gives the line as `command` words still reads, for
    /// both families.
    #[test]
    fn the_older_command_form_reads() {
        let old4 =
            json!([{"command": ["198.51.100.0", "255.255.255.0", "192.0.2.254", "ISP", "7"]}]);
        let old6 = json!([{"command": ["2001:db8:7::/64", "ISP", "2001:db8::1"]}]);

        let four = v4(&old4).ok().unwrap_or_default();
        let six = v6(&old6).ok().unwrap_or_default();

        let first = four.first();
        assert_eq!(
            first.map(|route| route.destination.as_str()),
            Some("198.51.100.0")
        );
        assert_eq!(
            first.and_then(|route| route.mask.as_deref()),
            Some("255.255.255.0")
        );
        assert_eq!(
            first.and_then(|route| route.gateway.as_deref()),
            Some("192.0.2.254")
        );
        assert_eq!(
            first.and_then(|route| route.interface.as_deref()),
            Some("ISP")
        );
        assert_eq!(first.and_then(|route| route.metric), Some(7));
        let second = six.first();
        assert_eq!(
            second.and_then(|route| route.gateway.as_deref()),
            Some("2001:db8::1")
        );
        assert_eq!(
            second.and_then(|route| route.interface.as_deref()),
            Some("ISP")
        );
    }

    /// Todo 33: a row naming no destination, or a member of another kind, fails the read,
    /// and the failure carries no router value.
    #[test]
    fn an_unknown_shape_fails_without_its_value() {
        let planted = "planted-note-7";
        for rows in [
            json!([{"comment": planted, "interface": "ISP"}]),
            json!([{"network": "203.0.113.0", "interface": "ISP"}]),
            json!([{}]),
            json!([planted]),
            json!([{"host": "198.51.100.7", "metric": {"value": planted}}]),
            json!([{"host": "198.51.100.7", "metric": 5_000_000_000_u64}]),
            json!([{"host": "198.51.100.7", "auto": planted}]),
        ] {
            let refused = v4(&rows).err();
            assert!(
                refused.is_some(),
                "a row of an unknown shape was read: {rows}"
            );
            if let Some(detail) = refused {
                for text in [format!("{detail}"), format!("{detail:?}")] {
                    assert!(!text.contains(planted), "{text}");
                    assert!(!text.contains("5000000000"), "{text}");
                }
                assert!(detail.path.starts_with("$[0]"), "{detail}");
            }
        }
        assert!(v6(&json!([{"interface": "ISP"}])).is_err(), "no prefix");
    }
}
