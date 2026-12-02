//! A list member that a router may also answer as one object.
//!
//! A 5.1.10 router answers a list of one entry as that entry alone in some places (a
//! bridge's `inherit` in `show rc interface`), and as a list of one in others. The
//! [`one_or_many`] reader takes both; anything else is refused with fixed words, so a
//! router value never reaches the error.

use core::{fmt, marker::PhantomData};

use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Unexpected, Visitor, value::MapAccessDeserializer},
};

/// Words of the rejection.
const EXPECTED: &str = "an object or a list of objects";

/// Reads a list of `T`, or one `T` given as an object, as a list.
///
/// Use it as `#[serde(default, deserialize_with = "lenient::lists::one_or_many")]`, so an
/// absent member is an empty list. Entries keep their decode paths: `$.x[1].field` for a
/// list, `$.x.field` for a single object.
///
/// # Errors
///
/// Returns a value-free `invalid_type` for a scalar or `null`, and the entry's own error
/// for an entry that does not decode.
#[inline]
pub fn one_or_many<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    deserializer.deserialize_any(OneOrMany(PhantomData))
}

/// The visitor of [`one_or_many`].
struct OneOrMany<T>(PhantomData<T>);

/// The value-free rejection of a scalar of the kind `found`.
fn scalar<E>(found: &'static str) -> E
where
    E: Error,
{
    E::invalid_type(Unexpected::Other(found), &EXPECTED)
}

impl<'de, T> Visitor<'de> for OneOrMany<T>
where
    T: Deserialize<'de>,
{
    type Value = Vec<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(EXPECTED)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut rows = Vec::new();
        while let Some(row) = seq.next_element()? {
            rows.push(row);
        }
        Ok(rows)
    }

    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        T::deserialize(MapAccessDeserializer::new(map)).map(|row| vec![row])
    }

    fn visit_bool<E>(self, _flag: bool) -> Result<Self::Value, E>
    where
        E: Error,
    {
        Err(scalar("a boolean"))
    }

    fn visit_i64<E>(self, _number: i64) -> Result<Self::Value, E>
    where
        E: Error,
    {
        Err(scalar("a number"))
    }

    fn visit_u64<E>(self, _number: u64) -> Result<Self::Value, E>
    where
        E: Error,
    {
        Err(scalar("a number"))
    }

    fn visit_f64<E>(self, _number: f64) -> Result<Self::Value, E>
    where
        E: Error,
    {
        Err(scalar("a number"))
    }

    fn visit_str<E>(self, _text: &str) -> Result<Self::Value, E>
    where
        E: Error,
    {
        Err(scalar("a string"))
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use kcc_rci::{DecodeProblem, decode_value};
    use serde::Deserialize;
    use serde_json::json;

    use super::one_or_many;

    /// A list member read through [`one_or_many`].
    #[derive(Debug, Deserialize, PartialEq)]
    struct Holder {
        #[serde(default, deserialize_with = "one_or_many")]
        rows: Vec<Row>,
    }

    /// One entry.
    #[derive(Debug, Deserialize, PartialEq)]
    struct Row {
        name: String,
    }

    fn rows(names: &[&str]) -> Holder {
        Holder {
            rows: names
                .iter()
                .map(|name| Row {
                    name: (*name).to_owned(),
                })
                .collect(),
        }
    }

    /// Todo 32: one object, a list and an absent member all read as lists.
    #[test]
    fn one_object_a_list_and_nothing_read_as_lists() {
        let read = |value| decode_value::<Holder>("lists test", &value).ok();
        assert_eq!(read(json!({"rows": {"name": "a"}})), Some(rows(&["a"])));
        assert_eq!(
            read(json!({"rows": [{"name": "a"}, {"name": "b"}]})),
            Some(rows(&["a", "b"]))
        );
        assert_eq!(read(json!({"rows": []})), Some(rows(&[])));
        assert_eq!(read(json!({})), Some(rows(&[])));
    }

    /// Todo 32: any other shape fails with its path and fixed words, never the value.
    #[test]
    fn other_shapes_fail_with_their_path_and_no_value() {
        let planted = "planted-row-9";
        for (value, path) in [
            (json!({"rows": planted}), "$.rows"),
            (json!({"rows": 9_u8}), "$.rows"),
            (json!({"rows": true}), "$.rows"),
            (json!({"rows": null}), "$.rows"),
            (json!({"rows": [{"name": "a"}, planted]}), "$.rows[1]"),
            (json!({"rows": {"other": planted}}), "$.rows"),
        ] {
            let detail = decode_value::<Holder>("lists test", &value).err();
            assert!(detail.is_some(), "{value} must be refused");
            let Some(found) = detail else {
                continue;
            };
            assert_eq!(found.path, path, "{value}");
            assert!(!format!("{found} {found:?}").contains(planted), "{value}");
            if let DecodeProblem::Mismatch { expected, found: _ } = &found.problem
                && found.path == "$.rows"
            {
                assert_eq!(expected, "an object or a list of objects");
            }
        }
    }
}
