//! The shapes of `show ip dhcp bindings`: the `lease` envelope and the `infinity` expiry
//! of a lease that never runs out.

use kcc_rci::{DecodeDetail, decode_value};
use serde::{Deserialize as _, Deserializer, de::Error as _};
use serde_json::Value;

use super::model::Binding;
use crate::lenient;

/// The router's word for a lease without an end.
const NEVER: &str = "infinity";

/// The bindings of a `show ip dhcp bindings` answer: the rows of its `lease` envelope or a
/// bare list; a row that expires `infinity` is [`Binding::expires_never`].
///
/// # Errors
///
/// Returns the value-free detail of the first row that does not decode.
pub(super) fn rows(resource: &str, value: &Value) -> Result<Vec<Binding>, Box<DecodeDetail>> {
    let rows = lenient::unwrap_envelope(value, "lease");
    let mut bindings: Vec<Binding> = decode_value(resource, &rows)?;
    for (binding, row) in bindings
        .iter_mut()
        .zip(rows.as_array().into_iter().flatten())
    {
        binding.expires_never = row.get("expires").and_then(Value::as_str) == Some(NEVER);
    }
    Ok(bindings)
}

/// Accepts the seconds left as [`lenient::opt_number`] does; `infinity` is `None` too.
///
/// # Errors
///
/// Returns the value-free refusal of [`lenient::opt_number`].
pub(super) fn expires<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    if value.as_str() == Some(NEVER) {
        return Ok(None);
    }
    lenient::opt_number(value).map_err(D::Error::custom)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use serde_json::json;

    use super::rows;

    /// Todo 13: the previous bare list still decodes, decimal text included, and an
    /// expiry of another form is refused without its value.
    #[test]
    fn a_bare_list_decodes_and_a_refusal_carries_no_value() {
        let previous = rows(
            "show ip dhcp bindings",
            &json!([{"mac":"02:00:00:00:13:05","expires":60_u64},{"expires":"120"}]),
        )
        .ok()
        .map(|bindings| {
            bindings
                .iter()
                .map(|binding| (binding.expires, binding.expires_never))
                .collect::<Vec<_>>()
        });
        assert_eq!(previous, Some(vec![(Some(60), false), (Some(120), false)]));
        let planted = "planted-expiry-7";
        let refused = rows(
            "show ip dhcp bindings",
            &json!({"lease":[{"expires":planted}]}),
        )
        .err();
        assert_eq!(
            refused.as_ref().map(|detail| detail.path.as_str()),
            Some("$[0].expires")
        );
        let shown = refused.map(|detail| format!("{detail} {detail:?}"));
        assert!(
            shown.is_some_and(|text| !text.contains(planted)),
            "the detail carries no value"
        );
    }
}
