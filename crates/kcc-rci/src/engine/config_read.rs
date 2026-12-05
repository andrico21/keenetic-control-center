//! A configuration read (`show rc`, `show sc`) asked as the root item the router answers.
//!
//! Both are RCI-layer nodes, not REST resources: the router answers them to a root `POST`
//! whose body nests the requested subtree, which is the form kcc's own typed reads send.

use serde::Serialize;
use serde_json::{Map, Value};

use crate::{RciError, RciPath};

/// Whether the first two segments of a path name a configuration read.
fn names_read(first: &str, verb: &str) -> bool {
    first == "show" && matches!(verb, "rc" | "sc")
}

/// Whether `path` is below `show rc` or `show sc`.
pub(super) fn is_read(path: &RciPath) -> bool {
    let mut segments = path.segments();
    segments
        .next()
        .zip(segments.next())
        .is_some_and(|(first, verb)| names_read(first, verb))
}

/// The root item of a read of `path` with `query` (a selector object, or nothing), or `None`
/// when `path` is not below `show rc` or `show sc`.
///
/// # Errors
///
/// Returns [`RciError::Validation`] when the query is not an object.
pub(super) fn root_item<T>(path: &RciPath, query: &T) -> Result<Option<Value>, RciError>
where
    T: Serialize + ?Sized,
{
    let segments = path.segments().collect::<Vec<_>>();
    let [first, verb, below @ ..] = segments.as_slice() else {
        return Ok(None);
    };
    if !names_read(first, verb) {
        return Ok(None);
    }
    let mut tree = match serde_json::to_value(query).map_err(|_error| RciError::Validation)? {
        Value::Null => Value::Object(Map::new()),
        selector @ Value::Object(_) => selector,
        Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            return Err(RciError::Validation);
        }
    };
    for word in below.iter().rev() {
        tree = Value::Object(Map::from_iter([((*word).to_owned(), tree)]));
    }
    Ok(Some(Value::Object(Map::from_iter([(
        (*first).to_owned(),
        Value::Object(Map::from_iter([((*verb).to_owned(), tree)])),
    )]))))
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test assertions report a broken request shape"
)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A configuration read nests its subtree under the verb, and any other path is left alone.
    #[test]
    fn a_configuration_read_becomes_a_root_item() -> Result<(), RciError> {
        let path =
            |words: &[&str]| RciPath::from_segments(words).map_err(|_error| RciError::Validation);
        assert_eq!(
            root_item(&path(&["show", "sc", "ip", "http"])?, &())?,
            Some(json!({"show": {"sc": {"ip": {"http": {}}}}}))
        );
        assert_eq!(
            root_item(
                &path(&["show", "rc", "interface"])?,
                &json!({"name": "host-1"})
            )?,
            Some(json!({"show": {"rc": {"interface": {"name": "host-1"}}}}))
        );
        assert_eq!(root_item(&path(&["show", "version"])?, &())?, None);
        assert_eq!(root_item(&path(&["ip", "http"])?, &())?, None);
        assert!(matches!(
            root_item(&path(&["show", "rc", "ip"])?, &json!([1_u8])),
            Err(RciError::Validation)
        ));
        Ok(())
    }
}
