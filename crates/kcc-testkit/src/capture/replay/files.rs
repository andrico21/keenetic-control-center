//! Reading replay items from files, and merging configuration trees.

use std::{fs, path::Path};

use serde_json::Value;

use super::{Body, ReplayError};

/// The `(ident, code)` of a manifest `skipped` record of a router error status (kcc's
/// `Rci { ident: "..", code: ".." }`); `None` for any other skip.
pub(super) fn refusal(skipped: &str) -> Option<(String, String)> {
    let fields = skipped.strip_prefix("Rci { ident: \"")?;
    let (ident, coded) = fields.split_once("\", code: \"")?;
    let code = coded.strip_suffix("\" }")?;
    Some((ident.to_owned(), code.to_owned()))
}

/// The body of the file `path` for the item `name`: JSON for `.json`, text otherwise.
///
/// # Errors
///
/// I/O errors, or a `.json` file that does not parse.
pub(super) fn read_body(name: &str, path: &Path) -> Result<Body, ReplayError> {
    let text = fs::read_to_string(path)?;
    if path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
    {
        serde_json::from_str(&text)
            .map(Body::Json)
            .map_err(|error| ReplayError::Json(name.to_owned(), error))
    } else {
        Ok(Body::Text(text))
    }
}

/// Deep-merges the object `from` into `into`; `from` wins where both have a non-object.
pub(super) fn merge(into: &mut Value, from: &Value) {
    let (Value::Object(target), Value::Object(source)) = (into, from) else {
        return;
    };
    for (key, value) in source {
        match target.get_mut(key) {
            Some(existing) if existing.is_object() && value.is_object() => merge(existing, value),
            Some(_) | None => drop(target.insert(key.clone(), value.clone())),
        }
    }
}

/// Adds to `into` every member of `from` it lacks, recursively; `into` wins.
pub(super) fn fill(into: &mut Value, from: &Value) {
    let (Value::Object(target), Value::Object(source)) = (into, from) else {
        return;
    };
    for (key, value) in source {
        match target.get_mut(key) {
            Some(existing) => fill(existing, value),
            None => drop(target.insert(key.clone(), value.clone())),
        }
    }
}
