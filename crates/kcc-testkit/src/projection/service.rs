//! `show rc service` in the shape of a 5.1.10 router.

use serde_json::{Map, Value};

use super::matching;

/// Projects each configured `service <name>` line as `<name>: true`; a service that is not
/// configured is absent.
pub(super) fn project(command_lines: &[Vec<String>]) -> Value {
    Value::Object(
        matching(command_lines, &["service"])
            .filter_map(|words| words.first())
            .map(|name| (name.clone(), Value::Bool(true)))
            .collect::<Map<_, _>>(),
    )
}
