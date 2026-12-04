//! The member names the log masker acts on.
//!
//! A name is read as it was written: the comparison ignores case, and the secret names of
//! [`is_secret_name`] are extended here with spellings only a log line has.

use crate::mask::is_secret_name;

/// Members whose value is typed by the client of an MCP request.
///
/// They are a tool call's `arguments` and `input_responses`, a completion request's
/// `argument`, and the free-form `meta` of any request.
const ARGUMENT_SCOPES: [&str; 5] = ["arguments", "argument", "input_responses", "meta", "_meta"];

/// Members that carry or repeat text the client typed, outside the scopes above.
///
/// They are the word of a line being completed, which kcc's answer repeats (`partial`), and
/// the opaque state a client sends back (`request_state`). Hidden wherever they appear.
const ECHOED_MEMBERS: [&str; 2] = ["partial", "request_state"];

/// Members a client types into a request of the MCP library: the resource a read names, the
/// reference of a completion and the reason of a cancellation.
///
/// Other code of kcc writes fields of these names too (a failure's `reason`), so they are
/// hidden where the library writes them: in `Debug` text, and in the lines of its own targets.
const TYPED_MEMBERS: [&str; 3] = ["uri", "ref", "reason"];

/// Parts of a name that make it a secret in a log line, besides those of [`is_secret_name`]:
/// the spellings without a separator, and the names of credentials and HTTP headers.
const SECRET_PARTS: [&str; 8] = [
    "apikey",
    "privatekey",
    "pwd",
    "authorization",
    "cookie",
    "bearer",
    "credential",
    "jwt",
];

/// The parts of the names of HTTP headers, whose value runs to the end of the line.
const HEADER_PARTS: [&str; 2] = ["authorization", "cookie"];

/// Whether `name` holds `part`, whatever the case.
fn holds(name: &str, part: &str) -> bool {
    name.as_bytes()
        .windows(part.len())
        .any(|window| window.eq_ignore_ascii_case(part.as_bytes()))
}

/// Whether `name` is one of `names`, whatever the case.
fn is_one_of(name: &str, names: &[&str]) -> bool {
    names.iter().any(|known| name.eq_ignore_ascii_case(known))
}

/// Whether the value of `name` is typed by the client of an MCP request.
pub(crate) fn is_scope(name: &str) -> bool {
    is_one_of(name, &ARGUMENT_SCOPES)
}

/// Whether `name` carries or repeats text the client typed, wherever it appears.
pub(crate) fn is_echoed(name: &str) -> bool {
    is_one_of(name, &ECHOED_MEMBERS)
}

/// Whether `name` is a member the MCP library fills with what the client typed.
pub(crate) fn is_typed(name: &str) -> bool {
    is_one_of(name, &TYPED_MEMBERS)
}

/// Whether the value of `name` is a secret.
pub(crate) fn is_secret(name: &str) -> bool {
    is_secret_name(name) || SECRET_PARTS.iter().any(|part| holds(name, part))
}

/// Whether `name` is an HTTP header that carries a credential.
pub(crate) fn is_header(name: &str) -> bool {
    HEADER_PARTS.iter().any(|part| holds(name, part))
}
