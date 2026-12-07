//! A booking that names a transfer code: the router consumes the code and keeps the booked
//! name only, so the simulator stores the line without it.

/// `ndns book-name <name> <domain>` for a booking line whose fifth word is a transfer code
/// (hexadecimal; the access modes are words with other letters), else `None`.
pub(super) fn consume_transfer_code(line: &str) -> Option<String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        ["ndns", "book-name", name, domain, code]
            if !code.trim_matches('"').is_empty()
                && code
                    .trim_matches('"')
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit()) =>
        {
            Some(format!("ndns book-name {name} {domain}"))
        }
        _ => None,
    }
}
