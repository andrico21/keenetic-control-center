//! The defects these checks found on a real KN-1811 on 5.1.10 that are fixed elsewhere.
//!
//! A problem matching a signature here does not fail the main checks; the ignored test of
//! that defect fails while any problem still matches it. When the fix lands, its test is
//! run without `--ignored` and its entry leaves this list.

/// `(signature, defect)`: a problem containing the signature is that defect.
pub(crate) const KNOWN: &[(&str, &str)] = &[
    (
        "inherit: found object, expected a sequence",
        "show rc interface: a bridge's inherit member is an object, read as a sequence",
    ),
    (
        ".inherit problem=mismatch",
        "show rc interface: a bridge's inherit member is an object, read as a sequence",
    ),
    (
        "vpn_clients.wireguard_peers",
        "WireGuard peers are not shown",
    ),
    (
        "Nat/forwards: ",
        "port forwards: the rows decode with no command words (5.1.10 gives named members)",
    ),
];

/// The known defect `problem` is, if any.
pub(crate) fn defect(problem: &str) -> Option<&'static str> {
    KNOWN
        .iter()
        .find(|(signature, _)| problem.contains(signature))
        .map(|(_, defect)| *defect)
}

/// `problems` without the known defects, after logging how many each known defect had.
pub(crate) fn unknown(problems: Vec<String>) -> Vec<String> {
    let (known, other): (Vec<String>, Vec<String>) = problems
        .into_iter()
        .partition(|problem| defect(problem).is_some());
    for (_, name) in KNOWN {
        let found = hits(&known, name).len();
        tracing::warn!(hits = found, defect = name, "known defect");
    }
    other
}

/// The problems of `problems` that are the known defect `name`.
pub(crate) fn hits(problems: &[String], name: &str) -> Vec<String> {
    problems
        .iter()
        .filter(|problem| defect(problem) == Some(name))
        .cloned()
        .collect()
}

/// The name of the known defect whose first signature contains `part`.
pub(crate) fn named(part: &str) -> &'static str {
    KNOWN
        .iter()
        .find(|(signature, _)| signature.contains(part))
        .map_or("", |(_, name)| name)
}
