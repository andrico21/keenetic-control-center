//! Which endpoint an ndw4 challenge may name: a path on the router's own origin.

/// Whether `endpoint` is a path on the router's own origin.
///
/// It holds printable ASCII only, one leading slash, no backslash, fragment, query, encoded slash
/// or backslash, and no dot segment written plainly or percent-encoded. The URL it forms must keep
/// exactly this path, so no parser normalisation can move the request.
pub(crate) fn stays_on_origin(origin: &str, endpoint: &str) -> bool {
    endpoint.bytes().all(|byte| byte.is_ascii_graphic())
        && endpoint.starts_with('/')
        && !endpoint.starts_with("//")
        && !endpoint.contains(['\\', '#', '?'])
        && !endpoint.split('/').any(|segment| {
            matches!(
                segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
                "." | ".."
            )
        })
        && !endpoint.to_ascii_lowercase().contains("%2f")
        && !endpoint.to_ascii_lowercase().contains("%5c")
        && reqwest::Url::parse(&format!("{origin}{endpoint}"))
            .is_ok_and(|url| url.path() == endpoint)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use super::stays_on_origin;

    /// Bytes a header can hardly carry (CR, LF, NUL) or a parser silently drops are refused.
    #[test]
    fn endpoints_with_control_or_non_ascii_bytes_are_refused() {
        for endpoint in [
            "/a/.\r./b",
            "/a/.\n./b",
            "/a/.\t./b",
            "/a\0b",
            "/a b",
            "/\u{ff0e}",
            "/\u{e9}",
        ] {
            assert!(
                !stays_on_origin("http://192.0.2.1", endpoint),
                "{endpoint:?}"
            );
        }
        assert!(stays_on_origin("http://192.0.2.1:8080", "/auth/x-1_2"));
    }
}
