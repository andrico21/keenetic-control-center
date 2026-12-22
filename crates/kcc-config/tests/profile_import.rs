//! The address a connection is imported from can carry an access token, so the configuration
//! masker hides it wherever the line stands.

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code fails by panicking and is not rendered API documentation"
)]
mod tests {
    use kcc_config::mask::{redact_text, redacted_copy};

    /// A marker built at run time, so that no secret-shaped literal is in the source.
    fn marker(kind: &str) -> String {
        format!("planted-{kind}-{}", kind.len())
    }

    /// The import line of `kind` with `marker` in the query of its URL, flat and nested.
    fn texts(kind: &str, marker: &str) -> Vec<String> {
        let url = format!("https://profiles.example.test/p?token={marker}");
        vec![
            format!("interface {kind}1 {kind} import {url}\n"),
            format!("interface {kind}1\n    {kind} import {url}\n!\n"),
            format!(
                "interface {kind}1\n    description visible\n    {kind} import {url}\n    up\n!\n"
            ),
        ]
    }

    /// `redact_text` and `redacted_copy` hide the URL of an OpenVPN and of a WireGuard import,
    /// flat or as a line nested under its interface, and keep the neighbour lines.
    #[test]
    fn the_url_of_a_profile_import_is_hidden_in_configuration_text() {
        for kind in ["openvpn", "wireguard"] {
            let marker = marker(kind);
            for text in texts(kind, &marker) {
                let masked = redact_text(&text);
                assert!(!masked.contains(&marker), "{kind}: {masked}");
                assert!(masked.contains("import"), "{kind}: {masked}");
                let copied = redacted_copy(&text);
                assert!(
                    copied.as_ref().is_ok_and(|copy| !copy.contains(&marker)),
                    "{kind}: {copied:?}"
                );
            }
        }
    }

    /// The `no` form of an import and a line that is not an import are left as they are.
    #[test]
    fn a_neighbour_of_the_import_line_is_not_hidden() {
        let text = "interface Wireguard1\n    description visible\n    no wireguard import\n!\n";
        assert_eq!(redact_text(text), text);
    }
}
