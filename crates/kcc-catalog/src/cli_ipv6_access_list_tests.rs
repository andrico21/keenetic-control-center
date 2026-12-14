//! The IPv6 access-list lines the router's command tree lists as one alternative of whole
//! lines: each renders its request, and the `no` forms the owner approved for removals are
//! known.

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test contracts"
)]
#[expect(clippy::panic_in_result_fn, reason = "assertions report test failures")]
mod tests {
    use core::error::Error;

    use serde_json::json;

    use crate::{Catalog, HttpMethod, ValidationIssue};

    /// The KN-1811 catalog of the 5.1 line.
    fn catalog_5_1() -> Result<Catalog, Box<dyn Error>> {
        Ok(Catalog::for_firmware_and_model(
            "5.1.0".parse()?,
            Some("KN-1811"),
        )?)
    }

    /// A rule line renders its request on 5.1: an address, a host, a prefix and a port range
    /// are the request's members, and `any` and the protocol keyword are not.
    #[test]
    fn a_rule_line_renders_the_request_of_its_arguments() -> Result<(), Box<dyn Error>> {
        let catalog = catalog_5_1()?;
        for (path, body, words) in [
            (
                "ipv6 access-list permit",
                json!({}),
                "ipv6 access-list Acl permit tcp any any",
            ),
            (
                "ipv6 access-list permit",
                json!({"source": "2001:db8::/32", "destination": "2001:db8::1", "destination-port": 80_i64}),
                "ipv6 access-list Acl permit tcp 2001:db8::/32 host 2001:db8::1 port eq 80",
            ),
            (
                "ipv6 access-list deny",
                json!({"destination": "2001:db8::/48", "destination-port": 80_i64, "destination-end-port": 90_i64}),
                "ipv6 access-list Acl deny udp any 2001:db8::/48 port range 80 90",
            ),
            (
                "ipv6 access-list permit",
                json!({"source": "2001:db8::1"}),
                "ipv6 access-list Acl permit icmp host 2001:db8::1 any",
            ),
            (
                "ipv6 access-list permit",
                json!({}),
                "ipv6 access-list Acl permit sctp any any",
            ),
        ] {
            let request = catalog
                .validate(path, HttpMethod::Post, &body)
                .map_err(|issues| format!("{path}: {issues:?}"))?;
            let line: Vec<&str> = words.split_whitespace().collect();
            assert!(request.renders_cli(&line), "{words}");
        }
        Ok(())
    }

    /// A line that is not the request's rendering is refused: a different address, an extra
    /// word and a port the body does not carry.
    #[test]
    fn a_line_that_is_not_the_request_is_not_rendered() -> Result<(), Box<dyn Error>> {
        let catalog = catalog_5_1()?;
        let request = catalog
            .validate(
                "ipv6 access-list permit",
                HttpMethod::Post,
                &json!({"destination": "2001:db8::1"}),
            )
            .map_err(|issues| format!("{issues:?}"))?;
        for words in [
            "ipv6 access-list Acl permit tcp any host 2001:db8::2",
            "ipv6 access-list Acl permit tcp any any",
            "ipv6 access-list Acl permit tcp any host 2001:db8::1 port eq 80",
            "ipv6 access-list Acl permit tcp any host 2001:db8::1 extra",
        ] {
            let line: Vec<&str> = words.split_whitespace().collect();
            assert!(!request.renders_cli(&line), "{words}");
        }
        Ok(())
    }

    /// The `no` forms of a rule and of a binding are known, and the router's other
    /// router-only IPv6 commands still refuse `no`.
    #[test]
    fn the_removal_forms_of_rules_and_bindings_are_known() -> Result<(), Box<dyn Error>> {
        let catalog = catalog_5_1()?;
        for (path, body) in [
            ("ipv6 access-list permit", json!({"no": true})),
            ("ipv6 access-list deny", json!({"no": true})),
            (
                "interface ipv6 access-group",
                json!({"acl": "Acl", "direction": "in", "no": true}),
            ),
        ] {
            assert!(
                catalog.validate(path, HttpMethod::Post, &body).is_ok(),
                "{path}"
            );
        }
        assert!(matches!(
            catalog
                .validate(
                    "ipv6 access-list rule",
                    HttpMethod::Post,
                    &json!({"index": 1_i64, "no": true})
                )
                .err()
                .as_deref(),
            Some([ValidationIssue::NoPrefixUnsupported])
        ));
        Ok(())
    }
}
