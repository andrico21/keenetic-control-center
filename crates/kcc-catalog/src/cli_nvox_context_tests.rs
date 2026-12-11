//! The manual's `nvox` sub-contexts (`nvox-sip`, `nvox-fxs`, `nvox-phone`, `nvox-sip-common`)
//! place their leaves under the context line, like the other families' contexts.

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

    use crate::{Catalog, RawAuthorization};

    /// Todo 46 (nvox): the leaf of a line, the context it hangs on and the request body it
    /// renders, on every firmware line that documents the family.
    #[test]
    fn nvox_context_leaves_validate_and_render_their_line() -> Result<(), Box<dyn Error>> {
        for firmware in ["4.3.0", "5.0.0", "5.1.0"] {
            let catalog = Catalog::for_firmware_and_model(firmware.parse()?, Some("KN-1811"))?;
            for (line, path, value) in [
                (
                    "nvox sip line-1 login acct-1",
                    "nvox sip login",
                    json!({"login": "acct-1"}),
                ),
                ("nvox sip line-1 disable", "nvox sip disable", json!({})),
                (
                    "no nvox sip line-1 disable",
                    "nvox sip disable",
                    json!({"no": true}),
                ),
                (
                    "nvox sip-common udp-port 5060",
                    "nvox sip-common udp-port",
                    json!({"port": 5060_i64}),
                ),
                (
                    "nvox fxs init-timer 5",
                    "nvox fxs init-timer",
                    json!({"timer": 5_i64}),
                ),
                (
                    "nvox phone offhook-timer 5",
                    "nvox phone offhook-timer",
                    json!({"timer": 5_i64}),
                ),
            ] {
                let request = catalog
                    .validate_cli(line, RawAuthorization::default())
                    .map_err(|issues| format!("{firmware} {line}: {issues:?}"))?;
                assert_eq!(request.path, path, "{firmware} {line}");
                assert_eq!(*request.value(), value, "{firmware} {line}");
                let words = line.split_whitespace().collect::<Vec<_>>();
                assert!(request.renders_cli(&words), "{firmware} {line}");
            }
        }
        Ok(())
    }

    /// The `no` line of a command under the root context (the manual opens it with `(nvox)`) is a
    /// whole line, not a line behind a second `nvox`.
    #[test]
    fn nvox_root_context_negative_lines_are_whole_lines() -> Result<(), Box<dyn Error>> {
        for firmware in ["4.3.0", "5.1.0"] {
            let catalog = Catalog::for_firmware_and_model(firmware.parse()?, Some("KN-1811"))?;
            for (line, path) in [
                ("no nvox call-history length", "nvox call-history length"),
                ("no nvox parallel accept", "nvox parallel accept"),
                (
                    "no nvox phonebook last-name-first",
                    "nvox phonebook last-name-first",
                ),
                ("no nvox postdial key", "nvox postdial key"),
                ("no nvox sip line-1", "nvox sip"),
            ] {
                let request = catalog
                    .validate_cli(line, RawAuthorization::default())
                    .map_err(|issues| format!("{firmware} {line}: {issues:?}"))?;
                assert_eq!(request.path, path, "{firmware} {line}");
                assert_eq!(
                    request.value().get("no"),
                    Some(&json!(true)),
                    "{firmware} {line}"
                );
                let words = line.split_whitespace().collect::<Vec<_>>();
                assert!(request.renders_cli(&words), "{firmware} {line}");
            }
        }
        Ok(())
    }

    /// A leaf keeps its own arguments: a missing or surplus word, and a context that is not
    /// the leaf's, are refused.
    #[test]
    fn nvox_context_leaves_refuse_the_wrong_words() -> Result<(), Box<dyn Error>> {
        let catalog = Catalog::for_firmware_and_model("5.1.0".parse()?, Some("KN-1811"))?;
        for line in [
            "nvox sip line-1 login",
            "nvox sip line-1 login one two",
            "nvox sip login acct-1",
            "nvox sip-common line-1 udp-port 5060",
            "nvox sip-common udp-port abc",
            "nvox fxs init-timer",
        ] {
            assert!(
                catalog
                    .validate_cli(line, RawAuthorization::default())
                    .is_err(),
                "accepted: {line}"
            );
        }
        Ok(())
    }
}
