//! `[observability] reveal_secrets_in_logs` is kcc's own key in the kit's table: off unless
//! the operator sets it, and the kit's keys keep working next to it (todo 48).

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the setting's contract"
)]
mod tests {
    use core::error::Error;

    use kcc_app::settings::{Config, ConfigError};

    /// The switch is off for the default configuration, for a file that leaves it out and for
    /// one that says `false`, and on only for `true`.
    #[test]
    fn the_switch_is_off_unless_the_operator_sets_it() -> Result<(), Box<dyn Error>> {
        assert!(
            !Config::default().observability.reveal_secrets_in_logs,
            "off by default"
        );
        for (text, expected) in [
            ("", false),
            ("[observability]\n", false),
            ("[observability]\nreveal_secrets_in_logs = false\n", false),
            ("[observability]\nreveal_secrets_in_logs = true\n", true),
        ] {
            let config = Config::from_toml_str(text)?;
            assert_eq!(
                config.observability.reveal_secrets_in_logs, expected,
                "{text:?}"
            );
        }
        Ok(())
    }

    /// Only a boolean is accepted.
    #[test]
    fn only_a_boolean_turns_the_switch_on() {
        for text in [
            "[observability]\nreveal_secrets_in_logs = \"true\"\n",
            "[observability]\nreveal_secrets_in_logs = 1\n",
        ] {
            assert!(Config::from_toml_str(text).is_err(), "{text:?}");
        }
    }

    /// The kit's keys still parse next to it, and an unknown key is rejected with a list of
    /// the keys the table accepts, the kit's and kcc's.
    #[test]
    fn the_kit_keys_work_next_to_it_and_an_unknown_key_names_both() -> Result<(), Box<dyn Error>> {
        let config = Config::from_toml_str(
            "[observability]\nlog_level = \"debug\"\nlog_format = \"json\"\nreveal_secrets_in_logs = true\n",
        )?;
        assert_eq!(config.observability.kit.log_level, "debug", "log_level");
        assert_eq!(config.observability.kit.log_format, "json", "log_format");
        assert!(config.observability.reveal_secrets_in_logs, "the switch");

        let message = Config::from_toml_str("[observability]\nlog_levell = \"debug\"\n")
            .err()
            .ok_or("an unknown key was accepted")?
            .to_string();
        for key in ["log_levell", "log_level", "reveal_secrets_in_logs"] {
            assert!(message.contains(key), "{key} is not named: {message}");
        }
        Ok(())
    }

    /// The kit's request audit file is refused: its lines would not pass kcc's log writer.
    #[test]
    fn the_kits_request_audit_file_is_refused() -> Result<(), Box<dyn Error>> {
        let config = Config::from_toml_str("[observability]\naudit_log_path = \"audit.log\"\n")?;
        let Err(ConfigError::Invalid { field, reason: _ }) = config.validate() else {
            return Err("the audit file was accepted".into());
        };
        assert_eq!(field, "observability.audit_log_path", "the field is named");
        Ok(())
    }
}
