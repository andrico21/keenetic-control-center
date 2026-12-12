//! Telephony over MCP, the writes: `kcc_nvox_write` sets and returns options, adds and removes a SIP
//! line, and a credential never leaves the tool.
extern crate alloc;

#[path = "nvox_tools/helpers.rs"]
mod helpers;
#[expect(
    dead_code,
    reason = "the shared MCP session support; this suite needs part of it"
)]
#[path = "support/lab.rs"]
mod lab;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the MCP tool contract"
)]
mod tests {
    use std::{fs, process};

    use kcc_app::audit::AUDIT_FILE_NAME;
    use kcc_testkit::{RequestRecord, leak::contains_secret};
    use serde_json::json;

    use crate::{
        helpers::{lab, running, write},
        lab::{TestResult, admin},
    };

    /// An option is set, a switch switched on and off, and an option returned to its default.
    ///
    /// Each reads back as the line it sent, and a hostile word, an unlisted item and an unknown option
    /// are refused before anything is sent.
    #[tokio::test]
    async fn an_option_is_set_switched_and_reset() -> TestResult {
        let lab = lab(admin(), &["nvox sip line-1 login user-1"], true).await?;
        let password = format!("pw-{}-opt", process::id());

        let port = write(
            &lab,
            "option",
            json!({"option": "sip-common.udp-port", "values": ["5061"]}),
            false,
        )
        .await?;
        let on = write(
            &lab,
            "option",
            json!({"option": "sip.disable", "item": "line-1"}),
            false,
        )
        .await?;
        let off = write(
            &lab,
            "option",
            json!({"option": "sip.disable", "item": "line-1", "reset": true}),
            false,
        )
        .await?;
        let before = lab.router("lab-1")?.request_log().len();
        let refusals = [
            (
                "option",
                json!({"option": "sip.login", "item": "line-1", "values": ["a; reboot"]}),
                "validation_failed",
            ),
            (
                "option",
                json!({"option": "sip.login", "item": "line-9", "values": ["x"]}),
                "validation_failed",
            ),
            (
                "option",
                json!({"option": "sip.nothing", "item": "line-1"}),
                "validation_failed",
            ),
            (
                "option",
                json!({"option": "sip-common.udp-port", "values": ["5062"], "reset": true}),
                "invalid_arguments",
            ),
            (
                "line_add",
                json!({"item": "line-8", "login": "u", "domain": "d.example.invalid", "secret": password, "reset": true}),
                "invalid_arguments",
            ),
            (
                "line_remove",
                json!({"item": "line-1", "reset": true}),
                "invalid_arguments",
            ),
        ];
        let mut refused = Vec::new();
        for (op, body, code) in refusals {
            refused.push((write(&lab, op, body, false).await?, code));
        }

        for reply in [&port, &on, &off] {
            assert_eq!(
                reply.value()?.get("applied"),
                Some(&json!(true)),
                "{reply:?}"
            );
        }
        assert_eq!(
            running(&lab, "nvox sip-common")?,
            ["nvox sip-common udp-port 5061"]
        );
        assert_eq!(
            running(&lab, "nvox sip line-1 disable")?,
            Vec::<String>::new()
        );
        for (reply, code) in &refused {
            assert_eq!(reply.error(), Some(*code), "{reply:?}");
        }
        let sent: Vec<String> = lab
            .router("lab-1")?
            .request_log()
            .iter()
            .skip(before)
            .flat_map(RequestRecord::commands)
            .map(|line| line.unwrap_or("<secret-bearing line>").to_owned())
            .collect();
        assert_eq!(sent, Vec::<String>::new(), "no refused change sent a line");
        assert_eq!(
            running(&lab, "nvox sip line-1 login")?,
            ["nvox sip line-1 login user-1"]
        );
        lab.stop().await
    }

    /// A SIP line is added with its password and removed again; the password reaches the router
    /// and nothing else: not the reply, the audit log or the router's request log.
    #[tokio::test]
    async fn a_sip_line_is_added_and_removed_and_its_password_goes_nowhere_else() -> TestResult {
        let lab = lab(admin(), &[], true).await?;
        let password = format!("pw-{}-mcp", process::id());

        let added = write(
            &lab,
            "line_add",
            json!({"item": "line-9", "login": "user-9", "domain": "sip-9.example.invalid", "secret": password, "enabled": true}),
            false,
        )
        .await?;
        let lines = running(&lab, "nvox")?;
        let removed = write(&lab, "line_remove", json!({"item": "line-9"}), false).await?;

        assert_eq!(
            added.value()?.get("applied"),
            Some(&json!(true)),
            "{added:?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| line == "nvox sip line-9 login user-9"),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with("nvox sip line-9 password ns3")),
            "{lines:?}"
        );
        assert_eq!(
            removed.value()?.get("applied"),
            Some(&json!(true)),
            "{removed:?}"
        );
        assert_eq!(running(&lab, "nvox sip")?, Vec::<String>::new());
        let audit = fs::read_to_string(lab.state_dir().join(AUDIT_FILE_NAME))?;
        for sink in [
            format!("{added:?}"),
            format!("{removed:?}"),
            audit,
            format!("{:?}", lab.router("lab-1")?.request_log()),
            lab.router("lab-1")?.running_config_text(),
        ] {
            assert!(!contains_secret(&sink, &password));
        }
        lab.stop().await
    }

    /// A line added without the `enabled` choice stays disabled: the running configuration keeps
    /// its `disable` line.
    #[tokio::test]
    async fn a_line_added_without_the_enabled_choice_stays_disabled() -> TestResult {
        let lab = lab(admin(), &[], true).await?;
        let password = format!("pw-{}-off", process::id());

        let added = write(
            &lab,
            "line_add",
            json!({"item": "line-9", "login": "user-9", "domain": "sip-9.example.invalid", "secret": password}),
            false,
        )
        .await?;

        assert_eq!(
            added.value()?.get("applied"),
            Some(&json!(true)),
            "{added:?}"
        );
        let held = running(&lab, "nvox sip line-9")?;
        assert!(
            held.iter().any(|line| line == "nvox sip line-9 disable"),
            "{held:?}"
        );
        lab.stop().await
    }
}
