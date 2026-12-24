//! Telephony over MCP, the gates and the reads: a role without `Write` is `forbidden`, the DECT PIN
//! and the history clear need their confirmations, the reads are bounded, and a refused line of an
//! added SIP line leaves none.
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
    use std::process;

    use kcc_app::permissions::{Permission, Role};
    use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
    use kcc_testkit::{FaultInjection, leak::contains_secret};
    use serde_json::{Value, json};

    use crate::{
        helpers::{faulted, lab, running, write},
        lab::{Reply, TestResult, admin},
    };

    /// A role without `Write` is `forbidden` for every `nvox` write, and nothing reaches the router.
    #[tokio::test]
    async fn a_reader_cannot_change_anything() -> TestResult {
        let reader = Role::new(
            "reader".to_owned(),
            [Permission::Read],
            vec!["*".to_owned()],
        );
        let lab = lab(reader, &["nvox sip line-1 login user-1"], true).await?;
        let before = lab.requests("lab-1")?;

        for (op, arguments) in [
            (
                "option",
                json!({"option": "sip-common.udp-port", "values": ["5061"]}),
            ),
            (
                "line_add",
                json!({"item": "line-9", "login": "u", "domain": "d.example.invalid", "secret": "pw-reader"}),
            ),
            ("line_remove", json!({"item": "line-1"})),
            ("history_clear", json!({})),
            (
                "filter_add",
                json!({"option": "blacklist", "item": "line-1", "values": ["+1"]}),
            ),
            (
                "filter_edit",
                json!({"option": "blacklist", "item": "line-1", "values": ["+1", "+2"]}),
            ),
            (
                "filter_remove",
                json!({"option": "blacklist", "item": "line-1", "values": ["+1"]}),
            ),
        ] {
            let reply = write(&lab, op, arguments, true).await?;
            assert_eq!(reply.error(), Some("forbidden"), "{op}: {reply:?}");
        }

        assert_eq!(lab.requests("lab-1")?, before, "nothing reached the router");
        lab.stop().await
    }

    /// The DECT PIN is a management change and needs `confirm`; clearing the call history is
    /// destructive and needs the server's switch and `confirm`.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn the_pin_and_the_history_clear_need_their_confirmations() -> TestResult {
        let lab = lab(admin(), &[], true).await?;
        let pin = json!({"option": "dect-base.pin", "secret": "0000"});

        let unconfirmed = write(&lab, "option", pin.clone(), false).await?;
        let confirmed = write(&lab, "option", pin, true).await?;
        let kept = write(&lab, "history_clear", json!({}), false).await?;
        let cleared = write(&lab, "history_clear", json!({}), true).await?;

        assert_eq!(
            unconfirmed.error(),
            Some("confirm_required"),
            "{unconfirmed:?}"
        );
        assert_eq!(
            confirmed.value()?.get("applied"),
            Some(&json!(true)),
            "{confirmed:?}"
        );
        assert_eq!(kept.error(), Some("confirm_required"), "{kept:?}");
        assert_eq!(
            cleared.value()?.get("applied"),
            Some(&json!(true)),
            "{cleared:?}"
        );
        lab.stop().await?;

        let closed = self::lab(admin(), &[], false).await?;
        let refused = write(&closed, "history_clear", json!({}), true).await?;
        assert!(refused.error().is_some(), "{refused:?}");
        closed.stop().await
    }

    /// The reads: the configuration with a credential only as set, the options this router offers
    /// with what each takes, and one bounded page of the call history.
    #[tokio::test]
    async fn the_reads_report_options_and_one_bounded_page() -> TestResult {
        let lab = lab(
            admin(),
            &[
                "nvox sip line-1 login user-1",
                "nvox sip line-1 password planted-secret",
            ],
            true,
        )
        .await?;
        let read = async |op: &str, extra: Value| -> TestResult<Reply> {
            let mut arguments = json!({"host": "lab-1", "op": op});
            if let (Some(base), Value::Object(more)) = (arguments.as_object_mut(), extra) {
                base.extend(more);
            }
            lab.call("kcc_nvox_read", arguments, false).await
        };

        let configuration = read("configuration", json!({})).await?;
        let options = read("options", json!({"fields": ["option", "can_set"]})).await?;
        let calls = read("calls", json!({"limit": 500_u32})).await?;
        let wrong = read("chart", json!({})).await?;

        assert!(!contains_secret(
            &format!("{configuration:?}"),
            "planted-secret"
        ));
        assert_eq!(options.value()?.get("truncated"), None, "{options:?}");
        let listed = options
            .value()?
            .pointer("/value")
            .and_then(Value::as_array)
            .ok_or("a list")?;
        assert!(
            listed
                .iter()
                .any(|row| row.get("option") == Some(&json!("sip.login"))
                    && row.get("can_set") == Some(&json!(true)))
        );
        assert!(listed.iter().any(
            |row| row.get("option") == Some(&json!("dect-base.encryption"))
                && row.get("can_set") == Some(&json!(false))
        ));
        let rows = calls
            .value()?
            .pointer("/value/rows")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        assert_eq!(rows, 100, "{calls:?}");
        assert_eq!(wrong.error(), Some("invalid_arguments"), "{wrong:?}");
        lab.stop().await
    }

    /// A refused line of an added SIP line leaves none: the reply keeps the code of the refusal,
    /// says the line was created and removed again, and the router lists no line of it.
    #[tokio::test]
    async fn a_refused_line_of_an_added_sip_line_leaves_none_and_the_reply_says_so() -> TestResult {
        let said = tr_named(Locale::En, keys::DOMAINS_NVOX_LINE_REMOVED, "line-9");
        let faults = FaultInjection::default().fail_parse_matching(" login ", 1);
        let lab = faulted(admin(), &[], (true, faults)).await?;
        let password = format!("pw-{}-refused", process::id());

        let reply = write(
            &lab,
            "line_add",
            json!({"item": "line-9", "login": "user-9", "domain": "sip-9.example.invalid", "secret": password}),
            false,
        )
        .await?;

        assert_eq!(reply.error(), Some("router_rejected"), "{reply:?}");
        let failure = reply.failure().ok_or("a failure")?;
        assert_eq!(
            failure.get("message").and_then(Value::as_str),
            Some(said.as_str()),
            "{failure}"
        );
        assert_eq!(running(&lab, "nvox sip")?, Vec::<String>::new());
        lab.stop().await
    }
}
