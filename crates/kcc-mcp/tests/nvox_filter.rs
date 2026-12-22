//! The incoming call filter over MCP: `kcc_nvox_write` adds, edits and removes one number of a
//! SIP line's blocked or allowed list, `kcc_nvox_read` op `call_filter` lists the lists, a number
//! is checked in the domain before anything is sent, and none reaches the audit log or a reply of
//! a write.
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
    use std::fs;

    use kcc_app::audit::AUDIT_FILE_NAME;
    use kcc_testkit::RequestRecord;
    use serde_json::{Value, json};

    use crate::{
        helpers::{lab, running, write},
        lab::{TestResult, admin},
    };

    /// A number built at run time: no phone number is a literal of the source.
    fn number(index: u32) -> String {
        format!("+{}", 440_000_000_u32.saturating_add(index))
    }

    /// A number is added, edited and removed, the last removal takes the option, the read lists the
    /// lists on the way, and no number is in the audit log or in a reply of a write.
    #[tokio::test]
    async fn a_number_is_added_edited_and_removed_and_goes_nowhere_else() -> TestResult {
        let lab = lab(
            admin(),
            &[
                "nvox sip line-1 login user-1",
                "nvox sip line-1 enable-blacklist",
                "nvox sip line-1 enable-whitelist-phonebook",
            ],
            true,
        )
        .await?;
        let list = async || -> TestResult<Value> {
            let reply = lab
                .call(
                    "kcc_nvox_read",
                    json!({"host": "lab-1", "op": "call_filter"}),
                    false,
                )
                .await?;
            Ok(reply.value()?.clone())
        };
        let step = async |op: &str, values: Vec<String>| {
            write(
                &lab,
                op,
                json!({"option": "blacklist", "item": "line-1", "values": values}),
                false,
            )
            .await
        };

        let first = step("filter_add", vec![number(1)]).await?;
        let second = step("filter_add", vec![number(2)]).await?;
        let listed = list().await?;
        let edited = step("filter_edit", vec![number(2), number(3)]).await?;
        let third = step("filter_add", vec![number(4)]).await?;
        let middle = step("filter_remove", vec![number(3)]).await?;
        let after_middle = running(&lab, "nvox sip line-1 blacklist")?;
        let at_end = step("filter_remove", vec![number(4)]).await?;
        let after_last = running(&lab, "nvox sip line-1 blacklist")?;
        let sole = step("filter_remove", vec![number(1)]).await?;
        let emptied = list().await?;

        let replies = [&first, &second, &edited, &third, &middle, &at_end, &sole];
        for reply in replies {
            assert_eq!(
                reply.value()?.get("applied"),
                Some(&json!(true)),
                "{reply:?}"
            );
        }
        let numbers = listed
            .pointer("/value/0/blacklist/numbers")
            .cloned()
            .ok_or("the list")?;
        assert_eq!(numbers, json!([number(1), number(2)]), "{listed}");
        let held =
            |entries: &[String]| vec![format!("nvox sip line-1 blacklist {}", entries.join("|"))];
        assert_eq!(
            after_middle
                .iter()
                .map(|line| line.replace('"', ""))
                .collect::<Vec<_>>(),
            held(&[number(1), number(4)])
        );
        assert_eq!(
            after_last
                .iter()
                .map(|line| line.replace('"', ""))
                .collect::<Vec<_>>(),
            held(&[number(1)])
        );
        assert_eq!(
            running(&lab, "nvox sip line-1 blacklist")?,
            Vec::<String>::new()
        );
        assert_eq!(
            [
                "/value/0/blacklist/enabled",
                "/value/0/whitelist/enabled",
                "/value/0/whitelist_phonebook",
            ]
            .map(|at| listed.pointer(at).cloned()),
            [Some(json!(true)), Some(json!(false)), Some(json!(true))],
            "{listed}"
        );
        assert_eq!(
            emptied.pointer("/value/0/blacklist/numbers"),
            Some(&json!([])),
            "{emptied}"
        );
        let audit = fs::read_to_string(lab.state_dir().join(AUDIT_FILE_NAME))?;
        for sink in [audit, format!("{replies:?}")] {
            for index in 1..=4 {
                assert!(!sink.contains(&number(index)), "a number is in a sink");
            }
        }
        lab.stop().await
    }

    /// A hostile number, an unlisted line, an unknown list and a wrong count of numbers are refused
    /// before a request is sent.
    #[tokio::test]
    async fn a_refused_number_sends_nothing() -> TestResult {
        let lab = lab(admin(), &["nvox sip line-1 login user-1"], true).await?;
        let before = lab.router("lab-1")?.request_log().len();
        let mut refused = Vec::new();
        for (op, body, code) in [
            (
                "filter_add",
                json!({"option": "blacklist", "item": "line-1", "values": ["12; system reboot"]}),
                "validation_failed",
            ),
            (
                "filter_add",
                json!({"option": "blacklist", "item": "LINE-1", "values": [number(1)]}),
                "validation_failed",
            ),
            (
                "filter_add",
                json!({"option": "blacklist", "item": "line-9", "values": [number(1)]}),
                "validation_failed",
            ),
            (
                "filter_add",
                json!({"option": "greylist", "item": "line-1", "values": [number(1)]}),
                "invalid_arguments",
            ),
            (
                "filter_add",
                json!({"option": "blacklist", "item": "line-1", "values": [number(1), number(2)]}),
                "invalid_arguments",
            ),
            (
                "filter_edit",
                json!({"option": "blacklist", "item": "line-1", "values": [number(1)]}),
                "invalid_arguments",
            ),
            (
                "filter_remove",
                json!({"option": "blacklist", "item": "line-1", "values": [number(1)]}),
                "validation_failed",
            ),
        ] {
            refused.push((write(&lab, op, body, false).await?, code));
        }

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
        lab.stop().await
    }
}
