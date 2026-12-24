//! A value typed into an MCP call never reaches a log line unless the operator revealed it:
//! the log writer hides it, at TRACE, over a real in-process session (todo 48).
extern crate alloc;

#[expect(
    dead_code,
    reason = "the shared MCP session support; this suite needs part of it"
)]
#[path = "support/lab.rs"]
mod lab;
#[path = "support/schema.rs"]
mod schema;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the log writer's contract"
)]
mod tests {
    use alloc::collections::BTreeSet;
    use core::error::Error;

    use kcc_config::{log_mask::SHOWN_ARGUMENTS, mask::is_secret_name};
    use kcc_testkit::{FakeRouter, log_capture, model::Profile};
    use rmcp::model::{CallToolRequestParams, Tool};
    use serde_json::{Map, Value, json};

    use super::{
        lab::{Lab, TestResult, admin},
        schema::{TYPED, around, properties, property_names, typed_value},
    };

    /// One tool call to make.
    struct Call {
        /// The tool.
        tool: String,
        /// Its arguments.
        arguments: Map<String, Value>,
    }

    /// A value planted in one member of one tool.
    struct Planted {
        /// The tool.
        tool: String,
        /// The member.
        member: String,
        /// The value, built at run time.
        value: String,
    }

    /// One call for each member of each tool whose name says it holds a secret or a typed line,
    /// with only that member and the router set.
    fn secret_and_typed_calls(tools: &[Tool]) -> Vec<(Call, Vec<Planted>)> {
        let mut calls = Vec::new();
        for (tool_index, tool) in tools.iter().enumerate() {
            for (member_index, (member, property)) in properties(tool).iter().enumerate() {
                if !(is_secret_name(member) || TYPED.contains(&member.as_str())) {
                    continue;
                }
                let value = format!("planted-{tool_index:03}-{member_index:03}");
                let mut arguments = Map::new();
                drop(arguments.insert("host".to_owned(), json!("lab-1")));
                drop(arguments.insert(member.clone(), typed_value(property, &value)));
                calls.push((
                    Call {
                        tool: tool.name.to_string(),
                        arguments,
                    },
                    vec![Planted {
                        tool: tool.name.to_string(),
                        member: member.clone(),
                        value,
                    }],
                ));
            }
        }
        calls
    }

    /// One call for each tool, with a distinct value in every member but the router and the
    /// operation.
    fn every_member_calls(tools: &[Tool]) -> Vec<(Call, Vec<Planted>)> {
        let mut calls = Vec::new();
        for (tool_index, tool) in tools.iter().enumerate() {
            let mut arguments = Map::new();
            let mut planted = Vec::new();
            for (member_index, member) in properties(tool).keys().enumerate() {
                let typed = if SHOWN_ARGUMENTS.contains(&member.as_str()) {
                    "lab-1".to_owned()
                } else {
                    let value = format!("planted-{tool_index:03}-{member_index:03}");
                    planted.push(Planted {
                        tool: tool.name.to_string(),
                        member: member.clone(),
                        value: value.clone(),
                    });
                    value
                };
                drop(arguments.insert(member.clone(), Value::String(typed)));
            }
            calls.push((
                Call {
                    tool: tool.name.to_string(),
                    arguments,
                },
                planted,
            ));
        }
        calls
    }

    /// Makes the calls `build` derives from the tools of a session, through kcc's log writer
    /// (revealing when `reveal`), and returns the log and what was planted.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn make_calls<F>(reveal: bool, build: F) -> Result<(String, Vec<Planted>), Box<dyn Error>>
    where
        F: Fn(&[Tool]) -> Vec<(Call, Vec<Planted>)>,
    {
        let (captured, _guard) = log_capture::start_masked(reveal);
        let router = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", router)], admin()).await?;
        let tools = lab.client.list_all_tools().await?;
        let mut planted = Vec::new();
        for (call, values) in build(&tools) {
            planted.extend(values);
            drop(
                lab.client
                    .call_tool(CallToolRequestParams::new(call.tool).with_arguments(call.arguments))
                    .await,
            );
        }
        lab.stop().await?;
        Ok((captured.text(), planted))
    }

    /// The planted values found in `log`, each with its tool, member and surroundings.
    fn leaks(log: &str, planted: &[Planted]) -> Vec<String> {
        planted
            .iter()
            .filter(|entry| log.contains(&entry.value))
            .map(|entry| {
                format!(
                    "{}.{}: ...{}...",
                    entry.tool,
                    entry.member,
                    around(log, &entry.value)
                )
            })
            .collect()
    }

    /// No secret-named member and no typed line, query, path or body reaches a TRACE log.
    ///
    /// With the operator's opt-in the same values are there, so the test can fail.
    #[tokio::test]
    async fn no_secret_or_typed_line_reaches_the_log_unless_revealed() -> TestResult {
        let (masked, planted) = make_calls(false, secret_and_typed_calls).await?;
        assert!(
            planted.iter().any(|entry| is_secret_name(&entry.member)),
            "the tool schemas hold secret-named members"
        );
        assert!(
            planted
                .iter()
                .any(|entry| TYPED.contains(&entry.member.as_str())),
            "the tool schemas hold members that take a typed line"
        );
        let leaked = leaks(&masked, &planted);
        assert!(
            leaked.is_empty(),
            "values reached the log:\n{}",
            leaked.join("\n")
        );
        assert!(
            masked.contains("<redacted>"),
            "the writer says it hid something"
        );

        let (revealed, revealed_planted) = make_calls(true, secret_and_typed_calls).await?;
        let hidden = revealed_planted
            .iter()
            .filter(|entry| !revealed.contains(&entry.value))
            .map(|entry| format!("{}.{}", entry.tool, entry.member))
            .collect::<Vec<_>>();
        assert!(
            hidden.is_empty(),
            "the revealed log shows what rmcp echoes: {hidden:?}"
        );
        Ok(())
    }

    /// Every secret-named member of every tool is a top-level member, which the test above
    /// plants: no tool nests one.
    #[tokio::test]
    async fn no_tool_nests_a_secret_named_member() -> TestResult {
        let router = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", router)], admin()).await?;
        for tool in lab.client.list_all_tools().await? {
            let mut every = BTreeSet::new();
            property_names(&Value::Object((*tool.input_schema).clone()), &mut every);
            let top = properties(&tool).keys().cloned().collect::<BTreeSet<_>>();
            let nested = every
                .iter()
                .filter(|name| is_secret_name(name) && !top.contains(*name))
                .collect::<Vec<_>>();
            assert!(
                nested.is_empty(),
                "{}: secret-named members below the top level: {nested:?}",
                tool.name
            );
        }
        lab.stop().await
    }

    /// The line `rmcp` echoes for a call shows no member but the router and the operation.
    ///
    /// A member added to a tool later is hidden without anyone listing it.
    #[tokio::test]
    async fn the_echo_of_a_call_shows_no_member_but_the_router_and_the_operation() -> TestResult {
        let echoes = |log: &str| {
            log.lines()
                .filter(|line| line.contains("CallToolRequest"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let (masked, planted) = make_calls(false, every_member_calls).await?;
        let shown = echoes(&masked);
        assert!(!shown.is_empty(), "rmcp echoed the calls");
        let leaked = leaks(&shown, &planted);
        assert!(
            leaked.is_empty(),
            "members reached the echo:\n{}",
            leaked.join("\n")
        );
        let (revealed, revealed_planted) = make_calls(true, every_member_calls).await?;
        let revealed_echoes = echoes(&revealed);
        let hidden = revealed_planted
            .iter()
            .filter(|entry| !revealed_echoes.contains(&entry.value))
            .map(|entry| format!("{}.{}", entry.tool, entry.member))
            .collect::<Vec<_>>();
        assert!(
            hidden.is_empty(),
            "the revealed echo shows every member: {hidden:?}"
        );
        Ok(())
    }
}
