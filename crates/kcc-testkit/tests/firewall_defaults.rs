//! The simulator's access lists in the shapes KN-1811 on 5.1.10 gives: the flat `show rc
//! access-list` rows and the rule property lines of the running configuration.

#[expect(
    dead_code,
    reason = "the shared fake-router harness; this suite needs part of it"
)]
mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use kcc_config::config_text::{Token, flatten, parse};
    use kcc_rci::RciClient;
    use kcc_testkit::{
        FaultInjection, Handle,
        model::{Model, Profile},
    };
    use serde_json::{Map, Value, json};

    use crate::support::{TestResult, spawned};

    /// The permit rule of `acl-1`, as the router stores it.
    const PERMIT: &str =
        "permit tcp 192.0.2.10 255.255.255.255 198.51.100.20 255.255.255.255 port eq 443";

    /// The deny rule of `acl-1`, as the router stores it.
    const DENY: &str =
        "deny udp 192.0.2.0 255.255.255.0 203.0.113.5 255.255.255.255 port range 1000 2000";

    /// The rule of `acl-2`, as the router stores it.
    const ICMP: &str = "permit icmp 192.0.2.0 255.255.255.0 0.0.0.0 0.0.0.0";

    /// Sends the lines that give `acl-1` two rules with properties and `auto-delete`, and
    /// `acl-2` one plain rule.
    async fn seed(client: &RciClient) -> TestResult {
        for line in [
            format!("access-list acl-1 {PERMIT}"),
            format!("access-list acl-1 {DENY}"),
            "access-list acl-1 rule 1 disable".to_owned(),
            "access-list acl-1 rule 1 description \"Rule 2\"".to_owned(),
            "access-list acl-1 rule 0 description Rule-1".to_owned(),
            "access-list acl-1 auto-delete".to_owned(),
            format!("access-list acl-2 {ICMP}"),
        ] {
            drop(client.parse(&line).await?);
        }
        Ok(())
    }

    /// `row` without its `index`, which must be 32 lowercase hex digits.
    fn without_index(named: &str, row: &Value) -> TestResult<Value> {
        let mut fields = row.as_object().cloned().ok_or("a row object")?;
        let index = fields.remove("index").ok_or("an index")?;
        let text = index.as_str().ok_or("an index text")?;
        assert!(
            text.len() == 32
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "{named}: index {index}"
        );
        Ok(Value::Object(fields))
    }

    /// The words of the running configuration's lines under `access-list <name>`.
    fn block(handle: &Handle, name: &str) -> TestResult<Vec<String>> {
        let ast = parse(&handle.running_config_text())?;
        Ok(flatten(&ast)
            .iter()
            .filter_map(|line| {
                let words: Vec<&str> = line
                    .tokens
                    .iter()
                    .filter_map(|token| match token {
                        Token::Word(word) => Some(word.as_str()),
                        Token::Ns3(_) | _ => None,
                    })
                    .collect();
                match words.as_slice() {
                    ["access-list", list, rest @ ..] if *list == name && !rest.is_empty() => {
                        Some(rest.join(" "))
                    }
                    _ => None,
                }
            })
            .collect())
    }

    /// Todo 23 D23r-1: every profile answers the captured access-list shapes.
    ///
    /// `show rc access-list` is one flat list of rule rows (string fields, `disable` as a
    /// boolean, an opaque 32-hex `index`) with a `{acl, auto-delete}` row closing its list,
    /// and the running configuration keeps each property as a line under its rule.
    #[tokio::test]
    async fn default_access_lists_keep_the_captured_shapes() -> TestResult {
        let expected = [
            json!({"acl":"acl-1","action":"permit","protocol":"tcp","source":"192.0.2.10",
                "source-mask":"255.255.255.255","destination":"198.51.100.20",
                "destination-mask":"255.255.255.255","dst-port-operator":"eq",
                "destination-port":"443","description":"Rule-1"}),
            json!({"acl":"acl-1","action":"deny","protocol":"udp","source":"192.0.2.0",
                "source-mask":"255.255.255.0","destination":"203.0.113.5",
                "destination-mask":"255.255.255.255","dst-port-operator":"range",
                "destination-port":"1000","destination-end-port":"2000",
                "description":"Rule 2","disable":true}),
            json!({"acl":"acl-1","auto-delete":true}),
            json!({"acl":"acl-2","action":"permit","protocol":"icmp","source":"192.0.2.0",
                "source-mask":"255.255.255.0","destination":"0.0.0.0",
                "destination-mask":"0.0.0.0"}),
        ];
        for model in Model::ALL {
            for firmware in model.firmware_lines() {
                let named = format!("{model} {firmware:?}");
                let (handle, client) =
                    spawned(Profile::new(model, *firmware)?, FaultInjection::default()).await?;
                seed(&client).await?;
                let running = client.show_rc(json!({"access-list":{}})).await?;
                let rows = running
                    .configuration_tree()
                    .get("access-list")
                    .and_then(Value::as_array)
                    .ok_or_else(|| format!("{named}: no access-list rows"))?
                    .clone();
                assert_eq!(rows.len(), expected.len(), "{named}: {rows:?}");
                let mut indexes = Vec::new();
                for (row, wanted) in rows.iter().zip(&expected) {
                    if row.get("auto-delete").is_some() {
                        assert_eq!(row, wanted, "{named}");
                    } else {
                        indexes.push(row.get("index").cloned());
                        assert_eq!(&without_index(&named, row)?, wanted, "{named}");
                    }
                }
                indexes.dedup();
                assert_eq!(indexes.len(), 3, "{named}: distinct indexes");
                assert_eq!(
                    block(&handle, "acl-1")?,
                    [
                        PERMIT,
                        "permit description Rule-1",
                        DENY,
                        "deny disable",
                        "deny description Rule 2",
                        "auto-delete",
                    ],
                    "{named}"
                );
                handle.shutdown().await?;
            }
        }
        Ok(())
    }

    /// The `acl-1` rule rows of `client`'s `show rc access-list`, without their index.
    async fn rules(client: &RciClient) -> TestResult<Vec<Map<String, Value>>> {
        let running = client.show_rc(json!({"access-list":{}})).await?;
        Ok(running
            .configuration_tree()
            .get("access-list")
            .and_then(Value::as_array)
            .ok_or("access-list rows")?
            .iter()
            .filter(|row| row.get("action").is_some())
            .filter_map(Value::as_object)
            .map(|row| {
                let mut fields = row.clone();
                drop(fields.remove("index"));
                fields
            })
            .collect())
    }

    /// Todo 23 D23r-1: a moved rule takes its property lines along, a removed rule takes
    /// them away, and `no rule <i> <property>` clears that property only.
    #[tokio::test]
    async fn property_lines_follow_their_rule() -> TestResult {
        let (handle, client) = spawned(Profile::default(), FaultInjection::default()).await?;
        seed(&client).await?;

        drop(client.parse("access-list acl-1 rule 1 order 0").await?);
        assert_eq!(
            block(&handle, "acl-1")?,
            [
                DENY,
                "deny disable",
                "deny description Rule 2",
                PERMIT,
                "permit description Rule-1",
                "auto-delete",
            ]
        );
        drop(client.parse("no access-list acl-1 rule 0 disable").await?);
        let first = rules(&client).await?;
        assert_eq!(
            first.first().and_then(|row| row.get("disable")),
            None,
            "{first:?}"
        );
        assert_eq!(
            first.first().and_then(|row| row.get("description")),
            Some(&json!("Rule 2"))
        );
        drop(
            client
                .parse(&format!("no access-list acl-1 {DENY}"))
                .await?,
        );
        assert_eq!(
            block(&handle, "acl-1")?,
            [PERMIT, "permit description Rule-1", "auto-delete"]
        );
        handle.shutdown().await?;
        Ok(())
    }
}
