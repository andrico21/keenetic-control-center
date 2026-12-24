//! A caller that may only read sees no PPP server and no tunnel far end in any read: the
//! connections read, and the raw `show interface` and `show rc interface` reads.
extern crate alloc;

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
    reason = "acceptance assertions establish the MCP read boundary"
)]
mod tests {
    use std::process;

    use kcc_app::permissions::{Permission, Role};
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::json;

    use super::lab::{Lab, TestResult};

    /// The host name of the planted PPP server, built at run time.
    fn server() -> String {
        format!("planted-server-{}.example.test", process::id())
    }

    /// The planted far end of a tunnel: an address of the documentation range.
    const FAR_END: &str = "198.51.100.77";

    /// A session that only reads.
    fn reader() -> Role {
        Role::new(
            "reader".to_owned(),
            [Permission::Read],
            vec!["*".to_owned()],
        )
    }

    /// Every read that could show the server or the far end, answered as text.
    async fn answers(lab: &Lab) -> TestResult<Vec<String>> {
        let mut texts = Vec::new();
        let connections = lab
            .call(
                "kcc_vpn_clients_read",
                json!({"host": "lab-1", "op": "interfaces"}),
                false,
            )
            .await?;
        texts.push(connections.value()?.to_string());
        for command in ["show interface", "show rc interface"] {
            let words = command.split(' ').collect::<Vec<_>>();
            let reply = lab
                .call(
                    "kcc_rci_read",
                    json!({"host": "lab-1", "catalog_path": command, "path": words, "value": {}}),
                    false,
                )
                .await?;
            assert_eq!(reply.error(), None, "{command}: {reply:?}");
            texts.push(reply.value()?.to_string());
        }
        Ok(texts)
    }

    /// The server of a PPP connection and the far end of a tunnel are in no answer, and the
    /// answers are not empty of the connections.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn a_reader_sees_no_ppp_server_and_no_tunnel_far_end() -> TestResult {
        let lab = Lab::start(
            vec![("lab-1", FakeRouter::builder(Profile::default()).build()?)],
            reader(),
        )
        .await?;
        let router = lab.router("lab-1")?;
        for line in [
            format!("interface PPTP0 peer {}", server()),
            format!("interface Gre0 tunnel destination {FAR_END}"),
        ] {
            assert!(router.configure(&line), "{line}");
        }

        let texts = answers(&lab).await?;
        lab.stop().await?;

        for text in &texts {
            assert!(
                !text.contains(&server()) && !text.contains(FAR_END),
                "{text}"
            );
        }
        assert!(texts.iter().any(|text| text.contains("PPTP0")), "{texts:?}");
        Ok(())
    }
}
