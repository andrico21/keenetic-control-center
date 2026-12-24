//! `kcc_vpn_clients_write` `tunnel_add`, `tunnel_remove` and `tunnel_switch`: the values the
//! planner refuses are refused before anything is sent, a refused line leaves no connection
//! and the reply says what the router holds, a removal takes only a connection the router lists
//! under exactly that name, no reply or audit entry holds the server or the password, and a
//! reader reaches the router with none of them.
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
    reason = "acceptance assertions establish the MCP tool contract"
)]
mod tests {
    use std::process;

    use kcc_app::permissions::{Permission, Role};
    use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
    use kcc_testkit::{FakeRouter, FaultInjection, Handle, RequestRecord, model::Profile};
    use serde_json::{Value, json};

    use super::lab::{Lab, TestResult, admin};

    /// A marker that no reply or audit entry carries unless it was planted.
    fn marker(kind: &str) -> String {
        format!("planted-{kind}-{}", process::id())
    }

    /// The host name of the planted server.
    fn server() -> String {
        format!("{}.example.test", marker("server"))
    }

    /// The parser lines the router received.
    fn lines_sent(router: &Handle) -> usize {
        router
            .request_log()
            .iter()
            .flat_map(RequestRecord::commands)
            .count()
    }

    /// The arguments of an addition of the PPTP connection `PPTP0`.
    fn add(peer: &str, secret: &str) -> Value {
        json!({
            "host": "lab-1", "op": "tunnel_add", "kind": "Pptp", "name": "PPTP0",
            "peer": peer, "login": "user-5", "secret": secret, "enabled": true
        })
    }

    /// The connections the router lists.
    async fn listed(lab: &Lab) -> TestResult<usize> {
        let read = lab
            .call(
                "kcc_vpn_clients_read",
                json!({"host": "lab-1", "op": "tunnels"}),
                false,
            )
            .await?;
        Ok(read
            .value()?
            .get("value")
            .and_then(Value::as_array)
            .map_or(0, Vec::len))
    }

    /// A connection is added, listed, brought down and removed; neither the server nor the
    /// password is in any reply.
    #[tokio::test]
    async fn a_connection_is_added_listed_switched_and_removed_without_its_secrets() -> TestResult {
        let (peer, password) = (server(), marker("password"));
        let lab = Lab::start(
            vec![("lab-1", FakeRouter::builder(Profile::default()).build()?)],
            admin(),
        )
        .await?;

        let added = lab
            .call("kcc_vpn_clients_write", add(&peer, &password), false)
            .await?;
        assert_eq!(added.error(), None, "{added:?}");
        let read = lab
            .call(
                "kcc_vpn_clients_read",
                json!({"host": "lab-1", "op": "tunnels"}),
                false,
            )
            .await?;
        let down = lab
            .call(
                "kcc_vpn_clients_write",
                json!({"host": "lab-1", "op": "tunnel_switch", "name": "PPTP0", "enabled": false, "confirm": true}),
                false,
            )
            .await?;
        let removed = lab
            .call(
                "kcc_vpn_clients_write",
                json!({"host": "lab-1", "op": "tunnel_remove", "name": "PPTP0", "confirm": true}),
                false,
            )
            .await?;
        let left = listed(&lab).await?;
        for text in [
            format!("{added:?}"),
            format!("{read:?}"),
            format!("{down:?}"),
            format!("{removed:?}"),
        ] {
            assert!(!text.contains(&peer) && !text.contains(&password), "{text}");
        }
        assert_eq!((down.error(), removed.error(), left), (None, None, 0));
        lab.stop().await
    }

    /// Each line of an addition is refused in turn: the reply keeps the code of the refusal, says
    /// the connection was created and removed again, and the router lists none.
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "an rmcp session's message queue names a tokio permit in its type; no lock is held"
    )]
    async fn a_refused_line_of_an_added_connection_leaves_none_and_the_reply_says_so() -> TestResult
    {
        let said = tr_named(Locale::En, keys::DOMAINS_TUNNEL_REMOVED, "PPTP0");
        for refused in [
            "interface PPTP0",
            " peer",
            "authentication identity",
            "authentication password",
            "PPTP0 up",
        ] {
            let router = FakeRouter::builder(Profile::default())
                .faults(FaultInjection::default().fail_parse_matching(refused, 1))
                .build()?;
            let lab = Lab::start(vec![("lab-1", router)], admin()).await?;

            let reply = lab
                .call(
                    "kcc_vpn_clients_write",
                    add(&server(), &marker("password")),
                    false,
                )
                .await?;

            assert_eq!(
                reply.error(),
                Some("router_rejected"),
                "{refused}: {reply:?}"
            );
            let failure = reply.failure().ok_or("a failure")?;
            assert_eq!(
                failure.get("message").and_then(Value::as_str),
                Some(said.as_str()),
                "{refused}: {failure}"
            );
            assert_eq!(listed(&lab).await?, 0, "{refused}");
            lab.stop().await?;
        }
        Ok(())
    }

    /// A kind, a name, a server or a password the planner refuses is refused as invalid with no
    /// line sent.
    #[tokio::test]
    async fn values_the_planner_refuses_are_refused_before_any_line_is_sent() -> TestResult {
        let lab = Lab::start(
            vec![("lab-1", FakeRouter::builder(Profile::default()).build()?)],
            admin(),
        )
        .await?;
        let good = marker("password");
        for arguments in [
            json!({"host": "lab-1", "op": "tunnel_add", "kind": "pptp", "name": "pptp0", "peer": server(), "login": "user-5", "secret": good}),
            json!({"host": "lab-1", "op": "tunnel_add", "kind": "pptp", "name": "PPTP0", "peer": "a;b", "login": "user-5", "secret": good}),
            json!({"host": "lab-1", "op": "tunnel_add", "kind": "pptp", "name": "PPTP0", "peer": server(), "secret": good}),
            json!({"host": "lab-1", "op": "tunnel_add", "kind": "openvpn", "name": "OpenVPN0", "peer": server(), "login": "user-5", "secret": good}),
            json!({"host": "lab-1", "op": "tunnel_add", "kind": "gre", "name": "Gre0", "peer": server()}),
        ] {
            let reply = lab
                .call("kcc_vpn_clients_write", arguments.clone(), false)
                .await?;
            assert_eq!(
                reply.error(),
                Some("validation_failed"),
                "{arguments}: {reply:?}"
            );
        }
        assert_eq!(lines_sent(lab.router("lab-1")?), 0);
        lab.stop().await
    }

    /// A removal and a switch name a connection exactly as the router lists it: another
    /// spelling is refused and sends nothing.
    #[tokio::test]
    async fn a_removal_names_the_connection_exactly_as_the_router_lists_it() -> TestResult {
        let router = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", router)], admin()).await?;
        assert!(lab.router("lab-1")?.configure("interface PPTP0"));
        let before = lines_sent(lab.router("lab-1")?);
        for name in ["pptp0", "PPTP1", "PPTP"] {
            for arguments in [
                json!({"host": "lab-1", "op": "tunnel_remove", "name": name}),
                json!({"host": "lab-1", "op": "tunnel_switch", "name": name, "enabled": false}),
            ] {
                let reply = lab.call("kcc_vpn_clients_write", arguments, false).await?;
                assert!(reply.error().is_some(), "{name}: {reply:?}");
            }
        }
        assert_eq!(lines_sent(lab.router("lab-1")?), before);
        assert_eq!(listed(&lab).await?, 1);
        lab.stop().await
    }

    /// A reader sends none of the tunnel operations.
    #[tokio::test]
    async fn a_reader_reaches_the_router_with_none_of_the_tunnel_operations() -> TestResult {
        let reader = Role::new(
            "reader".to_owned(),
            vec![Permission::Read],
            vec!["*".to_owned()],
        );
        let lab = Lab::start(
            vec![("lab-1", FakeRouter::builder(Profile::default()).build()?)],
            reader,
        )
        .await?;
        let before = lab.router("lab-1")?.request_count();
        for op in ["tunnel_add", "tunnel_remove", "tunnel_switch"] {
            let arguments = json!({
                "host": "lab-1", "op": op, "name": "PPTP0", "kind": "pptp", "enabled": true,
                "peer": server(), "login": "user-5", "secret": marker("password"), "confirm": true
            });
            let reply = lab.call("kcc_vpn_clients_write", arguments, false).await?;
            assert_eq!(reply.error(), Some("forbidden"), "{op}: {reply:?}");
        }
        assert_eq!(lab.router("lab-1")?.request_count(), before, "no request");
        lab.stop().await
    }

    /// A removal is confirmed and permitted as a deletion is.
    ///
    /// For a role that may write, both refuse without the confirmation and send nothing, and both
    /// run with it; the same role's failed addition is taken away again.
    #[tokio::test]
    async fn a_removal_is_guarded_and_permitted_as_a_deletion_is() -> TestResult {
        let writer = Role::new(
            "writer".to_owned(),
            vec![Permission::Read, Permission::Write],
            vec!["*".to_owned()],
        );
        let router = FakeRouter::builder(Profile::default())
            .faults(FaultInjection::default().fail_parse_matching("authentication identity", 1))
            .build()?;
        let lab = Lab::start(vec![("lab-1", router)], writer).await?;
        for line in ["interface PPTP0", "interface OpenVPN0"] {
            assert!(lab.router("lab-1")?.configure(line), "{line}");
        }
        let call = async |op: &str, name: &str, confirm: bool| {
            let arguments = json!({"host": "lab-1", "op": op, "name": name, "confirm": confirm});
            lab.call("kcc_vpn_clients_write", arguments, false).await
        };
        let before = lines_sent(lab.router("lab-1")?);
        let (unconfirmed_deletion, unconfirmed_removal) = (
            call("delete", "PPTP0", false).await?,
            call("tunnel_remove", "OpenVPN0", false).await?,
        );
        assert!(
            unconfirmed_deletion.error().is_some(),
            "{unconfirmed_deletion:?}"
        );
        assert_eq!(
            unconfirmed_removal.error(),
            unconfirmed_deletion.error(),
            "{unconfirmed_removal:?}"
        );
        assert_eq!(lines_sent(lab.router("lab-1")?), before);

        let (deletion, removal) = (
            call("delete", "PPTP0", true).await?,
            call("tunnel_remove", "OpenVPN0", true).await?,
        );
        assert_eq!(
            removal.error(),
            deletion.error(),
            "{removal:?} {deletion:?}"
        );
        assert_eq!(listed(&lab).await?, 0);

        let failed = lab
            .call(
                "kcc_vpn_clients_write",
                add(&server(), &marker("password")),
                false,
            )
            .await?;
        assert_eq!(failed.error(), Some("router_rejected"), "{failed:?}");
        assert_eq!(listed(&lab).await?, 0, "the failed addition is gone");
        lab.stop().await
    }
}
