//! The tunnel connections tab: what each role sees and may do, a connection added, refused,
//! brought up and down and removed, with its server and password kept off every page.

use std::process;

use axum::http::StatusCode;
use kcc_i18n::{keys, locale::Locale};
use kcc_testkit::{FaultInjection, RequestRecord};

use crate::support::{
    outcome::TestResult,
    page::{en, en_with, form, said, text},
    web::Fixture,
};

/// The tunnels tab.
const PAGE: &str = "/ui/r/home/vpn/tunnels";

/// The server a connection is planted with, built at run time.
fn server() -> String {
    format!("planted-server-{}.example.test", process::id())
}

/// The password a connection is planted with, built at run time.
fn password() -> String {
    format!("planted-password-{}", process::id())
}

/// The commands the router received after its first `before` requests.
fn commands_since(fixture: &Fixture, before: usize) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .skip(before)
        .flat_map(RequestRecord::commands)
        .map(|line| line.unwrap_or("<secret-bearing line>").to_owned())
        .collect()
}

/// The form of a new PPTP connection `name`.
fn new_connection<'value>(
    name: &'value str,
    peer: &'value str,
    password: &'value str,
) -> [(&'static str, &'value str); 8] {
    [
        ("kind", "pptp"),
        ("name", name),
        ("peer", peer),
        ("login", "user-5"),
        ("secret", password),
        ("secret_again", password),
        ("via", ""),
        ("up", "on"),
    ]
}

/// A viewer sees the tab and none of its controls; an operator and an administrator see them.
#[tokio::test]
async fn each_role_sees_the_tunnels_tab_and_only_its_controls() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(
        fixture
            .handle()
            .configure("interface PPTP0 authentication identity user-5")
    );
    let add = "hx-get=\"/ui/r/home/vpn/tunnel/add\"";
    let remove = "/ui/r/home/vpn/tunnel/remove?tunnel=PPTP0";
    for (account, changes) in [("viewer", false), ("operator", true), ("admin", true)] {
        let browser = fixture.login(account).await?;
        let response = fixture.get(PAGE, &browser).await?;
        assert_eq!(response.status(), StatusCode::OK, "{account}");
        let page = text(response).await?;
        assert!(page.contains("PPTP0"), "{account}");
        assert!(
            page.contains(&said(Locale::En, keys::WEB_VPN_TAB_TUNNELS)),
            "{account}"
        );
        assert_eq!(page.contains(add), changes, "{account} add");
        assert_eq!(page.contains(remove), changes, "{account} remove");
        assert_eq!(
            page.contains("/ui/r/home/vpn/tunnel/state"),
            changes,
            "{account} switch"
        );
    }
    let viewer = fixture.login("viewer").await?;
    let refused = fixture
        .post(
            "/ui/r/home/vpn/tunnel/state",
            &viewer,
            &form(&[("tunnel", "PPTP0"), ("enabled", "on")]),
        )
        .await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    Ok(())
}

/// A connection is added, shows up in the table as up with its server and password only as
/// set, and neither of them is on the page or in the audit trail.
#[tokio::test]
async fn an_added_connection_is_listed_and_its_secrets_are_never_shown() -> TestResult {
    let (peer, password) = (server(), password());
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let before = fixture.handle().request_log().len();

    let answer = fixture
        .post_form(
            "/ui/r/home/vpn/tunnel/add",
            &operator,
            &new_connection("PPTP0", &peer, &password),
        )
        .await?;
    assert_eq!(answer.status(), StatusCode::OK);
    let reply = text(answer).await?;
    let sent = commands_since(&fixture, before);
    let page = text(fixture.get(PAGE, &operator).await?).await?;
    let audit = format!("{:?}", fixture.audit()?);

    assert!(page.contains("PPTP0") && page.contains("user-5"));
    assert!(page.contains(&en(keys::WEB_INTERNET_SET)));
    assert!(
        sent.iter().any(|line| line == "interface PPTP0 up"),
        "{sent:?}"
    );
    for shown in [&reply, &page, &audit] {
        assert!(!shown.contains(&peer) && !shown.contains(&password));
    }
    Ok(())
}

/// A value the planner refuses is refused with its field message before any command is sent.
#[tokio::test]
async fn a_value_the_planner_refuses_is_refused_before_any_command() -> TestResult {
    let (peer, password) = (server(), password());
    let fixture = Fixture::new().await?;
    let operator = fixture.login("operator").await?;
    let before = fixture.handle().request_log().len();

    for (changed, field, message) in [
        ("name", "pptp0", keys::WEB_VPN_TUNNEL_NAME_ERROR),
        ("name", "PPTP0 up", keys::WEB_VPN_TUNNEL_NAME_ERROR),
        (
            "peer",
            "host;no interface Bridge0",
            keys::WEB_VPN_TUNNEL_PEER_ERROR,
        ),
        ("login", "", keys::WEB_VPN_TUNNEL_LOGIN_ERROR),
    ] {
        let mut values = new_connection("PPTP0", &peer, &password).to_vec();
        for pair in &mut values {
            if pair.0 == changed {
                pair.1 = field;
            }
        }
        let answer = fixture
            .post_form("/ui/r/home/vpn/tunnel/add", &operator, &values)
            .await?;
        assert_eq!(
            answer.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{changed}"
        );
        assert!(text(answer).await?.contains(&en(message)), "{changed}");
    }
    let mismatch = [
        ("kind", "pptp"),
        ("name", "PPTP0"),
        ("peer", peer.as_str()),
        ("login", "user-5"),
        ("secret", "one"),
        ("secret_again", "another"),
    ];
    let answer = fixture
        .post_form("/ui/r/home/vpn/tunnel/add", &operator, &mismatch)
        .await?;
    assert_eq!(answer.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());
    Ok(())
}

/// Each line of an addition is refused in turn: the page says what the router holds and the
/// router keeps no connection.
#[tokio::test]
async fn a_refused_line_of_an_added_connection_leaves_none_and_the_page_says_so() -> TestResult {
    let (peer, password) = (server(), password());
    for refused in [
        "interface PPTP0",
        " peer",
        "authentication identity",
        "authentication password",
        "PPTP0 up",
    ] {
        let fixture =
            Fixture::with_faults(FaultInjection::default().fail_parse_matching(refused, 1)).await?;
        let operator = fixture.login("operator").await?;

        let answer = fixture
            .post_form(
                "/ui/r/home/vpn/tunnel/add",
                &operator,
                &new_connection("PPTP0", &peer, &password),
            )
            .await?;
        let page = text(answer).await?;

        assert!(
            page.contains(&en_with(keys::DOMAINS_TUNNEL_REMOVED, &[("name", "PPTP0")])),
            "{refused}: {page} {:?}",
            commands_since(&fixture, 0)
        );
        assert!(
            !fixture.handle().running_config_text().contains("PPTP0"),
            "{refused}"
        );
    }
    Ok(())
}

/// A connection is brought down and up, and removed, only under the exact name the router
/// lists: another spelling is a 404 and sends nothing.
#[tokio::test]
async fn a_connection_is_switched_and_removed_only_under_its_exact_name() -> TestResult {
    let fixture = Fixture::new().await?;
    assert!(fixture.handle().configure("interface PPTP0"));
    assert!(fixture.handle().configure("interface PPTP0 up"));
    let operator = fixture.login("operator").await?;
    let before = fixture.handle().request_log().len();

    for name in ["pptp0", "PPTP1", "PPTP"] {
        let down = fixture
            .post_form(
                "/ui/r/home/vpn/tunnel/state",
                &operator,
                &[("tunnel", name), ("enabled", "off")],
            )
            .await?;
        assert_eq!(down.status(), StatusCode::NOT_FOUND, "{name}");
        let removal = fixture
            .post_form(
                &format!("/ui/r/home/vpn/tunnel/remove?tunnel={name}"),
                &operator,
                &[],
            )
            .await?;
        assert_eq!(removal.status(), StatusCode::NOT_FOUND, "{name}");
    }
    assert_eq!(commands_since(&fixture, before), Vec::<String>::new());

    let down = fixture
        .post_form(
            "/ui/r/home/vpn/tunnel/state",
            &operator,
            &[("tunnel", "PPTP0"), ("enabled", "off")],
        )
        .await?;
    assert_eq!(down.status(), StatusCode::OK);
    assert!(!fixture.handle().running_config_text().contains("PPTP0 up"));
    let admin = fixture.login("admin").await?;
    let removal = fixture
        .post_form(
            "/ui/r/home/vpn/tunnel/remove?tunnel=PPTP0",
            &admin,
            &[("confirm", "yes"), ("confirm_name", "home")],
        )
        .await?;
    assert_eq!(removal.status(), StatusCode::OK);
    assert!(!fixture.handle().running_config_text().contains("PPTP0"));
    Ok(())
}

/// The tunnels tab removes a connection only once the router's name is typed.
///
/// Only a role that may destroy gets it removed, as for any destructive change: before the name
/// is typed, and for a role that may only write, nothing is sent.
#[tokio::test]
async fn a_removal_waits_for_the_router_name_and_a_role_that_may_destroy() -> TestResult {
    for account in ["operator", "writer", "admin"] {
        let fixture = Fixture::new().await?;
        for line in ["interface PPTP0", "interface OpenVPN0"] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let browser = fixture.login(account).await?;
        let before = fixture.handle().request_log().len();
        for name in ["PPTP0", "OpenVPN0"] {
            for typed in ["", "PPTP0", "lab-1"] {
                let answer = fixture
                    .post_form(
                        &format!("/ui/r/home/vpn/tunnel/remove?tunnel={name}"),
                        &browser,
                        &[("confirm", "yes"), ("confirm_name", typed)],
                    )
                    .await?;
                assert_eq!(
                    answer.status(),
                    StatusCode::OK,
                    "{account} {name} {typed:?}"
                );
            }
        }
        assert_eq!(
            commands_since(&fixture, before),
            Vec::<String>::new(),
            "{account}"
        );
        let typed = [("confirm", "yes"), ("confirm_name", "home")];
        let removal = fixture
            .post_form(
                "/ui/r/home/vpn/tunnel/remove?tunnel=OpenVPN0",
                &browser,
                &typed,
            )
            .await?;
        assert_eq!(removal.status(), StatusCode::OK, "{account}");
        assert_eq!(
            !fixture.handle().running_config_text().contains("OpenVPN0"),
            account == "admin",
            "{account}"
        );
    }
    Ok(())
}
