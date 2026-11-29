//! The firewall page over a list with a line kcc cannot place (synthetic values).
//!
//! That list is shown read-only and every change to it is refused before anything is
//! sent, while the other lists keep their actions.

use axum::http::StatusCode;
use kcc_i18n::keys;
use url::form_urlencoded::byte_serialize;

use crate::{
    firewall_real::{Row, over, rows},
    get, post,
    support::{
        asked::commands_since,
        outcome::TestResult,
        page::en,
        web::{Browser, Fixture},
    },
};

/// The first rule of `acl-1`.
const FIRST: &str = "permit tcp 0.0.0.0 0.0.0.0 192.0.2.10 255.255.255.255 port eq 443";

/// The second rule of `acl-1`, after the line kcc cannot place.
const SECOND: &str = "permit udp 198.51.100.0 255.255.255.0 192.0.2.53 255.255.255.255";

/// `acl-1` holds a line that is neither a rule, a property line nor `auto-delete`;
/// `acl-2` is in the 5.1.10 lines and `acl-3` in the earlier `rule <index>` form.
const RUNNING: &str = "access-list acl-1
 permit tcp 0.0.0.0 0.0.0.0 192.0.2.10 255.255.255.255 port eq 443
 schedule Schedule0
 permit udp 198.51.100.0 255.255.255.0 192.0.2.53 255.255.255.255
 auto-delete
!
access-list acl-2
 permit ip 0.0.0.0 0.0.0.0 192.0.2.0 255.255.255.0
 permit description Rule-4
 deny icmp 198.51.100.0 255.255.255.0 0.0.0.0 0.0.0.0
 auto-delete
!
access-list acl-3
 deny udp 192.0.2.0 255.255.255.0 203.0.113.5 255.255.255.255
 rule 0 disable
!
";

/// The section of `page` that shows the list `item` (counted from 1).
fn section(page: &str, item: usize) -> String {
    let marker = format!("aria-labelledby=\"acl-{item}\"");
    page.split(&marker)
        .nth(1)
        .and_then(|rest| rest.split("</section>").next())
        .unwrap_or_default()
        .to_owned()
}

/// Todo 23 D23r-1: a list with a line kcc cannot place shows its rules without actions.
///
/// It says it is read-only; the other lists, in either form, keep their actions at their
/// positions.
#[tokio::test]
async fn a_list_kcc_cannot_place_is_shown_without_actions() -> TestResult {
    let (fixture, admin) = over(RUNNING).await?;

    let page = get(&fixture, &admin, "/ui/r/home/firewall", StatusCode::OK).await?;

    let hint = en(keys::WEB_FIREWALL_IPV6_READONLY);
    let unplaced = rows(&page, 1);
    let positions: Vec<String> = unplaced.iter().map(|row| row.text(0)).collect();
    assert_eq!(positions, ["1", "2"], "{page}");
    assert!(
        unplaced.iter().all(|row| row.indexes().is_empty()),
        "no row action on acl-1: {page}"
    );
    let first = section(&page, 1);
    assert!(first.contains(&hint), "{first}");
    assert!(!first.contains("/firewall/rule/new"), "{first}");
    for (item, size) in [(2, 2), (3, 1)] {
        let found = rows(&page, item);
        let indexes: Vec<Vec<String>> = found.iter().map(Row::indexes).collect();
        assert_eq!(found.len(), size, "{page}");
        for (position, row) in indexes.iter().enumerate() {
            assert!(!row.is_empty(), "acl-{item} row {position} has actions");
            assert!(
                row.iter().all(|index| *index == position.to_string()),
                "acl-{item} row {position}: {row:?}"
            );
        }
        let other = section(&page, item);
        assert!(!other.contains(&hint), "{other}");
        assert!(other.contains("/firewall/rule/new"), "{other}");
    }
    let earlier = rows(&page, 3);
    assert!(
        earlier.iter().all(|row| row.html().contains("value=on")),
        "Enable on the earlier form's disabled rule"
    );
    Ok(())
}

/// The address of the rule action `action` on rule `index` of `acl-1`, stored as `words`.
fn rule_url(action: &str, index: usize, words: &str) -> String {
    let encoded: String = byte_serialize(words.as_bytes()).collect();
    format!("/ui/r/home/firewall/rule/{action}?list=acl-1&index={index}&rule={encoded}")
}

/// Posts `path` with `fields`: the answer and the commands the router received.
async fn sent(
    fixture: &Fixture,
    admin: &Browser,
    (path, fields): (&str, &[(&str, &str)]),
) -> TestResult<(String, Vec<String>)> {
    let before = fixture.handle().request_log().len();
    let answer = post(fixture, admin, (path, fields), StatusCode::OK).await?;
    let writes = commands_since(fixture, before)
        .into_iter()
        .filter(|command| !command.starts_with("show"))
        .collect();
    Ok((answer, writes))
}

/// Todo 23 D23r-1: every change to a list with a line kcc cannot place is refused before
/// the router receives a write, and the running configuration stays as it was.
#[tokio::test]
async fn a_change_to_a_list_kcc_cannot_place_sends_nothing() -> TestResult {
    let (fixture, admin) = over(RUNNING).await?;
    let before = fixture.handle().running_config_text();
    let off = format!("{}&value=off", rule_url("state", 1, SECOND));
    let moved = format!("{}&to=0", rule_url("move", 1, SECOND));
    let described = rule_url("description", 0, FIRST);
    let scheduled = rule_url("schedule", 0, FIRST);
    let removed = rule_url("remove", 1, SECOND);
    let added = [
        ("list", "acl-1"),
        ("action", "deny"),
        ("protocol", "udp"),
        ("source", "192.0.2.0"),
        ("source_mask", "255.255.255.0"),
        ("destination", "203.0.113.5"),
        ("destination_mask", "255.255.255.255"),
    ];
    let note = [("description", "Rule-9")];
    let plan = [("schedule", "Schedule0")];
    let hint = en(keys::WEB_FIREWALL_IPV6_READONLY);

    for (path, fields) in [
        (off.as_str(), &[][..]),
        (moved.as_str(), &[][..]),
        (described.as_str(), &note[..]),
        (scheduled.as_str(), &plan[..]),
        (removed.as_str(), &[][..]),
        ("/ui/r/home/firewall/rule/new", &added[..]),
    ] {
        let (answer, writes) = sent(&fixture, &admin, (path, fields)).await?;
        assert_eq!(writes, Vec::<String>::new(), "{path}");
        assert!(answer.contains(&hint), "{path}: {answer}");
    }
    assert_eq!(fixture.handle().running_config_text(), before);
    for action in [
        "web.firewall_rule_state",
        "web.firewall_rule_order",
        "web.firewall_rule_description",
        "web.firewall_rule_schedule",
        "web.firewall_rule_remove",
        "web.firewall_rule_add",
    ] {
        let outcomes = fixture.outcomes(action)?;
        assert!(!outcomes.is_empty(), "{action} audited");
        assert!(
            !outcomes.iter().any(|outcome| outcome == "success"),
            "{action}: {outcomes:?}"
        );
    }
    Ok(())
}
