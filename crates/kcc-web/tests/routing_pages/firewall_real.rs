//! The firewall page over the running configuration of a 5.1.10 router (synthetic values).
//!
//! One row per rule with its state and description, every row action addressing the
//! rule's position, and no change reported that the router did not make.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
use url::form_urlencoded::byte_serialize;

use crate::{
    get, post,
    support::{
        outcome::TestResult,
        page::en,
        web::{Browser, Fixture},
    },
};

/// The first rule of `acl-1`.
const FIRST: &str = "permit tcp 0.0.0.0 0.0.0.0 192.0.2.10 255.255.255.255 port eq 443";

/// The second rule of `acl-1`.
const RANGED: &str = "permit tcp 0.0.0.0 0.0.0.0 192.0.2.11 255.255.255.255 port range 1000 2000";

/// The running configuration, in the lines 5.1.10 writes.
///
/// `acl-1` has three rules (the second and third disabled, the first and second
/// described) and `acl-2` two described rules; `auto-delete` closes each list.
const RUNNING: &str = "access-list acl-1
 permit tcp 0.0.0.0 0.0.0.0 192.0.2.10 255.255.255.255 port eq 443
 permit description Rule-1
 permit tcp 0.0.0.0 0.0.0.0 192.0.2.11 255.255.255.255 port range 1000 2000
 permit disable
 permit description \"<script>alert(1)</script>\"
 permit icmp 198.51.100.0 255.255.255.0 0.0.0.0 0.0.0.0
 permit disable
 auto-delete
!
access-list acl-2
 permit udp 198.51.100.0 255.255.255.0 192.0.2.53 255.255.255.255
 permit description Rule-3
 permit ip 0.0.0.0 0.0.0.0 192.0.2.0 255.255.255.0
 permit description \"Rule 4\"
 auto-delete
!
";

/// The pages over a router whose running configuration stays `text`, signed in as admin.
pub(crate) async fn over(text: &str) -> TestResult<(Fixture, Browser)> {
    let faults = FaultInjection::default().config_answers_text("running-config.txt", text);
    let fixture = Fixture::with_router(
        FakeRouter::builder(Profile::default())
            .faults(faults)
            .reached_directly()
            .build()?,
    )
    .await?;
    let admin = fixture.login("admin").await?;
    Ok((fixture, admin))
}

/// `text` without its whitespace.
fn squash(text: &str) -> String {
    text.split_whitespace().collect()
}

/// The text of `html` without its tags and whitespace.
fn plain(html: &str) -> String {
    let mut text = String::new();
    let mut in_tag = false;
    for character in html.chars() {
        match character {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag && !character.is_whitespace() => text.push(character),
            _ => {}
        }
    }
    text
}

/// One rule row of the page: the inner HTML of each cell, and the row's HTML.
pub(crate) struct Row {
    /// Each cell's inner HTML, the position header first.
    cells: Vec<String>,
    /// The row's HTML.
    html: String,
}

impl Row {
    /// The text of cell `index`, without tags and whitespace.
    pub(crate) fn text(&self, index: usize) -> String {
        self.cells
            .get(index)
            .map_or_else(String::new, |cell| plain(cell))
    }

    /// The text of the description cell, the one before the actions.
    fn description(&self) -> String {
        self.text(self.cells.len().saturating_sub(2))
    }

    /// The row's HTML.
    pub(crate) fn html(&self) -> &str {
        &self.html
    }

    /// Every `index=` value the row's links and forms carry.
    pub(crate) fn indexes(&self) -> Vec<String> {
        self.html
            .split("index=")
            .skip(1)
            .map(|tail| tail.chars().take_while(char::is_ascii_digit).collect())
            .collect()
    }
}

/// The rule rows of the page's list `item` (counted from 1).
pub(crate) fn rows(page: &str, item: usize) -> Vec<Row> {
    let marker = format!("id=\"acl-{item}-rule-");
    page.split("<tr>")
        .skip(1)
        .filter_map(|row| row.split_once("</tr>").map(|(inner, _)| inner))
        .filter(|row| row.contains(&marker))
        .map(|row| Row {
            cells: row
                .split("<t")
                .skip(1)
                .filter(|cell| cell.starts_with('d') || cell.starts_with("h scope"))
                .filter_map(|cell| cell.split_once('>'))
                .map(|(_, inner)| inner.split("</t").next().unwrap_or_default().to_owned())
                .collect(),
            html: row.to_owned(),
        })
        .collect()
}

/// Todo 23 D23r-1: each list shows one row per rule, not one per property line.
///
/// Each row has the rule's position, its disabled state and its description, and every
/// row action names the rule's position from 0; `auto-delete` is no row.
#[tokio::test]
async fn the_page_shows_one_row_per_rule_with_its_state_and_description() -> TestResult {
    let (fixture, admin) = over(RUNNING).await?;

    let page = get(&fixture, &admin, "/ui/r/home/firewall", StatusCode::OK).await?;

    let permit = en(keys::WEB_FIREWALL_ACTION_PERMIT);
    let disabled = en(keys::COMMON_DISABLED);
    let off = squash(&format!("{permit}{disabled}"));
    // A port range is shown in its stored words.
    let ranged = squash(&format!("{RANGED}{disabled}"));
    let first = rows(&page, 1);
    let second = rows(&page, 2);
    let shown = |found: &[Row]| -> Vec<(String, String, String)> {
        found
            .iter()
            .map(|row| (row.text(0), row.text(1), row.description()))
            .collect()
    };
    assert_eq!(
        shown(&first),
        [
            ("1".to_owned(), squash(&permit), "Rule-1".to_owned()),
            (
                "2".to_owned(),
                ranged,
                "&#60;script&#62;alert(1)&#60;/script&#62;".to_owned()
            ),
            ("3".to_owned(), off, String::new()),
        ],
        "{page}"
    );
    assert_eq!(
        shown(&second),
        [
            ("1".to_owned(), squash(&permit), "Rule-3".to_owned()),
            ("2".to_owned(), squash(&permit), "Rule4".to_owned()),
        ]
    );
    for (position, row) in first.iter().chain(&second).enumerate() {
        let expected = if position < first.len() {
            position
        } else {
            position - first.len()
        };
        let indexes = row.indexes();
        assert!(!indexes.is_empty(), "row {position} has actions");
        assert!(
            indexes.iter().all(|index| *index == expected.to_string()),
            "row {position}: {indexes:?}"
        );
    }
    let switches: Vec<bool> = first
        .iter()
        .map(|row| row.html.contains("value=on"))
        .collect();
    assert_eq!(
        switches,
        [false, true, true],
        "Enable offered on the disabled rules"
    );
    assert!(
        !page.contains("<script>alert"),
        "the description is escaped"
    );
    Ok(())
}

/// The address of the rule action `action` on rule `index` of `acl-1`, stored as `words`.
fn rule_url(action: &str, index: usize, words: &str) -> String {
    let encoded: String = byte_serialize(words.as_bytes()).collect();
    format!("/ui/r/home/firewall/rule/{action}?list=acl-1&index={index}&rule={encoded}")
}

/// Todo 23 D23r-1: over a router that keeps its rule enabled and undescribed, Disable and
/// Description are not reported done, and nothing is audited as a success.
#[tokio::test]
async fn a_change_the_router_did_not_make_is_not_reported_done() -> TestResult {
    let (fixture, admin) = over(RUNNING).await?;

    let off = format!("{}&value=off", rule_url("state", 0, FIRST));
    let switched = post(&fixture, &admin, (&off, &[]), StatusCode::OK).await?;
    let note = [("description", "Rule-9")];
    let path = rule_url("description", 0, FIRST);
    let described = post(&fixture, &admin, (&path, &note), StatusCode::OK).await?;

    for (answer, action) in [
        (&switched, "web.firewall_rule_state"),
        (&described, "web.firewall_rule_description"),
    ] {
        assert!(
            !answer.contains(&en(keys::WEB_KIT_DONE_UNSAVED)),
            "{answer}"
        );
        let outcomes = fixture.outcomes(action)?;
        assert!(!outcomes.is_empty(), "{action} audited");
        assert!(
            !outcomes.iter().any(|outcome| outcome == "success"),
            "{action}: {outcomes:?}"
        );
    }
    Ok(())
}
