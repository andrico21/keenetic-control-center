//! A capture that holds what once made the self-check refuse the anonymizer's own output.
//!
//! One case is a learned name that is an object key of a `show` answer and of the whole
//! configuration; the other is the URL templates of a dynamic-DNS answer. Every planted value
//! is built at run time; no message carries one.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use serde_json::{Value, json};
use tempfile::TempDir;

use super::self_check;
use crate::capture::{Captured, Item, Raw, RawBody, Rendered, Request, fidelity, render};

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// A captured JSON answer of the item `name` read by `request`.
pub(super) fn answered(name: &str, request: Request, value: Value) -> Captured {
    (Item::new(name, request), Ok(RawBody(Raw::Json(value))))
}

/// Renders `captured`, writes it and runs the two checks of `kcc-capture` on what it wrote:
/// the rendered capture, or the (value-free) refusal.
fn delivered(captured: &[Captured]) -> Result<Rendered, Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let rendered = render(captured, "KN-1811", "5.1.10");
    let directory = rendered.write(scratch.path())?;
    fidelity::check(&directory, captured, &rendered)?;
    self_check(&directory, &rendered)?;
    Ok(rendered)
}

/// The written file `name` of `rendered`.
fn file(rendered: &Rendered, name: &str) -> Result<Value, Box<dyn Error>> {
    let text = rendered.files.get(name).ok_or("a file was not written")?;
    Ok(serde_json::from_str(text)?)
}

/// The keys of `value`, an object, in order.
fn keys(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_object)
        .map_or_default(|object| object.keys().cloned().collect())
}

/// Every written text of `rendered`, lowercased.
fn everything(rendered: &Rendered) -> String {
    rendered
        .files
        .values()
        .map(|text| text.to_lowercase())
        .collect()
}

/// One proxy entry as `show ip http proxy` lists it.
fn proxy(host: &str) -> Value {
    json!({"fqdn": format!("{host}.example"), "proto": "http", "upstream": "192.0.2.10:3128",
        "host": "192.0.2.10", "allow": "any", "ndns": false})
}

/// The whole configuration and a `show ip http proxy` answer (read first) that name the same
/// two proxies.
fn proxies(first: &str, second: &str) -> Vec<Captured> {
    let entries = json!({first: proxy("one"), second: proxy("two")});
    vec![
        answered(
            "show-ip-http-proxy",
            Request::Show("show/ip/http/proxy"),
            entries.clone(),
        ),
        answered(
            "rci-root",
            Request::Root,
            json!({"ip": {"http": {"proxy": entries}}}),
        ),
    ]
}

/// A name that is an object key of a `show` answer and of the whole configuration gets one
/// alias in both.
///
/// The structure stays, two names are two aliases, the capture passes both checks and no
/// learned name is written.
///
/// # Panics
///
/// Panics when an alias differs, the structure changes or a name is written.
#[test]
fn a_host_name_as_a_key_of_a_show_answer_is_aliased_like_its_other_occurrences() -> TestResult {
    let (first, second) = (
        format!("planted-proxy-{}", 1_u8),
        format!("planted-proxy-{}", 2_u8),
    );
    let rendered = delivered(&proxies(&first, &second))?;
    let answer = file(&rendered, "show-ip-http-proxy.json")?;
    let tree = file(&rendered, "rci-root.json")?;
    let aliases = keys(Some(&answer));
    assert_eq!(
        aliases,
        keys(tree.pointer("/ip/http/proxy")),
        "one alias per name, in both places"
    );
    assert!(
        aliases.len() == 2 && aliases.iter().all(|alias| alias.starts_with("host-")),
        "two names, two host aliases"
    );
    for alias in &aliases {
        assert_eq!(
            keys(answer.get(alias)),
            ["allow", "fqdn", "host", "ndns", "proto", "upstream"],
            "the entry keeps its members"
        );
    }
    let text = everything(&rendered);
    assert!(
        !text.contains(&first) && !text.contains(&second),
        "a learned name was written"
    );
    Ok(())
}

/// A user name that is a key of an answer outside the user map gets the alias it has in the
/// configuration's `user` map.
///
/// # Panics
///
/// Panics when the aliases differ or the name is written.
#[test]
fn a_user_name_as_a_key_of_a_show_answer_is_aliased_like_its_other_occurrences() -> TestResult {
    let name = format!("planted-person-{}", 3_u8);
    let rendered = delivered(&[
        answered(
            "show-zz-members",
            Request::Show("show/zz/members"),
            json!({"members": {name.clone(): {"rights": ["cli"]}}}),
        ),
        answered(
            "rci-root",
            Request::Root,
            json!({"user": {name.clone(): {"tag": ["cli"]}}}),
        ),
    ])?;
    let in_tree = keys(file(&rendered, "rci-root.json")?.get("user"));
    let in_answer = keys(file(&rendered, "show-zz-members.json")?.get("members"));
    assert_eq!(in_tree, in_answer, "one alias for one name");
    assert!(
        in_answer.iter().all(|alias| alias.starts_with("user-")),
        "a user alias"
    );
    assert!(
        !everything(&rendered).contains(&name),
        "the name was written"
    );
    Ok(())
}

/// The placeholder of `name` in one of the three spellings a template uses.
fn placeholder(style: usize, name: &str) -> String {
    match style {
        0 => format!("{{{name}}}"),
        1 => format!("${{{name}}}"),
        _ => format!("${name}"),
    }
}

/// The API templates of fifteen services: five parameter sets in three placeholder styles,
/// some with credential-like parameter names.
fn templates() -> Vec<String> {
    let sets: [&[&str]; 5] = [
        &["hostname", "myip"],
        &["user", "password", "host", "ip"],
        &["username", "pass", "domain", "ip", "offline"],
        &["key", "token", "hostname", "myip", "system"],
        &["pwd", "secret", "apikey", "ip"],
    ];
    let mut found = Vec::new();
    for (row, params) in sets.iter().enumerate() {
        for style in 0_usize..3 {
            let query: Vec<String> = params
                .iter()
                .map(|name| format!("{name}={}", placeholder(style, name)))
                .collect();
            let scheme = if style == 1 { "http" } else { "https" };
            found.push(format!(
                "{scheme}://dyn{row}{style}.example.net/nic/update?{}",
                query.join("&")
            ));
        }
    }
    found
}

/// The `show dyndns updaters` capture of `apis`.
fn updaters(apis: &[String]) -> Vec<Captured> {
    let rows: Vec<Value> = apis
        .iter()
        .enumerate()
        .map(|(row, api)| json!({"type": format!("service{row}"), "url": format!("dyn{row}.example.net"), "api": api}))
        .collect();
    vec![answered(
        "show-dyndns-updaters",
        Request::Show("show/dyndns/updaters"),
        json!({"updater": rows}),
    )]
}

/// The templates of a dynamic-DNS service list pass the whole pipeline, and a placeholder
/// value of a credential-named parameter is kept: the template is the service's own text.
///
/// # Panics
///
/// Panics when a template changes.
#[test]
fn url_templates_with_placeholder_values_pass_and_are_kept() -> TestResult {
    let apis = templates();
    let rendered = delivered(&updaters(&apis))?;
    let written: Vec<String> = file(&rendered, "show-dyndns-updaters.json")?
        .pointer("/updater")
        .and_then(Value::as_array)
        .map_or_default(|rows| {
            rows.iter()
                .filter_map(|row| row.get("api").and_then(Value::as_str).map(str::to_owned))
                .collect()
        });
    assert_eq!(written, apis, "a template changed");
    Ok(())
}

/// A real value of a credential-named parameter is replaced by the marker, a placeholder in
/// the same template stays, and the capture passes both checks.
///
/// # Panics
///
/// Panics when a real value is written or a placeholder changes.
#[test]
fn a_real_credential_value_in_a_url_template_is_redacted_and_the_capture_passes() -> TestResult {
    let real = format!("planted-{}-value", 51_u8);
    let api = format!(
        "https://dyn.example.net/nic?user={{username}}&password={real}&host={{hostname}}&key=${{key}}&token={real}"
    );
    let rendered = delivered(&updaters(&[api]))?;
    let apis = file(&rendered, "show-dyndns-updaters.json")?;
    assert_eq!(
        apis.pointer("/updater/0/api"),
        Some(&json!(
            "https://dyn.example.net/nic?user={username}&password=<redacted>&host={hostname}&key=${key}&token=<redacted>"
        )),
        "the real values are replaced, the placeholders stay"
    );
    assert!(
        !everything(&rendered).contains(&real),
        "a real value was written"
    );
    Ok(())
}
