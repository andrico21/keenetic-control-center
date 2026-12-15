//! `kcc firewall ipv6 ...` and `kcc nat ipv6 ...`: rules, bindings and pinholes added, listed and
//! removed, and a value the planner refuses exits with a validation status.

use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{lab::Lab, support::TestResult};

/// The arguments of the rule the tests add, with `remove` when it is the removal.
fn rule(remove: bool) -> Vec<&'static str> {
    let mut args = vec![
        "firewall",
        "ipv6",
        "rule",
        "CliAcl",
        "--protocol",
        "tcp",
        "--source",
        "2001:db8::/32",
        "--destination",
        "2001:db8::1",
        "--port",
        "443",
    ];
    if remove {
        args.push("--remove");
    }
    args
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ipv6_rule_is_added_listed_and_removed() -> TestResult {
    let lab = Lab::spawn("").await?;

    drop(lab.json(&rule(false))?);
    let lists = lab.json(&["firewall", "ipv6", "lists"])?;
    assert!(
        lists
            .to_string()
            .contains("permit tcp 2001:db8::/32 host 2001:db8::1 port eq 443"),
        "{lists}"
    );
    let twice = lab.run(&rule(false))?;
    assert_ne!(twice.code, 0_i32, "a rule listed twice: {twice:?}");
    drop(lab.json(&rule(true))?);

    let after = lab.json(&["firewall", "ipv6", "lists"])?;
    assert!(!after.to_string().contains("2001:db8::/32"), "{after}");
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_ipv6_value_is_refused_before_anything_is_sent() -> TestResult {
    let lab = Lab::spawn("").await?;
    let before = lab.json(&["firewall", "ipv6", "lists"])?;

    let bad_prefix = lab.run(&[
        "firewall",
        "ipv6",
        "rule",
        "CliAcl",
        "--protocol",
        "tcp",
        "--source",
        "2001:db8::/129",
        "--destination",
        "any",
    ])?;
    let bad_host = lab.run(&["nat", "ipv6", "pinhole", "02:00:00:00:00"])?;

    assert_ne!(bad_prefix.code, 0_i32, "{bad_prefix:?}");
    assert_ne!(bad_host.code, 0_i32, "{bad_host:?}");
    assert_eq!(lab.json(&["firewall", "ipv6", "lists"])?, before);
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ipv6_pinhole_is_opened_listed_and_closed() -> TestResult {
    let lab = Lab::spawn("").await?;
    let open = [
        "nat",
        "ipv6",
        "pinhole",
        "02:00:00:00:00:01",
        "--protocol",
        "tcp",
        "--interface",
        "ISP",
        "--port",
        "443",
    ];

    drop(lab.json(&open)?);
    let listed = lab.json(&["nat", "ipv6", "pinholes"])?;
    assert!(listed.to_string().contains("02:00:00:00:00:01"), "{listed}");
    let mut close = open.to_vec();
    close.push("--remove");
    drop(lab.json(&close)?);

    let after = lab.json(&["nat", "ipv6", "pinholes"])?;
    assert!(!after.to_string().contains("02:00:00:00:00:01"), "{after}");
    lab.shutdown().await
}

/// An addition a longer listed rule or pinhole hides is refused with the words of an addition
/// (the key of its own, not the removal's), and nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_addition_a_longer_listed_row_hides_is_refused_in_the_words_of_an_addition() -> TestResult
{
    let lab = Lab::spawn("").await?;
    drop(lab.json(&rule(false))?);
    drop(lab.json(&[
        "nat",
        "ipv6",
        "pinhole",
        "02:00:00:00:00:01",
        "--protocol",
        "tcp",
        "--interface",
        "ISP",
        "--port",
        "443",
    ])?);
    let before = lab.fake.running_config_text();
    let hidden = tr(Locale::En, keys::DOMAINS_ITEM_HIDDEN, None);

    let broader_rule = lab.run(&[
        "firewall",
        "ipv6",
        "rule",
        "CliAcl",
        "--protocol",
        "tcp",
        "--source",
        "2001:db8::/32",
        "--destination",
        "2001:db8::1",
    ])?;
    let broader_pinhole = lab.run(&[
        "nat",
        "ipv6",
        "pinhole",
        "02:00:00:00:00:01",
        "--protocol",
        "tcp",
        "--interface",
        "ISP",
    ])?;

    for refused in [&broader_rule, &broader_pinhole] {
        assert_eq!(refused.code, 4_i32, "{refused:?}");
        assert!(refused.stderr.contains(&hidden), "{refused:?}");
    }
    assert_eq!(lab.fake.running_config_text(), before);
    lab.shutdown().await
}
