//! The bounds of the dynamic DNS values.

use super::{AccountName, DomainName, Interval, ProfileName, UpdateUrl};

/// A profile name is 1 to 32 bytes of letters, digits, `_`, `.` and `-`.
#[test]
fn a_profile_name_is_one_to_32_plain_characters() {
    for good in ["a", "_WEB-1", "home.profile", &"x".repeat(32)] {
        assert!(ProfileName::parse(good).is_some(), "{good}");
    }
    for bad in [
        "",
        &"x".repeat(33),
        "a b",
        "a/b",
        "a;b",
        "a\"b",
        "n\u{e4}me",
        "a\nb",
    ] {
        assert!(ProfileName::parse(bad).is_none(), "{bad:?}");
    }
}

/// A domain name has labels of 1 to 63 bytes that do not start or end with a hyphen, and
/// at most 253 bytes in all; an empty label, a trailing dot or a space is refused.
#[test]
fn a_domain_name_has_well_formed_labels_within_the_dns_bounds() {
    let label = "x".repeat(63);
    let long = format!("{label}.{label}.{label}.{}", "y".repeat(61));
    assert_eq!(long.len(), 253);
    for good in ["a", "a.example.invalid", "a_b.c-d.example", &label, &long] {
        assert!(DomainName::parse(good).is_some(), "{good}");
    }
    let too_long = format!("{long}z");
    let long_label = "x".repeat(64);
    for bad in [
        "",
        ".",
        "a..b",
        "a.b.",
        ".a",
        "-a.b",
        "a-.b",
        "a b",
        "a/b",
        "a;b",
        &long_label,
        &too_long,
    ] {
        assert!(DomainName::parse(bad).is_none(), "{bad:?}");
    }
}

/// An account name is 1 to 128 printable characters with no space and none that quotes or
/// ends a CLI word.
#[test]
fn an_account_name_is_printable_and_cannot_start_another_command() {
    for good in ["user-1", "a@example.invalid", &"u".repeat(128)] {
        assert!(AccountName::parse(good).is_some(), "{good}");
    }
    for bad in [
        "",
        &"u".repeat(129),
        "a b",
        "a\"b",
        "a'b",
        "a\\b",
        "a;reload",
        "a|b",
        "a\tb",
        "\u{e4}",
    ] {
        assert!(AccountName::parse(bad).is_none(), "{bad:?}");
    }
}

/// An update URL starts with `http://` or `https://` and holds printable characters only.
#[test]
fn an_update_url_is_http_or_https_without_spaces_or_quotes() {
    let long = format!("https://{}", "p".repeat(504));
    assert_eq!(long.len(), 512);
    for good in [
        "http://a.example.invalid",
        "https://a.example.invalid/u?h=$1&i={ip}",
        &long,
    ] {
        assert!(UpdateUrl::parse(good).is_some(), "{good}");
    }
    let too_long = format!("{long}p");
    for bad in [
        "",
        "http://",
        "https://",
        "ftp://a.example.invalid",
        "a.example.invalid",
        "https://a b",
        "https://a\"b",
        "https://a;b",
        &too_long,
    ] {
        assert!(UpdateUrl::parse(bad).is_none(), "{bad:?}");
    }
}

/// An interval is at least a minute and keeps every part inside its range.
#[test]
fn an_interval_is_a_minute_or_more_within_its_parts() {
    for (days, hours, minutes, seconds) in [(0, 0, 1, 0), (365, 23, 59, 59), (1, 0, 0, 0)] {
        assert!(
            Interval::new(days, hours, minutes, seconds).is_some(),
            "{days} {hours} {minutes} {seconds}"
        );
    }
    for (days, hours, minutes, seconds) in [
        (0, 0, 0, 0),
        (0, 0, 0, 59),
        (366, 0, 0, 0),
        (0, 24, 0, 0),
        (0, 0, 60, 0),
        (0, 0, 0, 60),
    ] {
        assert!(
            Interval::new(days, hours, minutes, seconds).is_none(),
            "{days} {hours} {minutes} {seconds}"
        );
    }
}
