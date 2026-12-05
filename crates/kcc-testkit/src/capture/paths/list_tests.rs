//! Parsing and admitting a paths file.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::{
    error::Error,
    fmt::{self, Write as _},
    str::FromStr as _,
};

use kcc_catalog::{Catalog, Risk};
use kcc_rci::version::FirmwareVersion;
use serde_json::json;

use super::{MAX_PATHS, PathList, PathsError, ReadPath};
use crate::capture::{Captured, Item, Raw, RawBody, Request, render};

/// The result of a test.
type TestResult = Result<(), Box<dyn Error>>;

/// The catalog view of a KN-1811 on 5.1.10.
fn kn1811() -> Result<Catalog, Box<dyn Error>> {
    Ok(Catalog::for_firmware_and_model(
        FirmwareVersion::from_str("5.1.10")?,
        Some("KN-1811"),
    )?)
}

/// The error of parsing `text`, which must be one.
fn refused(text: &str) -> Result<PathsError, Box<dyn Error>> {
    PathList::parse(text)
        .err()
        .ok_or_else(|| "the file was accepted".into())
}

/// The error of admitting the file `text` on the KN-1811 catalog, which must be one.
fn not_admitted(text: &str) -> Result<PathsError, Box<dyn Error>> {
    PathList::parse(text)?
        .admit(&kn1811()?)
        .err()
        .ok_or_else(|| "the list was admitted".into())
}

/// Comments and blank lines are skipped, the words are separated by one space and every
/// path keeps its line number.
#[test]
fn comments_blank_lines_and_spacing_are_normalised() -> TestResult {
    let list = PathList::parse("# wave B\n\n  show   ip   hotspot  \nshow rc mdns\n# end\n")?;
    assert_eq!(
        list.entries,
        vec![
            (3, "show ip hotspot".to_owned()),
            (4, "show rc mdns".to_owned())
        ]
    );
    Ok(())
}

/// A repeated path is refused with both line numbers, whatever the spacing.
#[test]
fn a_repeated_path_is_refused_with_both_lines() -> TestResult {
    let error = refused("show ip hotspot\n\nshow  ip hotspot\n")?;
    assert!(
        matches!(error, PathsError::Duplicate { line: 3, first: 1 }),
        "{error:?}"
    );
    Ok(())
}

/// A line over the crawler's 120 bytes, or with a character no catalog path has, is
/// refused; a line of exactly 120 bytes is read.
#[test]
fn an_over_long_line_or_another_character_is_refused() -> TestResult {
    let longest = format!("show {}", "a".repeat(115));
    assert_eq!(longest.len(), 120);
    assert!(PathList::parse(&longest).is_ok(), "120 bytes are allowed");
    for text in [
        format!("{longest}a"),
        "show rc;x".to_owned(),
        "show rc $x".to_owned(),
        "show rc\tmdns".to_owned(),
    ] {
        let error = refused(&format!("show rc mdns\n{text}\n"))?;
        assert!(
            matches!(error, PathsError::UnsafeLine { line: 2 }),
            "{error:?}"
        );
    }
    Ok(())
}

/// A `no` form is refused before the router is asked anything.
#[test]
fn a_no_form_is_refused() -> TestResult {
    let error = refused("show rc mdns\nno show version\n")?;
    assert!(matches!(error, PathsError::NoForm { line: 2 }), "{error:?}");
    Ok(())
}

/// A file without a path, and one over the count, is refused; one at the count is read.
#[test]
fn an_empty_file_and_one_over_the_count_are_refused() -> TestResult {
    let empty = refused("# a comment\n\n   \n")?;
    assert!(matches!(empty, PathsError::Empty), "{empty:?}");
    let many = |count: usize| -> Result<String, fmt::Error> {
        let mut text = String::new();
        for number in 0..count {
            writeln!(text, "show x{number}")?;
        }
        Ok(text)
    };
    assert_eq!(PathList::parse(&many(MAX_PATHS)?)?.entries.len(), MAX_PATHS);
    let over = refused(&many(MAX_PATHS.saturating_add(1))?)?;
    assert!(matches!(over, PathsError::TooMany), "{over:?}");
    Ok(())
}

/// Read paths become items named by their words, a `show rc` path a configuration read
/// and `show mws log` a started read.
#[test]
fn read_paths_become_items_named_by_their_words() -> TestResult {
    let items = PathList::parse(
        "show rc mdns\nshow ipv6 subnets\nshow rc ip traffic-shape host\nshow mws log\n",
    )?
    .admit(&kn1811()?)?;
    let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "show-rc-mdns",
            "show-ipv6-subnets",
            "show-rc-ip-traffic-shape-host",
            "show-mws-log"
        ]
    );
    let [first, second, third, started] = items.as_slice() else {
        return Err("four items".into());
    };
    for item in [first, second, third] {
        assert!(matches!(item.request, Request::Path(_)), "{item:?}");
    }
    assert!(
        matches!(started.request, Request::Continued("show/mws/log", _, _)),
        "{started:?}"
    );
    Ok(())
}

/// A path the catalog classes above a read is refused with its class and its line, whatever
/// else the list holds.
#[test]
fn a_path_above_read_is_refused_with_its_class() -> TestResult {
    for (line, class) in [
        ("system country", Risk::Write),
        ("ip http port", Risk::Management),
        ("erase", Risk::Destructive),
    ] {
        let error = not_admitted(&format!("show rc mdns\n{line}\n"))?;
        assert!(
            matches!(error, PathsError::NotRead { line: 2, class: found } if found == class),
            "{error:?}"
        );
    }
    Ok(())
}

/// A read the catalog classes as a read but a capture never sends is refused with its line:
/// the whole configuration, a radio scan and the two active tests, with or without more words.
#[test]
fn a_read_on_the_deny_list_is_refused_with_its_line() -> TestResult {
    let catalog = kn1811()?;
    for line in [
        "show running-config",
        "show startup-config",
        "show site-survey",
        "show self-test",
        "show interface cable-diagnostics",
        "show site-survey extra",
    ] {
        let error = not_admitted(&format!("show rc mdns\n{line}\n"))?;
        assert!(matches!(error, PathsError::Denied { line: 2 }), "{error:?}");
    }
    let allowed = PathList::parse("show site-surveys\nshow interface cable\n")?.admit(&catalog);
    assert!(
        !matches!(allowed, Err(PathsError::Denied { line: _ })),
        "a path that only starts like a denied one is judged by the catalog: {allowed:?}"
    );
    Ok(())
}

/// The catalog of the router's own model decides: a read of the KN-1811 on 5.1 is unknown to
/// the KN-3810 on 5.1.
#[test]
fn the_catalog_of_the_model_decides() -> TestResult {
    let list = PathList::parse("show system caption\n")?;
    assert_eq!(list.admit(&kn1811()?)?.len(), 1, "a read of the KN-1811");
    let hopper =
        Catalog::for_firmware_and_model(FirmwareVersion::from_str("5.1.10")?, Some("KN-3810"))?;
    assert!(
        matches!(list.admit(&hopper), Err(PathsError::Unknown { line: 1 })),
        "unknown to the KN-3810"
    );
    Ok(())
}

/// A path the catalog does not know is refused: a bare `show rc`, an action, an argument
/// value, an instance and a made-up word.
#[test]
fn an_unknown_path_is_refused() -> TestResult {
    for line in [
        "show rc",
        "show rc system reboot",
        "show rc interface host-1",
        "show interface stat host-1",
        "show nosuchcommand",
    ] {
        let error = not_admitted(&format!("show rc mdns\n{line}\n"))?;
        assert!(
            matches!(error, PathsError::Unknown { line: 2 }),
            "{error:?}"
        );
    }
    Ok(())
}

/// A path whose item name is one of the fixed list's is refused.
#[test]
fn the_name_of_a_fixed_item_is_refused() -> TestResult {
    for line in ["show ip hotspot", "show rc ip static"] {
        let error = not_admitted(&format!("show rc mdns\n{line}\n"))?;
        assert!(
            matches!(error, PathsError::NameTaken { line: 2 }),
            "{error:?}"
        );
    }
    Ok(())
}

/// The words of a listed path are firmware words, as the words of the fixed items' requests
/// are, so a router keyword in an answer is never taken for a name.
#[test]
fn the_words_of_a_listed_path_are_firmware_words() {
    let answer = json!({"ip": {"traffic-shape": {}}});
    let held = |request: Request| {
        let captured: Vec<Captured> = vec![(
            Item::new("item", request),
            Ok(RawBody(Raw::Json(answer.clone()))),
        )];
        render(&captured, "KN-1811", "5.1.10")
            .vocabulary
            .holds("traffic-shape")
    };
    assert!(held(Request::Path(ReadPath::new(
        "show rc ip traffic-shape host"
    ))));
    assert!(!held(Request::Get("whoami")));
}

/// A configuration read asks the words below its verb as nested keys, and only `show rc`
/// and `show sc` paths are configuration reads.
#[test]
fn a_configuration_read_asks_the_nested_subtree() {
    let rc = ReadPath::new("show rc ip traffic-shape host");
    assert_eq!(rc.config_verb(), Some("rc"));
    assert_eq!(rc.tree(), json!({"ip": {"traffic-shape": {"host": {}}}}));
    let sc = ReadPath::new("show sc mdns");
    assert_eq!(sc.config_verb(), Some("sc"));
    assert_eq!(sc.tree(), json!({"mdns": {}}));
    assert_eq!(ReadPath::new("show ipv6 subnets").config_verb(), None);
}
