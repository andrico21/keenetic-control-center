//! The committed corrections: which builds an erratum covers and what it changes.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "a test fails by panicking and is not rendered API documentation"
)]

use alloc::collections::{BTreeMap, BTreeSet};

use serde::de::Error as _;
use serde_json::Error;

use super::{Command, CommandKind, Corrections, Erratum, Provenance, Source, ValueType};

/// Corrections holding the one erratum `json`.
fn holding(json: &str) -> Result<Corrections, Error> {
    let erratum: Erratum = serde_json::from_str(json)?;
    Ok(Corrections {
        untyped: BTreeSet::new(),
        errata: BTreeMap::from([(erratum.path.clone(), erratum)]),
    })
}

/// An erratum that names the firmware lines whose manuals document the command is looked
/// for in those builds only; one that names none is looked for in every build.
#[test]
fn an_erratum_is_looked_for_in_the_builds_of_its_firmware_lines() -> Result<(), Error> {
    let scoped = holding(r#"{"path":"mws wlan ft iapp key","synopsis":"s","versions":["5.1"]}"#)?;
    let unscoped = holding(r#"{"path":"mws wlan ft iapp key","synopsis":"s"}"#)?;
    let models = BTreeSet::from(["KN-1811".to_owned()]);
    for (corrections, version, found) in [
        (&scoped, "4.3", true),
        (&scoped, "5.0", true),
        (&scoped, "5.1", false),
        (&unscoped, "4.3", false),
        (&unscoped, "5.1", false),
    ] {
        let outcome = corrections.complete(&mut BTreeMap::new(), version, &models);
        assert_eq!(outcome.is_ok(), found, "{version}");
    }
    Ok(())
}

/// A command no manual documents takes the kind and the source its erratum names.
///
/// Without a kind it is a setting: the kind decides the `no` form and whether it changes
/// settings, the source says where the syntax comes from.
#[test]
fn an_omitted_command_takes_the_kind_and_the_source_of_its_erratum() -> Result<(), Error> {
    let models = BTreeSet::from(["KN-1811".to_owned()]);
    let added = |json: &str| -> Result<Command, Error> {
        let corrections = holding(json)?;
        let mut union = BTreeMap::new();
        corrections
            .complete(&mut union, "5.2", &models)
            .map_err(|error| Error::custom(format!("{error:?}")))?;
        union
            .remove("show demo")
            .ok_or_else(|| Error::custom("the command was not added"))
    };

    let read = added(
        r#"{"path":"show demo","synopsis":"(show)> demo","arguments":{},"kind":"Show","source":"release-notes"}"#,
    )?;
    let setting = added(r#"{"path":"show demo","synopsis":"(show)> demo","arguments":{}}"#)?;

    assert_eq!(read.kind, CommandKind::Show);
    assert_eq!(read.provenance.source, Source::ReleaseNotes);
    assert!(!read.prefix_no && !read.change_settings);
    assert_eq!(setting.kind, CommandKind::Setting);
    assert_eq!(setting.provenance.source, Source::Manual);
    assert!(setting.prefix_no && setting.change_settings);
    Ok(())
}

/// A type erratum replaces the type of a documented argument and fails the build when the
/// command or the argument is gone, so it cannot outlive the row it corrects.
#[test]
fn a_type_erratum_retypes_a_documented_argument_and_names_no_stranger() -> Result<(), Error> {
    let models = BTreeSet::from(["KN-1811".to_owned()]);
    let documented = |kind: ValueType| Command {
        path: "demo".to_owned(),
        models: models.clone(),
        since: "5.2".to_owned(),
        page: 1,
        source_url: String::new(),
        provenance: Provenance::default(),
        kind: CommandKind::Setting,
        prefix_no: true,
        multiple_input: false,
        change_settings: true,
        persists_immediately: false,
        group_entry: false,
        interface_type: None,
        context: None,
        synopsis: None,
        arguments: BTreeMap::from([("group".to_owned(), kind)]),
        parse_warnings: Vec::new(),
    };
    let run = |path: &str, argument: &str| -> Result<(bool, ValueType), Error> {
        let corrections = holding(&format!(
            r#"{{"path":"{path}","types":{{"{argument}":{{"type":"String"}}}}}}"#
        ))?;
        let mut union = BTreeMap::from([("demo".to_owned(), documented(ValueType::Integer))]);
        let done = corrections.complete(&mut union, "5.2", &models).is_ok();
        let kept = union
            .get("demo")
            .and_then(|command| command.arguments.get("group"))
            .cloned()
            .ok_or_else(|| Error::custom("the argument vanished"))?;
        Ok((done, kept))
    };

    assert!(matches!(run("demo", "group")?, (true, ValueType::String)));
    assert!(matches!(run("demo", "other")?, (false, ValueType::Integer)));
    assert!(matches!(
        run("absent", "group")?,
        (false, ValueType::Integer)
    ));
    Ok(())
}

/// A corrected synopsis is used in the builds of the lines its erratum names and the manual's
/// is kept in the others; an erratum that names none corrects every build.
#[test]
fn a_synopsis_erratum_corrects_the_builds_of_its_firmware_lines() -> Result<(), Error> {
    let scoped = holding(r#"{"path":"demo","synopsis":"corrected","versions":["5.2"]}"#)?;
    let unscoped = holding(r#"{"path":"demo","synopsis":"corrected"}"#)?;

    assert_eq!(scoped.synopsis("demo", "5.2"), Some("corrected"));
    assert_eq!(scoped.synopsis("demo", "5.1"), None);
    assert_eq!(unscoped.synopsis("demo", "4.3"), Some("corrected"));
    assert_eq!(unscoped.synopsis("other", "4.3"), None);
    Ok(())
}
