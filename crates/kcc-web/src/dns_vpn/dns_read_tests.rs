//! The DNS read model over configured trees of the real and the earlier shapes.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code is not rendered API documentation and fails by assertion or error"
)]
use kcc_domain::{
    DomainError,
    dns::{DnsConfiguration, DnsProxyState},
};
use serde_json::{Value, json};

use super::DnsState;

/// The state of the configuration `config`.
fn holding(config: Value) -> DnsState {
    let parsed: DnsConfiguration = serde_json::from_value(config).unwrap_or_default();
    DnsState::new("test", DnsProxyState::default(), parsed)
}

/// Todo 32: the lists, records and routes of a 5.1.10 router and of one-object and
/// list-of-rows trees become rows; the filtering trees keep their members.
#[test]
fn configured_trees_become_rows() -> Result<(), DomainError> {
    let state = holding(json!({
        "dns-proxy": {"route": [{"group": "list-1", "interface": "Wireguard0",
            "gateway": "198.51.100.1", "auto": true, "reject": "true", "comment": "",
            "index": "0123456789abcdef0123456789abcdef"}],
            "filter": {"engine": "public", "profile": [{"name": "kids"}],
                "assign": {"host": [{"host": "02:00:00:00:11:01", "profile": "kids"}]}}},
        "ip": {"host": {"domain": "nas.home", "address": "192.0.2.10"}},
        "object-group": {"fqdn": {
            "list-1": {"description": "one", "include": [{"address": "a.example"}]},
            "list-2": {"exclude": "cdn.example"}
        }}
    }));

    let records: Vec<_> = state
        .records()?
        .into_iter()
        .map(|record| (record.domain, record.address))
        .collect();
    let lists: Vec<_> = state
        .lists()?
        .into_iter()
        .map(|list| {
            (
                list.name,
                list.description,
                list.include.len(),
                list.exclude.len(),
            )
        })
        .collect();
    let routes: Vec<_> = state
        .routes()?
        .into_iter()
        .map(|route| (route.group, route.interface, route.auto, route.reject))
        .collect();
    assert_eq!(
        records,
        [("nas.home".to_owned(), "192.0.2.10".to_owned())],
        "one object is one record"
    );
    assert_eq!(
        lists,
        [
            ("list-1".to_owned(), Some("one".to_owned()), 1, 0),
            ("list-2".to_owned(), None, 0, 1)
        ],
        "a map keyed by name, entries as objects or one text"
    );
    assert_eq!(
        routes,
        [(
            "list-1".to_owned(),
            Some("Wireguard0".to_owned()),
            true,
            true
        )]
    );
    assert_eq!(state.engine().as_deref(), Some("public"), "engine");
    assert_eq!(state.profiles().len(), 1, "profiles");
    assert_eq!(
        state
            .host_filters()
            .first()
            .map(|row| (row.host.as_str(), row.name.as_str())),
        Some(("02:00:00:00:11:01", "kids")),
        "assignment"
    );
    assert_eq!(state.intercept(), None, "not reported");
    let rows = holding(json!({"object-group": {"fqdn": [{"name": "list-3"}]}}));
    assert_eq!(rows.lists()?.len(), 1, "a list of rows naming themselves");
    Ok(())
}

/// Todo 32: a row in another shape fails the read, naming its path and never its value.
#[test]
fn a_row_in_another_shape_fails_the_read() {
    for config in [
        json!({"object-group": {"fqdn": {"list-1": {"include": [7_i32]}}}}),
        json!({"object-group": {"fqdn": {"list-1": {"include": [{"domain": "planted-entry"}]}}}}),
        json!({"ip": {"host": ["planted-host"]}}),
        json!({"dns-proxy": {"route": [{"interface": "planted-interface"}]}}),
        json!({"dns-proxy": {"route": [{"group": "list-1", "auto": "planted-flag"}]}}),
    ] {
        let state = holding(config.clone());
        let error = [
            state.records().err(),
            state.lists().err(),
            state.routes().err(),
        ]
        .into_iter()
        .flatten()
        .next();

        let said = error.as_ref().map_or_default(ToString::to_string);
        assert!(
            matches!(error, Some(DomainError::UnreadableAnswer(_))),
            "{config}: {said}"
        );
        assert!(!said.contains("planted"), "{said}");
    }
}

/// The captured shape of the client filters: `assign.host` is an object whose `preset` and
/// `profile` members list `{host, preset|profile}` rows; each row is the client's own.
#[test]
fn the_captured_client_filters_are_listed_by_kind() {
    let state = holding(json!({"dns-proxy": {"filter": {"assign": {"host": {
        "preset": [
            {"host": "02:00:00:00:11:01", "preset": "preset-1"},
            {"host": "02:00:00:00:11:02", "preset": "preset-1"}
        ],
        "profile": [{"host": "02:00:00:00:11:03", "profile": "kids"}]
    }}}}}));

    let rows: Vec<(String, String, String)> = state
        .host_filters()
        .into_iter()
        .map(|row| (row.host, format!("{:?}", row.kind), row.name))
        .collect();

    assert_eq!(
        rows,
        [
            (
                "02:00:00:00:11:01".to_owned(),
                "Preset".to_owned(),
                "preset-1".to_owned()
            ),
            (
                "02:00:00:00:11:02".to_owned(),
                "Preset".to_owned(),
                "preset-1".to_owned()
            ),
            (
                "02:00:00:00:11:03".to_owned(),
                "Profile".to_owned(),
                "kids".to_owned()
            ),
        ]
    );
}
