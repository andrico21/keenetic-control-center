//! The assumed shapes of the monitoring answers and the bounds on them.

use serde_json::Value;

use super::{MAX_POINTS, MAX_ROWS, Point, Ranking, Series, Window};
use crate::DomainError;

/// `text` as the router's JSON answer.
fn answer(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

/// The series of `text`, empty when it does not decode.
fn series(text: &str) -> Series {
    Series::decode(&answer(text)).unwrap_or_default()
}

/// A list of `count` samples `{"t": at, "v": 1}` as JSON text.
fn samples(count: usize) -> String {
    let rows: Vec<String> = (0..count)
        .map(|at| format!(r#"{{"t": {at}, "v": 1}}"#))
        .collect();
    format!("[{}]", rows.join(","))
}

#[test]
fn a_point_is_read_from_an_object_a_pair_or_a_bare_number() {
    let found = series(
        r#"{"data": [{"t": 10, "v": 1.5}, {"time": "20", "value": "2"}, {"t": 30, "rxspeed": 3}, [40, 4], 5]}"#,
    );

    let value_of = |index: usize| found.points.get(index).copied();
    assert_eq!(
        value_of(0),
        Some(Point {
            time: Some(10),
            value: Some(1)
        })
    );
    assert_eq!(
        value_of(1).map(|point| (point.time, point.value)),
        Some((Some(20), Some(2)))
    );
    assert_eq!(
        value_of(2).map(|point| (point.time, point.value)),
        Some((Some(30), Some(3)))
    );
    assert_eq!(
        value_of(3).map(|point| (point.time, point.value)),
        Some((Some(40), Some(4)))
    );
    assert_eq!(
        value_of(4).map(|point| (point.time, point.value)),
        Some((None, Some(5)))
    );
    assert_eq!((found.total, found.skipped), (5, 0));
}

#[test]
fn a_row_that_is_no_sample_is_counted_and_never_shown() {
    let found = series(r#"[{"t": 1, "v": 2}, null, true, [1, 2, 3], {"label": "x"}]"#);

    assert_eq!((found.points.len(), found.total, found.skipped), (1, 5, 4));
}

#[test]
fn a_series_the_router_does_not_keep_is_empty_and_a_scalar_is_refused() {
    assert_eq!(series("{}"), Series::default());
    assert_eq!(series("[]"), Series::default());
    for scalar in [r#""text""#, "7", "null", "true"] {
        assert!(matches!(
            Series::decode(&answer(scalar)),
            Err(DomainError::InvalidResponse)
        ));
    }
}

#[test]
fn a_series_keeps_the_newest_points_and_reports_how_many_the_router_listed() {
    let listed = MAX_POINTS + 7;

    let found = series(&samples(listed));

    assert_eq!((found.points.len(), found.total), (MAX_POINTS, listed));
    assert_eq!(found.points.first().and_then(|point| point.time), Some(7));
}

#[test]
fn a_ranking_row_keeps_its_identity_and_every_number() {
    let found = Ranking::decode(&answer(
        r#"{"host": [{"mac": "m", "name": "n", "ip": "a", "rxbytes": 5, "txbytes": "6", "link": "up"}, "not a row"]}"#,
    ))
    .unwrap_or_default();

    assert_eq!((found.total, found.rows.len()), (2, 1));
    let first = found.rows.first();
    assert_eq!(first.and_then(|rank| rank.mac.as_deref()), Some("m"));
    assert_eq!(first.and_then(|rank| rank.name.as_deref()), Some("n"));
    assert_eq!(first.and_then(|rank| rank.ip.as_deref()), Some("a"));
    assert_eq!(
        first.and_then(|rank| rank.values.get("txbytes").copied()),
        Some(6)
    );
    assert_eq!(first.map(|rank| rank.values.len()), Some(2));
}

#[test]
fn a_ranking_is_bounded_and_an_empty_or_scalar_answer_is_handled() {
    let listed = MAX_ROWS + 3;
    let rows: Vec<String> = (0..listed)
        .map(|at| format!(r#"{{"rxbytes": {at}}}"#))
        .collect();

    let found = Ranking::decode(&answer(&format!("[{}]", rows.join(",")))).unwrap_or_default();

    assert_eq!((found.rows.len(), found.total), (MAX_ROWS, listed));
    assert_eq!(
        Ranking::decode(&answer("{}")).unwrap_or_default(),
        Ranking::default()
    );
    assert!(matches!(
        Ranking::decode(&answer(r#""text""#)),
        Err(DomainError::InvalidResponse)
    ));
}

#[test]
fn a_window_asks_for_its_attribute_in_lower_case_and_its_detail_as_a_keyword() {
    let asked = Window::new("RxSpeed", Some(2)).arguments();

    assert_eq!(
        Value::Object(asked),
        answer(r#"{"attribute": "rxspeed", "detail": "2"}"#)
    );
    assert_eq!(Window::new("load", None).arguments().len(), 1);
}
