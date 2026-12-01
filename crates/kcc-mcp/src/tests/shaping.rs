//! Result truncation: what a cut result keeps and what it signals.

use core::error::Error;

use kcc_app::settings::{McpConfig, PrivacyConfig};
use serde_json::{Value, json};

use super::fixture::Fixture;
use crate::support::{shape::shape, truncate::Shaping};

/// A failure reply whose bulky array exceeds `cap`.
fn oversized_failure() -> Value {
    json!({
        "error": "management_applied_fail_safe_armed",
        "message": "the fail-safe timer is armed",
        "field": "interface",
        "unsaved": true,
        "persists_immediately": false,
        "audit_pending": true,
        "request_id": "request",
        "items": (0..200).map(|index| json!({"index": index, "text": "x".repeat(40)})).collect::<Vec<_>>()
    })
}

/// E-04: a truncated failure keeps its code, message, field and flags; only the bulky array
/// is cut, the cut is flagged, and a tool without a cursor input gets no cursor.
#[tokio::test]
async fn truncated_failure_keeps_codes_and_cuts_only_the_array() -> Result<(), Box<dyn Error>> {
    let mut config = McpConfig::default();
    config.max_result_bytes = 1024;
    let fixture = Fixture::spawn(config, PrivacyConfig::default()).await?;
    let text = shape(
        fixture.server(),
        oversized_failure(),
        Shaping::new(Some("request")),
    )
    .map_err(|error| format!("shape failed: {error:?}"))?;
    assert!(text.len() <= 1024, "{} bytes", text.len());
    let value: Value = serde_json::from_str(&text)?;
    for (key, expected) in oversized_failure()
        .as_object()
        .ok_or("object")?
        .iter()
        .filter(|(key, _value)| *key != "items")
    {
        assert_eq!(value.get(key), Some(expected), "{key} in {value}");
    }
    assert_eq!(value.get("truncated"), Some(&Value::Bool(true)));
    assert_eq!(value.get("next_cursor"), None);
    let kept = value
        .get("items")
        .and_then(Value::as_array)
        .ok_or("items kept")?;
    assert!(!kept.is_empty() && kept.len() < 200, "{} items", kept.len());
    fixture.shutdown().await?;
    Ok(())
}

/// E-04: a reply that is not an array but too big still says it was truncated and keeps
/// its scalar members.
#[tokio::test]
async fn truncated_object_keeps_scalars_and_flags_the_cut() -> Result<(), Box<dyn Error>> {
    let mut config = McpConfig::default();
    config.max_result_bytes = 256;
    let fixture = Fixture::spawn(config, PrivacyConfig::default()).await?;
    let reply = json!({"job_id": "job-1", "status": "done", "log": "y".repeat(4096)});
    let text = shape(fixture.server(), reply, Shaping::new(Some("request")))
        .map_err(|error| format!("shape failed: {error:?}"))?;
    let value: Value = serde_json::from_str(&text)?;
    assert_eq!(value.get("job_id"), Some(&json!("job-1")), "{value}");
    assert_eq!(value.get("status"), Some(&json!("done")), "{value}");
    assert_eq!(value.get("truncated"), Some(&Value::Bool(true)));
    assert_eq!(value.get("log"), None);
    fixture.shutdown().await?;
    Ok(())
}

/// E-04: a cut page of a tool with a `cursor` input names the real next offset: the
/// offset of the page plus the items kept.
#[tokio::test]
async fn truncated_page_names_the_next_offset() -> Result<(), Box<dyn Error>> {
    let mut config = McpConfig::default();
    config.max_result_bytes = 1024;
    let fixture = Fixture::spawn(config, PrivacyConfig::default()).await?;
    let shaping = Shaping::new(Some("request")).with_input(&[], Some(40));
    let text = shape(fixture.server(), oversized_failure(), shaping)
        .map_err(|error| format!("shape failed: {error:?}"))?;
    let value: Value = serde_json::from_str(&text)?;
    let kept = value
        .get("items")
        .and_then(Value::as_array)
        .ok_or("items kept")?
        .len();
    assert_eq!(
        value.get("next_cursor"),
        Some(&json!((40 + kept).to_string())),
        "{value}"
    );
    fixture.shutdown().await?;
    Ok(())
}

/// `value` shaped under a `cap`-byte budget for a call paging from `cursor`.
pub(super) async fn cut_at(
    value: Value,
    cap: u32,
    cursor: Option<usize>,
) -> Result<Value, Box<dyn Error>> {
    let mut config = McpConfig::default();
    config.max_result_bytes = cap;
    let fixture = Fixture::spawn(config, PrivacyConfig::default()).await?;
    let shaping = Shaping::new(Some("request")).with_input(&[], cursor);
    let text = shape(fixture.server(), value, shaping)
        .map_err(|error| format!("shape failed: {error:?}"))?;
    assert!(text.len() <= usize::try_from(cap)?, "{} bytes", text.len());
    fixture.shutdown().await?;
    Ok(serde_json::from_str(&text)?)
}

/// `count` list items of about 150 encoded bytes each.
pub(super) fn rows(count: usize) -> Vec<Value> {
    (0..count)
        .map(|index| json!({"index": index, "text": "r".repeat(120)}))
        .collect()
}

/// Todo 30: a cut `{op, value:{offset,total,rows}}` page keeps `op`, the page's offset and
/// total, a prefix of its rows, and adds `total`, `kept`, `bytes` and the next offset.
#[tokio::test]
async fn cut_keeps_the_envelope_of_a_sessions_page() -> Result<(), Box<dyn Error>> {
    let whole = json!({"op": "sessions", "value": {"offset": 200_u32, "total": 450_u32, "rows": rows(200)}});
    let full = whole.to_string().len();
    let value = cut_at(whole, 4096, Some(0)).await?;
    assert_eq!(value.get("op"), Some(&json!("sessions")), "{value}");
    assert_eq!(
        value.pointer("/value/offset"),
        Some(&json!(200_u32)),
        "{value}"
    );
    assert_eq!(
        value.pointer("/value/total"),
        Some(&json!(450_u32)),
        "{value}"
    );
    let kept = value
        .pointer("/value/rows")
        .and_then(Value::as_array)
        .ok_or("rows kept")?
        .len();
    assert!(kept > 0 && kept < 200, "{kept} rows");
    assert_eq!(value.get("kept"), Some(&json!(kept)), "{value}");
    assert_eq!(value.get("total"), Some(&json!(450_u32)), "{value}");
    assert_eq!(
        value.get("next_cursor"),
        Some(&json!((200 + kept).to_string()))
    );
    assert_eq!(value.get("truncated"), Some(&json!(true)));
    assert_eq!(value.get("bytes"), Some(&json!(full)));
    Ok(())
}

/// Todo 30: a cut `{op, value:[...]}` list keeps `op` and a prefix of `value`, counts the
/// whole list and the kept items, and names the next offset of a paging call.
#[tokio::test]
async fn cut_keeps_the_envelope_of_a_list() -> Result<(), Box<dyn Error>> {
    let value = cut_at(json!({"op": "list", "value": rows(100)}), 4096, Some(30)).await?;
    assert_eq!(value.get("op"), Some(&json!("list")), "{value}");
    let page = value
        .get("value")
        .and_then(Value::as_array)
        .ok_or("items kept")?;
    assert_eq!(
        page.first(),
        Some(&json!({"index": 0_usize, "text": "r".repeat(120)}))
    );
    let kept = page.len();
    assert!(kept > 0 && kept < 100, "{kept} items");
    assert_eq!(value.get("kept"), Some(&json!(kept)), "{value}");
    assert_eq!(value.get("total"), Some(&json!(100_u32)), "{value}");
    assert_eq!(
        value.get("next_cursor"),
        Some(&json!((30 + kept).to_string()))
    );
    Ok(())
}

/// Todo 30: a cut top-level array (the shape of the fleet and catalog tools) still works
/// and is counted the same way.
#[tokio::test]
async fn cut_of_a_top_level_array_counts_its_items() -> Result<(), Box<dyn Error>> {
    let value = cut_at(oversized_failure(), 1024, Some(0)).await?;
    let kept = value
        .get("items")
        .and_then(Value::as_array)
        .ok_or("items kept")?
        .len();
    assert_eq!(value.get("kept"), Some(&json!(kept)), "{value}");
    assert_eq!(value.get("total"), Some(&json!(200_u32)), "{value}");
    assert_eq!(value.get("next_cursor"), Some(&json!(kept.to_string())));
    Ok(())
}

/// Todo 30: an over-cap object or string `value` keeps `op` and says it was cut and how
/// big the whole answer was.
#[tokio::test]
async fn cut_of_an_object_or_string_value_keeps_op_and_the_size() -> Result<(), Box<dyn Error>> {
    let members = (0_u32..40)
        .map(|index| (format!("If{index}"), json!({"text": "i".repeat(100)})))
        .collect::<serde_json::Map<_, _>>();
    for (op, whole) in [
        ("list", json!({"op": "list", "value": members})),
        (
            "system_log",
            json!({"op": "system_log", "value": "l".repeat(5000)}),
        ),
    ] {
        let full = whole.to_string().len();
        let value = cut_at(whole, 1024, Some(0)).await?;
        assert_eq!(value.get("op"), Some(&json!(op)), "{value}");
        assert_eq!(value.get("truncated"), Some(&json!(true)), "{value}");
        assert_eq!(value.get("bytes"), Some(&json!(full)), "{value}");
        assert_eq!(value.get("value"), None, "{value}");
    }
    Ok(())
}

/// Todo 30: a result whose kept scalars alone exceed the cap is still refused.
#[tokio::test]
async fn cut_refuses_scalars_over_the_cap() -> Result<(), Box<dyn Error>> {
    let mut config = McpConfig::default();
    config.max_result_bytes = 1024;
    let fixture = Fixture::spawn(config, PrivacyConfig::default()).await?;
    let whole = json!({"op": "list", "message": "m".repeat(2048), "value": rows(10)});
    let shaped = shape(fixture.server(), whole, Shaping::new(Some("request")));
    assert!(shaped.is_err(), "{shaped:?}");
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 30: `fields` keeps only the named members of the rows inside a `value` object.
#[tokio::test]
async fn fields_reach_the_rows_of_a_value_object() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::spawn(McpConfig::default(), PrivacyConfig::default()).await?;
    let fields = ["index".to_owned()];
    let whole =
        json!({"op": "sessions", "value": {"offset": 0_u32, "total": 3_u32, "rows": rows(3)}});
    let shaping = Shaping::new(Some("request")).with_input(&fields, None);
    let text = shape(fixture.server(), whole, shaping)
        .map_err(|error| format!("shape failed: {error:?}"))?;
    fixture.shutdown().await?;
    let value: Value = serde_json::from_str(&text)?;
    assert_eq!(
        value.pointer("/value/rows"),
        Some(&json!([{"index": 0_usize}, {"index": 1_usize}, {"index": 2_usize}]))
    );
    assert_eq!(value.pointer("/value/total"), Some(&json!(3_u32)));
    Ok(())
}
