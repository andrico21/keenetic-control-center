//! A cut result names a next position only where following it advances, and keeps nothing
//! around its rows but scalars.

use core::error::Error;

use serde_json::{Value, json};

use super::shaping::{cut_at, rows};

/// The items of the array at `pointer` in a cut result.
fn items<'value>(value: &'value Value, pointer: &str) -> Result<&'value [Value], Box<dyn Error>> {
    Ok(value
        .pointer(pointer)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("no array at {pointer} in {value}"))?
        .as_slice())
}

/// Todo 30: the cut of an object `value` whose list the read does not page offers no
/// `next_cursor`.
///
/// It reports `truncated`, `bytes`, `total` and `kept`, whatever cursor the call carries: a
/// client following one would receive the same first rows again.
#[tokio::test]
async fn cut_of_an_unpaged_object_offers_no_next_cursor() -> Result<(), Box<dyn Error>> {
    for cursor in [None, Some(0), Some(7)] {
        let whole = json!({"op": "dns_proxy", "value": {"zz": rows(200)}});
        let full = whole.to_string().len();
        let value = cut_at(whole, 4096, cursor).await?;
        let kept = items(&value, "/value/zz")?.len();
        assert!(kept > 0 && kept < 200, "{kept} rows");
        assert_eq!(value.get("kept"), Some(&json!(kept)), "{value}");
        assert_eq!(value.get("total"), Some(&json!(200_u32)), "{value}");
        assert_eq!(value.get("truncated"), Some(&json!(true)), "{value}");
        assert_eq!(value.get("bytes"), Some(&json!(full)), "{value}");
        assert_eq!(
            value.get("next_cursor"),
            None,
            "next_cursor of a cut at cursor {cursor:?}"
        );
    }
    Ok(())
}

/// Todo 30: a cut starting from the saturated position never reports a next position
/// that does not advance, and a cut that keeps rows names no `oversized_row`.
#[tokio::test]
async fn cut_never_offers_a_next_cursor_that_does_not_advance() -> Result<(), Box<dyn Error>> {
    let whole = json!({"op": "list", "value": rows(100)});
    let value = cut_at(whole, 4096, Some(usize::MAX)).await?;
    let kept = items(&value, "/value")?.len();
    assert!(kept > 0 && kept < 100, "{kept} rows");
    assert_eq!(value.get("next_cursor"), None, "next_cursor of {kept} rows");
    assert_eq!(
        value.get("oversized_row"),
        None,
        "oversized_row of {kept} rows"
    );
    Ok(())
}

/// Todo 30: of a top-level array and a `value` array, the bulkier one is kept, in either
/// order.
#[tokio::test]
async fn cut_keeps_the_bulkier_of_a_top_level_and_a_value_array() -> Result<(), Box<dyn Error>> {
    let page = |count: usize| json!({"offset": 0_u32, "total": count, "rows": rows(count)});
    let top = cut_at(
        json!({"op": "list", "items": rows(300), "value": page(10)}),
        4096,
        Some(0),
    )
    .await?;
    assert!(!items(&top, "/items")?.is_empty(), "{top}");
    assert_eq!(top.get("value"), None, "{top}");
    let inner = cut_at(
        json!({"op": "list", "items": rows(10), "value": page(300)}),
        4096,
        Some(0),
    )
    .await?;
    assert!(!items(&inner, "/value/rows")?.is_empty(), "{inner}");
    assert_eq!(inner.get("items"), None, "{inner}");
    Ok(())
}

/// Todo 30: of two arrays in one `value` object the bulkier one is kept, and the other
/// does not appear.
#[tokio::test]
async fn cut_keeps_the_bulkier_of_two_arrays_in_a_value_object() -> Result<(), Box<dyn Error>> {
    let whole = json!({"op": "list", "value": {"small": rows(3), "big": rows(300)}});
    let value = cut_at(whole, 4096, None).await?;
    let kept = items(&value, "/value/big")?.len();
    assert!(kept > 0 && kept < 300, "{kept} rows");
    assert_eq!(value.get("kept"), Some(&json!(kept)), "{value}");
    assert_eq!(value.pointer("/value/small"), None, "{value}");
    Ok(())
}

/// Todo 30: the object around the rows of a cut `value` keeps its scalars and nothing
/// else: no nested object and no other array.
#[tokio::test]
async fn a_value_object_cut_around_its_rows_keeps_only_its_scalars() -> Result<(), Box<dyn Error>> {
    let whole = json!({
        "op": "list",
        "value": {
            "offset": 0_u32,
            "mode": "m",
            "nested": {"a": 1_u32},
            "small": rows(2),
            "rows": rows(200)
        }
    });
    let value = cut_at(whole, 4096, Some(0)).await?;
    let members: Vec<_> = value
        .get("value")
        .and_then(Value::as_object)
        .ok_or("value object")?
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(members, ["mode", "offset", "rows"], "{value}");
    Ok(())
}

/// Todo 30: a first row larger than the cap leaves no row, says so with `oversized_row`
/// and `bytes`, and offers no next position.
#[tokio::test]
async fn cut_below_one_row_says_the_row_is_oversized() -> Result<(), Box<dyn Error>> {
    let whole = json!({"op": "list", "value": [{"text": "t".repeat(2048)}, {"index": 1_u32}]});
    let full = whole.to_string().len();
    let value = cut_at(whole, 1024, Some(0)).await?;
    assert_eq!(value.get("kept"), Some(&json!(0_u32)), "{value}");
    assert_eq!(value.get("total"), Some(&json!(2_u32)), "{value}");
    assert_eq!(value.get("truncated"), Some(&json!(true)), "{value}");
    assert_eq!(value.get("bytes"), Some(&json!(full)), "{value}");
    assert_eq!(value.get("oversized_row"), Some(&json!(true)), "{value}");
    assert_eq!(value.get("value"), Some(&json!([])), "{value}");
    assert_eq!(value.get("next_cursor"), None, "{value}");
    Ok(())
}
