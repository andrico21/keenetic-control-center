//! Storage on the answers a real router gives: one row per medium listing its partitions,
//! and the USB devices keyed under `device`.

use kcc_i18n::{format, keys, locale::Locale};
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::{Value, json};

use crate::support::{
    outcome::TestResult,
    page::{body_rows, en, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/system/storage";

/// The real-shape `show media` fixture.
const MEDIA: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-media.json");

/// The real-shape `show usb` fixture.
const USB: &str = include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-usb.json");

/// The table body rows of the storage page, read by a viewer, when the router answers
/// `media` and the real-shape `show usb`.
async fn rows_of(media: Value) -> TestResult<Vec<Vec<String>>> {
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("media", media)
        .show_fixture("usb", serde_json::from_str(USB)?)
        .reached_directly()
        .build()?;
    let fixture = Fixture::with_router(fake).await?;
    let viewer = fixture.login("viewer").await?;
    let page = text(fixture.get(PAGE, &viewer).await?).await?;
    Ok(body_rows(&page))
}

/// The rows whose first cell is `id`.
fn rows_named<'rows>(rows: &'rows [Vec<String>], id: &str) -> Vec<&'rows Vec<String>> {
    rows.iter()
        .filter(|row| row.first().map(String::as_str) == Some(id))
        .collect()
}

/// The non-empty lines of `cell`, trimmed.
fn lines(cell: Option<&String>) -> Vec<&str> {
    cell.map_or_default(|text| {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect()
    })
}

/// Todo 18: the captured medium is one row with its partition's label, filesystem and
/// sizes, and the captured USB device is listed by its key as connected.
#[tokio::test]
async fn the_real_media_and_usb_answers_render_their_rows() -> TestResult {
    let rows = rows_of(serde_json::from_str(MEDIA)?).await?;

    let expected = vec![
        "FlashStorage".to_owned(),
        "volume-1".to_owned(),
        "ubifs".to_owned(),
        format::bytes(Locale::En, 0x40_0000),
        format::bytes(Locale::En, 0x10_0000),
    ];
    assert_eq!(rows_named(&rows, "FlashStorage"), [&expected], "{rows:?}");
    let devices = rows_named(&rows, "1-1");
    let device = devices.first().ok_or("the USB row")?;
    assert_eq!(devices.len(), 1, "{rows:?}");
    assert_eq!(device.last(), Some(&en(keys::WEB_SYSTEM_STORAGE_CONNECTED)));
    Ok(())
}

/// Todo 18: a medium with two partitions is one row whose cells list each partition's
/// label, filesystem and sizes, in partition order.
#[tokio::test]
async fn a_medium_with_two_partitions_is_one_row() -> TestResult {
    let media = json!({"Media1": {"bus": "usb", "partition": {
        "Partition1": {"id": "Partition1", "label": "volume-2", "fstype": "ext4", "total": "2048", "free": "1024"},
        "Partition2": {"id": "Partition2", "label": "volume-3", "fstype": "swap", "total": "4096", "free": "0"}
    }}});

    let rows = rows_of(media).await?;

    let medium = rows_named(&rows, "Media1");
    assert_eq!(medium.len(), 1, "{rows:?}");
    let row = medium.first().ok_or("the medium row")?;
    let size = |bytes| format::bytes(Locale::En, bytes);
    let (small, large, half, none) = (size(2048), size(4096), size(1024), size(0));
    assert_eq!(lines(row.get(1)), ["volume-2", "volume-3"]);
    assert_eq!(lines(row.get(2)), ["ext4", "swap"]);
    assert_eq!(lines(row.get(3)), [small.as_str(), large.as_str()]);
    assert_eq!(lines(row.get(4)), [half.as_str(), none.as_str()]);
    Ok(())
}
