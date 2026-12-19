//! The 5.2 catalog against what kcc's planners send: a router that reports 5.2 must not
//! refuse a write the same replayed router accepts as 5.1.

use alloc::collections::BTreeMap;

use serde_json::json;

use crate::{
    capture::TestResult,
    operations::key_of,
    outcome::Outcome,
    replay_ops::{Outcomes, replay},
    source,
    support::Fixture,
};

/// The operations that need the router part of the 5.1 catalog.
///
/// Their commands (`monitor capture interface`, `nvox`, `service nvox`) are `source: router` in
/// the 5.1 catalog; the 5.2 catalog has no router part yet, so a 5.2 router refuses them until
/// one is crawled.
const ROUTER_PART: [&str; 3] = ["Monitor/rule", "Nvox/option", "Services/set_service"];

/// Every driven operation on the replay source with its `show version` answering `release`,
/// keyed by operation and target index.
async fn outcomes_on(release: &str) -> TestResult<BTreeMap<(String, usize), Outcome>> {
    let (loaded, _name) = source()?;
    let mut version = loaded
        .json("show-version")
        .cloned()
        .ok_or("the replay source has no show version")?;
    for member in ["release", "title"] {
        if let Some(slot) = version.get_mut(member) {
            *slot = json!(release);
        }
    }
    let replay_source = loaded.with_json("show-version", version);
    let fixture = Fixture::spawn_builder(replay_source.builder()?, None).await?;
    let outcomes: Outcomes = replay(&fixture, &replay_source.rc_tree()).await?;
    fixture.shutdown().await?;
    let mut seen = BTreeMap::<String, usize>::new();
    Ok(outcomes
        .into_iter()
        .map(|replayed| {
            let key = key_of(&replayed);
            let index = seen.entry(key.clone()).or_default();
            *index = index.saturating_add(1);
            ((key, *index), replayed.outcome)
        })
        .collect())
}

/// Every operation of the replay ends the same way on a 5.2 router as on a 5.1 one, except the
/// ones that need the router part of the 5.1 catalog: the 5.2 types accept the values the
/// planners send.
#[tokio::test]
async fn the_planners_writes_validate_on_5_2_as_on_5_1() -> TestResult {
    let older = outcomes_on("5.1.10").await?;
    let newer = outcomes_on("5.2.2").await?;
    let (router_part, other): (Vec<_>, Vec<_>) = older
        .iter()
        .filter(|(key, outcome)| newer.get(*key) != Some(*outcome))
        .partition(|((operation, _index), _outcome)| ROUTER_PART.contains(&operation.as_str()));
    let differing: Vec<String> = other
        .into_iter()
        .map(|((operation, index), outcome)| {
            format!(
                "{operation} (target {index}): 5.1 {outcome:?}, 5.2 {:?}",
                newer.get(&(operation.clone(), *index))
            )
        })
        .collect();
    if older.len() < 100 || older.len() != newer.len() {
        return Err(format!("replayed {} and {} operations", older.len(), newer.len()).into());
    }
    if !differing.is_empty() {
        return Err(format!(
            "operations that end differently on 5.2:\n{}",
            differing.join("\n")
        )
        .into());
    }
    let held_back: Vec<&str> = router_part
        .iter()
        .map(|((operation, _index), _outcome)| operation.as_str())
        .collect();
    ROUTER_PART
        .into_iter()
        .find(|operation| !held_back.contains(operation))
        .map_or(Ok(()), |operation| {
            Err(
                format!("{operation} no longer needs the 5.1 router part: drop it from the list")
                    .into(),
            )
        })
}
