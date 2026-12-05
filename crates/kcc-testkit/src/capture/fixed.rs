//! The fixed list of read-only resources, read one after the other.
//!
//! The read stops at the first failure that is not the router refusing one read (see
//! `paths::is_refusal`): a rejected session, an unexpected HTTP status, a transport error,
//! a cut-off answer. A router that refuses sign-in or drops connections is not asked again
//! for every remaining item.

use kcc_rci::RciError;

use super::{
    Captured, Connection, INTERFACE_STAT_PREFIX, Item, Raw, RawBody, Request, STREAM_ITEM,
    downloads::Downloads, fetch, file_safe, interface_ids, items, paths,
};

/// What a read of the fixed list produced.
#[derive(Debug)]
#[non_exhaustive]
pub struct Reading {
    /// Every item that was requested and read, with its answer or the router's refusal, in
    /// order.
    pub captured: Vec<Captured>,
    /// Every item left unrequested under [`Downloads::Skip`], in list order.
    pub not_requested: Vec<Item>,
    /// The item whose read failed in a way that is not the router refusing that one read, and
    /// the failure: the read stopped there, the session was signed out, and no later item
    /// was requested.
    pub stopped: Option<(Item, RciError)>,
}

/// Reads the fixed list like [`super::read_all`], except the items `downloads` does not
/// admit: they are not requested and come back in [`Reading::not_requested`].
///
/// `show interface stat` items follow `show interface`, and the session is signed out after
/// the `show log` stream item so no stream keeps running. A failure that is not the router
/// refusing the read ends the read after a best-effort sign-out and is returned in
/// [`Reading::stopped`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, every request is a read and results are only held in memory.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "callers import the function by name next to `paths::read`"
)]
pub async fn read_fixed(connection: &Connection, downloads: Downloads) -> Reading {
    let mut pending = items();
    pending.reverse();
    let mut reading = Reading {
        captured: Vec::new(),
        not_requested: Vec::new(),
        stopped: None,
    };
    while let Some(item) = pending.pop() {
        if !downloads.admits(&item.request) {
            reading.not_requested.push(item);
            continue;
        }
        let result = match fetch(connection, &item.request).await {
            Err(error) if !paths::is_refusal(&error) => {
                connection.client.logout().await;
                reading.stopped = Some((item, error));
                break;
            }
            other => other,
        };
        if item.request == Request::Show("show/interface")
            && let Ok(RawBody(Raw::Json(value))) = &result
        {
            for id in interface_ids(value).into_iter().rev() {
                pending.push(Item {
                    name: format!("{INTERFACE_STAT_PREFIX}{}", file_safe(&id)),
                    request: Request::InterfaceStat(id),
                });
            }
        }
        let stream = item.name == STREAM_ITEM;
        reading.captured.push((item, result));
        if stream {
            connection.client.logout().await;
        }
    }
    reading
}

#[cfg(test)]
mod stop_tests;
