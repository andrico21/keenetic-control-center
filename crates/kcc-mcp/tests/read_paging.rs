//! Curated reads at real sizes: a cut result keeps its envelope, counts what it dropped and
//! names the next position, and the read tools page through every row.
extern crate alloc;

#[expect(
    dead_code,
    reason = "the shared MCP session support; this suite needs part of it"
)]
#[path = "support/lab.rs"]
mod lab;

#[path = "support/read_pages.rs"]
mod read_pages;

#[path = "support/read_cut_limits.rs"]
mod read_cut_limits;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "acceptance assertions establish the paging contract"
)]
mod tests {
    use kcc_testkit::{FakeRouter, model::Profile};
    use serde_json::{Map, Value, json};

    use crate::{
        lab::{Lab, TestResult, admin},
        read_pages::{
            CAP, clients_router, components_router, distinct, dns_proxy_router, rows, walk,
        },
    };

    /// The first page of a list over the cap: `op`, a prefix of rows, the whole list's
    /// `total`, `kept` and the next cursor.
    fn assert_first_cut(page: &Value, op: &str, total: usize) -> TestResult {
        let kept = rows(page)?.len();
        assert_eq!(page.get("op"), Some(&json!(op)), "op dropped");
        assert!(kept > 0 && kept < total, "{kept} of {total} rows kept");
        assert_eq!(page.get("kept"), Some(&json!(kept)));
        assert_eq!(page.get("total"), Some(&json!(total)));
        assert_eq!(page.get("truncated"), Some(&json!(true)));
        assert_eq!(page.get("next_cursor"), Some(&json!(kept.to_string())));
        Ok(())
    }

    /// The last page of a walk is complete: no cut members and no next position.
    fn assert_last_complete(pages: &[Value]) -> TestResult {
        let last = pages.last().ok_or("no page")?;
        for member in ["truncated", "next_cursor", "kept", "bytes"] {
            assert_eq!(last.get(member), None, "{member} on the last page");
        }
        Ok(())
    }

    /// Todo 30: a full 200-row NAT page over the 32 KiB default keeps `op`, its offset and
    /// total, some rows and the next offset; following it as `offset` visits all 450 rows
    /// of the fake once.
    #[tokio::test]
    async fn nat_sessions_over_the_cap_reach_every_row_by_offset() -> TestResult {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        let arguments = json!({"host":"lab-1","op":"sessions"});
        let pages = walk(&lab, "kcc_nat_read", &arguments, "offset").await?;
        let first = pages.first().ok_or("no page")?;
        assert_first_cut(first, "sessions", 450)?;
        assert_eq!(first.pointer("/value/offset"), Some(&json!(0_u32)));
        assert_eq!(first.pointer("/value/total"), Some(&json!(450_u32)));
        assert_eq!(distinct(&pages, "sport")?.len(), 450);
        assert_last_complete(&pages)?;
        lab.stop().await
    }

    /// Todo 30: the NAT sessions read pages by `cursor` too, and every page names the next.
    #[tokio::test]
    async fn nat_sessions_reach_every_row_by_cursor() -> TestResult {
        let fake = FakeRouter::builder(Profile::default()).build()?;
        let lab = Lab::start(vec![("lab-1", fake)], admin()).await?;
        let arguments = json!({"host":"lab-1","op":"sessions","cursor":"0","limit":100_u16});
        let pages = walk(&lab, "kcc_nat_read", &arguments, "cursor").await?;
        assert_eq!(distinct(&pages, "sport")?.len(), 450);
        assert!(pages.len() >= 5, "{} pages", pages.len());
        assert_last_complete(&pages)?;
        lab.stop().await
    }

    /// Todo 30: 246 clients over the cap answer a counted first page, and the cursor
    /// reaches every client once.
    #[tokio::test]
    async fn clients_over_the_cap_reach_every_client() -> TestResult {
        let lab = Lab::start(vec![("lab-1", clients_router(246, &Map::new())?)], admin()).await?;
        let arguments = json!({"host":"lab-1","op":"list"});
        let pages = walk(&lab, "kcc_clients_read", &arguments, "cursor").await?;
        assert_first_cut(pages.first().ok_or("no page")?, "list", 246)?;
        assert_eq!(distinct(&pages, "mac")?.len(), 246);
        assert_last_complete(&pages)?;
        lab.stop().await
    }

    /// Todo 30: 105 components of the real size answer a counted first page, and the
    /// cursor reaches every component once.
    #[tokio::test]
    async fn components_over_the_cap_reach_every_component() -> TestResult {
        let lab = Lab::start(vec![("lab-1", components_router(105)?)], admin()).await?;
        let arguments = json!({"host":"lab-1","op":"list"});
        let pages = walk(&lab, "kcc_components_read", &arguments, "cursor").await?;
        assert_first_cut(pages.first().ok_or("no page")?, "list", 105)?;
        assert_eq!(distinct(&pages, "name")?.len(), 105);
        for page in &pages {
            assert_eq!(page.get("total"), Some(&json!(105_u32)), "total of a page");
        }
        assert_last_complete(&pages)?;
        lab.stop().await
    }

    /// Todo 30: an object answer whose list the read does not page, over the cap, is cut
    /// without a `next_cursor`.
    ///
    /// It reports `truncated`, `bytes`, `total` and `kept`, with or without a cursor: a
    /// client following a next position would never leave the first rows.
    #[tokio::test]
    async fn an_unpaged_object_over_the_cap_offers_no_next_cursor() -> TestResult {
        let lab = Lab::start(vec![("lab-1", dns_proxy_router(40)?)], admin()).await?;
        for arguments in [
            json!({"host":"lab-1","op":"dns_proxy"}),
            json!({"host":"lab-1","op":"dns_proxy","cursor":"33"}),
        ] {
            let reply = lab.call("kcc_dns_read", arguments, false).await?;
            let page = reply.value()?;
            let kept = page
                .pointer("/value/proxy-list")
                .and_then(Value::as_array)
                .ok_or("proxy-list kept")?
                .len();
            assert!(kept > 0 && kept < 40, "{kept} rows");
            assert!(page.to_string().len() <= CAP, "page over the cap");
            assert_eq!(page.get("kept"), Some(&json!(kept)));
            assert_eq!(page.get("total"), Some(&json!(40_u32)));
            assert_eq!(page.get("truncated"), Some(&json!(true)));
            assert!(page.get("bytes").is_some_and(Value::is_u64), "{page}");
            assert_eq!(page.get("next_cursor"), None, "{page}");
        }
        lab.stop().await
    }

    /// Todo 30: a read that fits the cap answers exactly `{op, value}`, as before.
    #[tokio::test]
    async fn a_complete_answer_carries_no_cut_members() -> TestResult {
        let lab = Lab::start(vec![("lab-1", clients_router(3, &Map::new())?)], admin()).await?;
        let reply = lab
            .call(
                "kcc_clients_read",
                json!({"host":"lab-1","op":"list"}),
                false,
            )
            .await?;
        let keys: Vec<_> = reply.value()?.as_object().ok_or("object")?.keys().collect();
        assert_eq!(keys, ["op", "value"]);
        lab.stop().await
    }
}
