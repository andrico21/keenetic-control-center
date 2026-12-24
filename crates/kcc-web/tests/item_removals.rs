//! Todo 36 on the Web: a static lease, a DHCP pool and a schedule are removed with the typed
//! confirmation, the role's permission and the CSRF token; a key the router does not list is 404
//! and sends nothing, and a router that ignores a removal is reported not applied. A WireGuard
//! peer is removed with a plain confirmation and its whole public key (`peers`).

#[path = "item_removals/ambiguous.rs"]
mod ambiguous;
#[path = "item_removals/entware.rs"]
mod entware;
#[path = "item_removals/kinds.rs"]
mod kinds;
#[path = "item_removals/mesh.rs"]
mod mesh;
#[path = "item_removals/nat_collateral.rs"]
mod nat_collateral;
#[path = "item_removals/peers.rs"]
mod peers;
#[path = "item_removals/schedule_days.rs"]
mod schedule_days;
#[expect(
    dead_code,
    reason = "the shared Web UI test support; this suite needs part of it"
)]
#[path = "support/mod.rs"]
mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::slice;

    use axum::http::StatusCode;
    use kcc_i18n::{keys, locale::Locale};
    use kcc_testkit::FaultInjection;

    use crate::{
        kinds::{Kind, kinds, sent, typed},
        support::{
            outcome::TestResult,
            page::{en_with, said, text},
            web::Fixture,
        },
    };

    /// A fixture holding the items of `kind`.
    async fn holding(kind: &Kind, faults: FaultInjection) -> TestResult<Fixture> {
        let fixture = Fixture::with_faults(faults).await?;
        for line in &kind.lines {
            assert!(fixture.handle().configure(line), "{line}");
        }
        Ok(fixture)
    }

    /// The item table of the domain suite: the web cells are the routes of the Web UI.
    const ITEMS: &str = include_str!("../../kcc-domain/tests/whole_config/item_ops.txt");

    /// Todo 36: every route the item table names for the Web exists and is CSRF protected.
    ///
    /// The add and the remove of each kind refuse a post that carries no CSRF token (403) and
    /// answer a `PUT` with the token as a route that takes none (405), not as a path that is no
    /// route (404).
    #[tokio::test]
    async fn every_web_cell_of_the_item_table_is_a_protected_route() -> TestResult {
        let fixture = Fixture::new().await?;
        let admin = fixture.login("admin").await?;
        let mut problems = Vec::new();
        for line in ITEMS
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let fields: Vec<&str> = line.split(" |").map(str::trim).collect();
            let kind = fields.first().copied().unwrap_or_default();
            for cell in fields.iter().skip(3).take(2) {
                if *cell == "-" || cell.starts_with("UNMODELED: ") || cell.starts_with("DEFERRED: ")
                {
                    continue;
                }
                let path = cell
                    .replacen("r/", "/ui/r/home/", 1)
                    .replacen("a/", "/ui/admin/", 1);
                let forged = fixture
                    .post_without_token(&path, &admin, "")
                    .await?
                    .status();
                let put = fixture.put(&path, &admin).await?.status();
                if forged != StatusCode::FORBIDDEN {
                    problems.push(format!("{kind}: {path} answers {forged} without a token"));
                } else if put != StatusCode::METHOD_NOT_ALLOWED {
                    problems.push(format!("{kind}: {path} is not a route ({put} to a PUT)"));
                } else {
                    tracing::trace!(kind, path, "a protected route");
                }
            }
        }
        assert!(problems.is_empty(), "{}", problems.join("\n"));
        Ok(())
    }

    /// Todo 36: a removal runs only with the item typed back, a role that may change it and
    /// the CSRF token; it removes that item alone, reads it back and is audited.
    #[tokio::test]
    async fn each_item_is_removed_once_typed_back() -> TestResult {
        for kind in kinds() {
            let fixture = holding(&kind, FaultInjection::default()).await?;
            let operator = fixture.login("operator").await?;
            let viewer = fixture.login("viewer").await?;
            let answer = typed(&kind.typed, &kind.typed);
            let unsent = sent(fixture.handle());

            let forbidden = fixture.post(&kind.address, &viewer, &answer).await?;
            let mistyped = fixture
                .post(&kind.address, &operator, &typed(&kind.typed, "other"))
                .await?;
            let forged = fixture
                .post_without_token(&kind.address, &operator, &answer)
                .await?;
            assert_eq!(forbidden.status(), StatusCode::FORBIDDEN, "{}", kind.what);
            assert_eq!(
                mistyped.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "{}",
                kind.what
            );
            assert_eq!(forged.status(), StatusCode::FORBIDDEN, "{}", kind.what);
            assert_eq!(
                sent(fixture.handle()),
                unsent,
                "{}: nothing sent",
                kind.what
            );

            let removed = text(fixture.post(&kind.address, &operator, &answer).await?).await?;

            assert!(
                removed.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)),
                "{}: {removed}",
                kind.what
            );
            let mut new: Vec<String> = sent(fixture.handle()).split_off(unsent.len());
            // A schedule's action is removed inside its schedule's context line.
            new.retain(|line| line != "schedule night");
            assert_eq!(new.as_slice(), slice::from_ref(&kind.line), "{}", kind.what);
            assert_eq!(
                fixture.outcomes(kind.audit)?,
                ["forbidden", "validation_failed", "success"],
                "{}",
                kind.what
            );
        }
        Ok(())
    }

    /// Todo 36: an item the router does not list, or a confirmation typed for another object,
    /// is 404 and sends nothing; a viewer is not offered the dialog.
    #[tokio::test]
    async fn an_unlisted_item_is_not_found_and_nothing_is_sent() -> TestResult {
        for kind in kinds() {
            let fixture = holding(&kind, FaultInjection::default()).await?;
            let operator = fixture.login("operator").await?;
            let viewer = fixture.login("viewer").await?;
            let before = sent(fixture.handle());

            let absent = fixture
                .post(&kind.unlisted, &operator, &typed("other", "other"))
                .await?;
            let another = fixture
                .post(&kind.address, &operator, &typed("other", "other"))
                .await?;
            let dialog = fixture.get(&kind.address, &viewer).await?;

            assert_eq!(absent.status(), StatusCode::NOT_FOUND, "{}", kind.what);
            assert_eq!(another.status(), StatusCode::NOT_FOUND, "{}", kind.what);
            assert_eq!(dialog.status(), StatusCode::FORBIDDEN, "{}", kind.what);
            assert_eq!(
                sent(fixture.handle()),
                before,
                "{}: nothing sent",
                kind.what
            );
        }
        Ok(())
    }

    /// Todo 36: a router that ignores a removal is reported not applied, never done.
    #[tokio::test]
    async fn an_ignored_removal_is_not_reported_done() -> TestResult {
        for kind in kinds() {
            let fixture =
                holding(&kind, FaultInjection::default().silent_noop_path("parse")).await?;
            let operator = fixture.login("operator").await?;

            let body = text(
                fixture
                    .post(&kind.address, &operator, &typed(&kind.typed, &kind.typed))
                    .await?,
            )
            .await?;

            let failed = en_with(keys::WEB_KIT_VERIFICATION_FAILED, &[("field", kind.field)]);
            assert!(body.contains(&failed), "{}: {body}", kind.what);
            assert!(
                !body.contains(&said(Locale::En, keys::WEB_KIT_DONE_UNSAVED)),
                "{}: {body}",
                kind.what
            );
        }
        Ok(())
    }

    /// Todo 36: a pool that is the only one serving a static lease, and a schedule a client
    /// still names, are refused with their reason and nothing is sent.
    #[tokio::test]
    async fn an_item_in_use_is_refused_with_its_reason() -> TestResult {
        let fixture = Fixture::new().await?;
        for line in [
            "ip dhcp pool pool-36 bind Bridge0",
            "ip dhcp pool pool-36 range 192.0.2.80 192.0.2.120",
            "ip dhcp host 02:00:00:00:36:01 192.0.2.99",
            "schedule night",
            "ip hotspot host 02:00:00:00:36:01 schedule night",
            "dns-proxy filter profile kids",
            "dns-proxy filter assign host profile 02:00:00:00:36:01 kids",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let operator = fixture.login("operator").await?;
        let before = sent(fixture.handle());

        for (address, name, reason) in [
            (
                "/ui/r/home/dhcp/pools/remove?name=pool-36",
                "pool-36",
                keys::WEB_DHCP_ERROR_POOL_IN_USE,
            ),
            (
                "/ui/r/home/system/schedules/remove?name=night",
                "night",
                keys::WEB_SYSTEM_SCHEDULES_ERROR_IN_USE,
            ),
            (
                "/ui/r/home/dns/remove/profile?name=kids",
                "kids",
                keys::WEB_NTCE_ERROR_IN_USE,
            ),
        ] {
            let body = text(fixture.post(address, &operator, &typed(name, name)).await?).await?;

            assert!(
                body.contains(&said(Locale::En, reason)),
                "{address}: {body}"
            );
        }
        assert_eq!(sent(fixture.handle()), before, "nothing sent");
        Ok(())
    }
}
