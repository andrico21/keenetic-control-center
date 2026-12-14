//! The IPv6 firewall page routes, merged once in `web_router`.

use axum::{Router, routing::get};

use super::{bind, forms, removals, views};
use crate::WebState;

/// The IPv6 rule, binding and pinhole routes.
pub(crate) fn routes() -> Router<WebState> {
    Router::new()
        .route("/ui/r/{router}/firewall/ipv6", get(views::rules))
        .route(
            "/ui/r/{router}/firewall/ipv6/bindings",
            get(views::bindings),
        )
        .route("/ui/r/{router}/firewall/ipv6/upnp", get(views::upnp))
        .route(
            "/ui/r/{router}/firewall/ipv6/rule/new",
            get(forms::rule_dialog).post(forms::rule_add),
        )
        .route(
            "/ui/r/{router}/firewall/ipv6/rule/remove",
            get(removals::rule_dialog).post(removals::rule_remove),
        )
        .route(
            "/ui/r/{router}/firewall/ipv6/bind",
            get(bind::dialog).post(bind::add),
        )
        .route(
            "/ui/r/{router}/firewall/ipv6/unbind",
            get(removals::unbind_dialog).post(removals::unbind),
        )
}
