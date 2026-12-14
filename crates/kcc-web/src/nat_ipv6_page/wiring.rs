//! The IPv6 pinhole routes, merged once in `web_router`.

use axum::{Router, routing::get};

use super::{actions, views};
use crate::WebState;

/// The pinhole table, addition and removal routes.
pub(crate) fn routes() -> Router<WebState> {
    Router::new()
        .route("/ui/r/{router}/nat/ipv6", get(views::pinholes))
        .route(
            "/ui/r/{router}/nat/ipv6/new",
            get(actions::add_dialog).post(actions::add),
        )
        .route(
            "/ui/r/{router}/nat/ipv6/remove",
            get(actions::remove_dialog).post(actions::remove),
        )
}
