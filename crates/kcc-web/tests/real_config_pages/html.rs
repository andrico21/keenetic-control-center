//! Reading the table pages the Web UI answers: the rows of a table, the pages of a pager and
//! the links of the navigation and the tabs.

use axum::http::StatusCode;
use kcc_i18n::keys;

use crate::support::{
    outcome::TestResult,
    page::{en, text},
    web::{Browser, Fixture},
};

/// The most pages of one table followed.
const MAX_PAGES: usize = 40;

/// The table rows of `html`: every `<tr` of a `<tbody>`.
fn shown_rows(html: &str) -> usize {
    html.split("<tbody>")
        .skip(1)
        .filter_map(|rest| rest.split_once("</tbody>"))
        .map(|(body, _)| {
            body.match_indices("<tr")
                .filter(|(at, _)| {
                    body.get(at.saturating_add(3)..)
                        .and_then(|rest| rest.chars().next())
                        .is_some_and(|next| next == '>' || next == ' ')
                })
                .count()
        })
        .fold(0, usize::saturating_add)
}

/// The table rows of `html` (every `<tr` of a `<tbody>`) that hold none of `markers`.
pub(crate) fn rows_without(html: &str, markers: &[&str]) -> usize {
    html.split("<tbody>")
        .skip(1)
        .filter_map(|rest| rest.split_once("</tbody>"))
        .map(|(body, _)| {
            let starts: Vec<usize> = body
                .match_indices("<tr")
                .filter(|(at, _)| {
                    body.get(at.saturating_add(3)..)
                        .and_then(|rest| rest.chars().next())
                        .is_some_and(|next| next == '>' || next == ' ')
                })
                .map(|(at, _)| at)
                .collect();
            starts
                .iter()
                .enumerate()
                .filter(|(position, start)| {
                    let end = starts
                        .get(position.saturating_add(1))
                        .copied()
                        .unwrap_or(body.len());
                    let row = body.get(**start..end).unwrap_or_default();
                    !markers.iter().any(|marker| row.contains(marker))
                })
                .count()
        })
        .fold(0, usize::saturating_add)
}

/// The path of the "next page" link of the pager of `html`, if it has one.
fn next_page(html: &str) -> Option<String> {
    let label = en(keys::WEB_ADMIN_PAGE_NEXT);
    html.split("<a class=\"button button--ghost\" href=\"")
        .skip(1)
        .filter_map(|tail| tail.split_once('"'))
        .find(|(_, rest)| rest.starts_with(&format!(">{label}</a>")))
        .map(|(href, _)| href.replace("&#38;", "&"))
}

/// Opens `path` and every page its pager leads to: the rows of all of them, and their
/// HTML joined.
///
/// # Errors
///
/// A page that cannot be requested or read.
pub(crate) async fn open_all(
    fixture: &Fixture,
    viewer: &Browser,
    path: &str,
) -> TestResult<(StatusCode, usize, String)> {
    let mut next = Some(path.to_owned());
    let mut status = StatusCode::OK;
    let mut rows = 0_usize;
    let mut html = String::new();
    for _page in 0..MAX_PAGES {
        let Some(current) = next.take() else {
            break;
        };
        let response = fixture.get(&current, viewer).await?;
        status = response.status();
        let body = text(response).await?;
        rows = rows.saturating_add(shown_rows(&body));
        next = next_page(&body);
        html.push_str(&body);
    }
    Ok((status, rows, html))
}

/// The links of `html` with the class `class`, as paths.
fn links(html: &str, class: &str) -> Vec<String> {
    html.split(&format!("class=\"{class}\" href=\""))
        .skip(1)
        .filter_map(|tail| tail.split_once('"').map(|(href, _)| href.to_owned()))
        .filter(|href| href.starts_with("/ui/r/home/"))
        .collect()
}

/// Opens `page` and returns the links of its navigation and tabs.
///
/// # Errors
///
/// The page cannot be requested or read.
pub(crate) async fn reached(
    fixture: &Fixture,
    viewer: &Browser,
    page: &str,
) -> TestResult<(Vec<String>, usize)> {
    let html = text(fixture.get(page, viewer).await?).await?;
    let mut next = links(&html, "sidenav__link");
    next.extend(links(&html, "tabs__link"));
    Ok((next, shown_rows(&html)))
}
