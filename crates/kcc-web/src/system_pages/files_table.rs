//! The tables of the files page: the volumes, and the rows of one directory with the
//! actions the role may run on each.

use kcc_domain::storage::{
    files::{EntryKind, FileEntry, Listing},
    path::FilePath,
};
use kcc_i18n::{keys, locale::Locale};

use super::{files::address, tables::said};
use crate::{
    page_kit::{gate::Controls, request::with_query},
    table::{
        acts::Act,
        cells::{Cell, Layout},
        head::Head,
        piece::Piece,
        view::TableView,
    },
};

/// The volumes of the router, each a link to its listing; a note when it has none.
pub(super) fn volumes(found: &[FilePath], router: &str, locale: Locale) -> TableView {
    let mut view = TableView::new("table").nested();
    if found.is_empty() {
        return view.blank(
            "panel__note",
            said(locale, keys::WEB_SYSTEM_STORAGE_NO_MEDIA),
        );
    }
    view = view.head(Head::plain(said(locale, keys::WEB_FILES_VOLUMES)));
    for volume in found {
        let link = Piece::link(address(router, Some(volume)), volume.to_string());
        view = view.row(vec![Cell::of(vec![link]).head()]);
    }
    view
}

/// The rows of `listing`, each with the actions the role may run.
///
/// A directory is a link to its own listing and may be removed when empty; a file is a link to
/// its text for a role that may view it (`viewing`), and may be copied or erased. `controls`
/// says which of `rmdir`, `copy` and `erase` the role may run.
pub(super) fn entries(
    listing: &Listing,
    (controls, viewing): (&Controls, bool),
    (router, locale): (&str, Locale),
) -> TableView {
    let mut view = TableView::new("table").nested();
    if listing.entries.is_empty() {
        return view.blank("panel__note", said(locale, keys::WEB_FILES_EMPTY));
    }
    let acting = ["rmdir", "copy", "erase"]
        .iter()
        .any(|operation| controls.allows(operation));
    for key in [
        keys::WEB_FILES_NAME,
        keys::WEB_FILES_KIND,
        keys::WEB_FILES_SIZE,
    ] {
        view = view.head(Head::plain(said(locale, key)));
    }
    if acting {
        view = view.head(Head::hidden(said(locale, keys::WEB_SYSTEM_ACTIONS)));
    }
    for (index, entry) in listing.entries.iter().enumerate() {
        let id = format!("file-{}", index.saturating_add(1));
        let child = listing.directory.child(&entry.name).ok();
        let mut cells = vec![
            name_cell(entry, child.as_ref(), (router, viewing), id.clone()),
            kind_cell(entry, locale),
            Cell::optional(entry.size.map(|bytes| bytes.to_string())).class("numeric"),
        ];
        if acting {
            let acts = child.map_or_else(Vec::new, |path| {
                actions(
                    entry.kind,
                    &path,
                    (&listing.directory, controls),
                    (router, locale),
                )
            });
            cells.push(Cell::acts(Layout::Wrapped("admin-actions"), acts, id));
        }
        view = view.row(cells);
    }
    view
}

/// The name of `entry`: a link where it leads somewhere, plain text for a name the router
/// words in a way no path can.
fn name_cell(
    entry: &FileEntry,
    child: Option<&FilePath>,
    (router, viewing): (&str, bool),
    id: String,
) -> Cell {
    let link = child.and_then(|path| match entry.kind {
        EntryKind::Directory => Some(address(router, Some(path))),
        EntryKind::File if viewing => Some(with_query(
            &format!("/ui/r/{router}/system/storage/files/view"),
            &[("path", path.as_str())],
        )),
        EntryKind::File | _ => None,
    });
    let piece = link.map_or_else(
        || Piece::span("mono", entry.name.clone()),
        |href| Piece::link(href, entry.name.clone()),
    );
    Cell::of(vec![piece]).attr("id", id).head()
}

/// The kind of `entry`, in words.
fn kind_cell(entry: &FileEntry, locale: Locale) -> Cell {
    let key = match entry.kind {
        EntryKind::Directory => keys::WEB_FILES_DIRECTORY,
        EntryKind::File | _ => keys::WEB_FILES_FILE,
    };
    Cell::text(said(locale, key))
}

/// The actions on `path`, a row of `directory`.
fn actions(
    kind: EntryKind,
    path: &FilePath,
    (directory, controls): (&FilePath, &Controls),
    (router, locale): (&str, Locale),
) -> Vec<Act> {
    let url = |slug: &str| {
        with_query(
            &format!("/ui/r/{router}/system/storage/files/{slug}"),
            &[("path", path.as_str()), ("dir", directory.as_str())],
        )
    };
    let mut acts = Vec::new();
    match kind {
        EntryKind::Directory if controls.allows("rmdir") => acts.push(Act::opens(
            said(locale, keys::WEB_FILES_REMOVE),
            url("rmdir"),
        )),
        EntryKind::File => {
            if controls.allows("copy") {
                acts.push(Act::opens(said(locale, keys::WEB_FILES_COPY), url("copy")));
            }
            if controls.allows("erase") {
                acts.push(Act::sends(said(locale, keys::WEB_FILES_ERASE), url("erase")).danger());
            }
        }
        EntryKind::Directory | _ => {}
    }
    acts
}
