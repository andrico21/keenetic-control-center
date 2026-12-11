//! Simulator grammar of the file-sharing and media applications: the SMB server (`cifs`), `WebDAV`
//! (`ip http webdav`), DLNA, the torrent client, `udpxy` and the printers.
//!
//! Each family is one context whose leaves are replaced by their identity (a setting by its
//! name, a share by `share <label>`, a directory by `directory <path>`) and removed by the `no`
//! form. Assumed, from the catalog: the router's own printing of a family's lines, which the
//! capture does not show beyond the `cifs` flags.

use super::{engine::Shape, tokens::starts_with};

/// One accepted leaf: its literal words, the fewest and the most words it has and how many of
/// its leading words identify it.
type Leaf = (&'static [&'static str], usize, usize, usize);

/// The SMB server's leaves.
const CIFS: &[Leaf] = &[
    (&["automount"], 1, 1, 1),
    (&["map-hidden"], 1, 1, 1),
    (&["permissive"], 1, 1, 1),
    (&["share"], 2, 4, 2),
];

/// `WebDAV`'s leaves.
const WEBDAV: &[Leaf] = &[
    (&["enable"], 1, 1, 1),
    (&["permissive"], 1, 1, 1),
    (&["security-level"], 1, 2, 1),
];

/// The DLNA server's leaves.
const DLNA: &[Leaf] = &[
    (&["port"], 1, 2, 1),
    (&["display-name"], 1, 2, 1),
    (&["directory"], 2, 3, 2),
];

/// The torrent client's leaves.
const TORRENT: &[Leaf] = &[
    (&["directory"], 1, 2, 1),
    (&["peer-port"], 1, 2, 1),
    (&["rpc-port"], 1, 3, 1),
    (&["io-priority"], 1, 2, 1),
];

/// `udpxy`'s leaves.
const UDPXY: &[Leaf] = &[(&["port"], 1, 2, 1), (&["interface"], 1, 2, 1)];

/// A printer's leaves, beneath `printer <id>`.
const PRINTER: &[Leaf] = &[
    (&["bidirectional"], 1, 1, 1),
    (&["status-polling"], 1, 1, 1),
];

/// The contexts: their literal words, how many words the context line has (a printer's has its
/// id too) and the leaves beneath them.
const FAMILIES: &[(&[&str], usize, &[Leaf])] = &[
    (&["cifs"], 1, CIFS),
    (&["ip", "http", "webdav"], 3, WEBDAV),
    (&["dlna"], 1, DLNA),
    (&["torrent"], 1, TORRENT),
    (&["udpxy"], 1, UDPXY),
    (&["printer"], 2, PRINTER),
];

/// Classifies one application command (without a leading `no`).
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    for (named, words, leaves) in FAMILIES {
        if !starts_with(command, named) || command.len() < *words {
            continue;
        }
        if command.len() == *words {
            return Some(row(*words, 0));
        }
        let leaf = command.get(*words..)?;
        let identity = leaves.iter().find_map(|(prefix, fewest, most, identity)| {
            (starts_with(leaf, prefix) && (*fewest..=*most).contains(&leaf.len()))
                .then_some(*identity)
        })?;
        return Some(row(*words, identity));
    }
    None
}

/// A row under a context of `context_words`, replaced by its first `identity_words`.
const fn row(context_words: usize, identity_words: usize) -> Shape {
    Shape {
        context_words,
        identity_words,
        exact_removal: false,
    }
}
