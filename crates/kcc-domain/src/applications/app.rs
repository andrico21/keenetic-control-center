//! The file-sharing and media applications kcc manages, as the catalog names them.

use serde::Serialize;

/// A file-sharing or media application.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum App {
    /// The SMB (Windows file sharing) server.
    Cifs,
    /// `WebDAV`, served by the router's web server.
    Webdav,
    /// The DLNA media server.
    Dlna,
    /// The torrent client.
    Torrent,
    /// The multicast-to-HTTP relay `udpxy`.
    Udpxy,
}

impl App {
    /// Every application.
    pub const ALL: [Self; 5] = [
        Self::Cifs,
        Self::Webdav,
        Self::Dlna,
        Self::Torrent,
        Self::Udpxy,
    ];

    /// The word a surface names the application by.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Cifs => "cifs",
            Self::Webdav => "webdav",
            Self::Dlna => "dlna",
            Self::Torrent => "torrent",
            Self::Udpxy => "udpxy",
        }
    }

    /// The application a surface's `word` names, in any letter case.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|app| app.word().eq_ignore_ascii_case(word))
    }

    /// The `service` the router runs the application as; `WebDAV` is part of the web server and
    /// has none.
    #[inline]
    #[must_use]
    pub const fn service(self) -> Option<&'static str> {
        match self {
            Self::Cifs => Some("cifs"),
            Self::Dlna => Some("dlna"),
            Self::Torrent => Some("torrent"),
            Self::Udpxy => Some("udpxy"),
            Self::Webdav => None,
        }
    }

    /// A catalog command that only a router that has the application lists.
    #[inline]
    #[must_use]
    pub const fn probe(self) -> &'static str {
        match self {
            Self::Cifs => "cifs automount",
            Self::Webdav => "ip http webdav enable",
            Self::Dlna => "dlna port",
            Self::Torrent => "torrent directory",
            Self::Udpxy => "udpxy port",
        }
    }
}
