//! The settings: a line that carries a value of one [`Kind`].

use serde::Serialize;

use super::app::App;

/// What a setting's value is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Kind {
    /// A TCP or UDP port, 1 to 65535.
    Port,
    /// A port and optionally the word `public`, which opens it to the Internet.
    PortPublic,
    /// One of the words, matched in any letter case.
    Word(&'static [&'static str]),
    /// Free text of at most [`TEXT_BYTES`] bytes.
    Text,
    /// An interface the router lists.
    Interface,
    /// A place on a volume, `<volume>:/<path>`.
    Mount,
}

/// The longest free-text setting kcc writes, in bytes.
pub const TEXT_BYTES: usize = 64;

/// A setting that carries a value.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Setting {
    /// Who may reach `WebDAV`: `public` or `private`.
    WebdavSecurityLevel,
    /// The DLNA server's port.
    DlnaPort,
    /// The name the DLNA server shows.
    DlnaDisplayName,
    /// The torrent client's peer port.
    TorrentPeerPort,
    /// The torrent client's remote-control port.
    TorrentRpcPort,
    /// Where the torrent client keeps its downloads.
    TorrentDirectory,
    /// How the torrent client yields the disk to others.
    TorrentIoPriority,
    /// `udpxy`'s port.
    UdpxyPort,
    /// The interface `udpxy` listens on.
    UdpxyInterface,
}

impl Setting {
    /// Every setting.
    pub const ALL: [Self; 9] = [
        Self::WebdavSecurityLevel,
        Self::DlnaPort,
        Self::DlnaDisplayName,
        Self::TorrentPeerPort,
        Self::TorrentRpcPort,
        Self::TorrentDirectory,
        Self::TorrentIoPriority,
        Self::UdpxyPort,
        Self::UdpxyInterface,
    ];

    /// The word a surface names the setting by.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::WebdavSecurityLevel => "webdav-security-level",
            Self::DlnaPort => "dlna-port",
            Self::DlnaDisplayName => "dlna-display-name",
            Self::TorrentPeerPort => "torrent-peer-port",
            Self::TorrentRpcPort => "torrent-rpc-port",
            Self::TorrentDirectory => "torrent-directory",
            Self::TorrentIoPriority => "torrent-io-priority",
            Self::UdpxyPort => "udpxy-port",
            Self::UdpxyInterface => "udpxy-interface",
        }
    }

    /// The setting a surface's `word` names, in any letter case.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|setting| setting.word().eq_ignore_ascii_case(word))
    }

    /// The catalog words of the line, before the value.
    #[inline]
    #[must_use]
    pub const fn words(self) -> &'static [&'static str] {
        match self {
            Self::WebdavSecurityLevel => &["ip", "http", "webdav", "security-level"],
            Self::DlnaPort => &["dlna", "port"],
            Self::DlnaDisplayName => &["dlna", "display-name"],
            Self::TorrentPeerPort => &["torrent", "peer-port"],
            Self::TorrentRpcPort => &["torrent", "rpc-port"],
            Self::TorrentDirectory => &["torrent", "directory"],
            Self::TorrentIoPriority => &["torrent", "io-priority"],
            Self::UdpxyPort => &["udpxy", "port"],
            Self::UdpxyInterface => &["udpxy", "interface"],
        }
    }

    /// The application the setting belongs to.
    #[inline]
    #[must_use]
    pub const fn app(self) -> App {
        match self {
            Self::WebdavSecurityLevel => App::Webdav,
            Self::DlnaPort | Self::DlnaDisplayName => App::Dlna,
            Self::TorrentPeerPort
            | Self::TorrentRpcPort
            | Self::TorrentDirectory
            | Self::TorrentIoPriority => App::Torrent,
            Self::UdpxyPort | Self::UdpxyInterface => App::Udpxy,
        }
    }

    /// What the setting's value is.
    #[inline]
    #[must_use]
    pub const fn kind(self) -> Kind {
        match self {
            Self::WebdavSecurityLevel => Kind::Word(&["private", "public"]),
            Self::DlnaPort | Self::TorrentPeerPort | Self::UdpxyPort => Kind::Port,
            Self::TorrentRpcPort => Kind::PortPublic,
            Self::DlnaDisplayName => Kind::Text,
            Self::UdpxyInterface => Kind::Interface,
            Self::TorrentDirectory => Kind::Mount,
            Self::TorrentIoPriority => Kind::Word(&["low", "normal"]),
        }
    }
}
