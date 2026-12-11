//! The words of the page for an application, a switch and a setting; something kcc has no words
//! for shows its own word.

use kcc_domain::applications::{app::App, setting::Setting, switch::Switch};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

/// The words `key` says, or `word` itself for something kcc has no words for.
fn said(locale: Locale, key: Option<MessageKey>, word: &str) -> String {
    key.map_or_else(|| word.to_owned(), |found| tr(locale, found, None))
}

/// The title of `app`.
pub(super) fn title(locale: Locale, app: App) -> String {
    let key = match app {
        App::Cifs => Some(keys::WEB_APPS_CIFS_TITLE),
        App::Webdav => Some(keys::WEB_APPS_WEBDAV_TITLE),
        App::Dlna => Some(keys::WEB_APPS_DLNA_TITLE),
        App::Torrent => Some(keys::WEB_APPS_TORRENT_TITLE),
        App::Udpxy => Some(keys::WEB_APPS_UDPXY_TITLE),
        _ => None,
    };
    said(locale, key, app.word())
}

/// The label of `switch`.
pub(super) fn switch_label(locale: Locale, switch: Switch) -> String {
    let key = match switch {
        Switch::CifsAutomount => Some(keys::WEB_APPS_SWITCH_CIFS_AUTOMOUNT),
        Switch::CifsMapHidden => Some(keys::WEB_APPS_SWITCH_CIFS_MAP_HIDDEN),
        Switch::CifsPermissive => Some(keys::WEB_APPS_SWITCH_CIFS_PERMISSIVE),
        Switch::WebdavEnable => Some(keys::WEB_APPS_SWITCH_WEBDAV_ENABLE),
        Switch::WebdavPermissive => Some(keys::WEB_APPS_SWITCH_WEBDAV_PERMISSIVE),
        Switch::PrinterBidirectional => Some(keys::WEB_APPS_SWITCH_PRINTER_BIDIRECTIONAL),
        Switch::PrinterStatusPolling => Some(keys::WEB_APPS_SWITCH_PRINTER_STATUS_POLLING),
        _ => None,
    };
    said(locale, key, switch.word())
}

/// The message that labels `setting`; a field of a setting kcc has no label for says "value".
pub(super) const fn setting_key(setting: Setting) -> MessageKey {
    match setting {
        Setting::WebdavSecurityLevel => keys::WEB_APPS_SETTING_WEBDAV_SECURITY_LEVEL,
        Setting::DlnaPort => keys::WEB_APPS_SETTING_DLNA_PORT,
        Setting::DlnaDisplayName => keys::WEB_APPS_SETTING_DLNA_DISPLAY_NAME,
        Setting::TorrentPeerPort => keys::WEB_APPS_SETTING_TORRENT_PEER_PORT,
        Setting::TorrentRpcPort => keys::WEB_APPS_SETTING_TORRENT_RPC_PORT,
        Setting::TorrentDirectory => keys::WEB_APPS_SETTING_TORRENT_DIRECTORY,
        Setting::TorrentIoPriority => keys::WEB_APPS_SETTING_TORRENT_IO_PRIORITY,
        Setting::UdpxyPort => keys::WEB_APPS_SETTING_UDPXY_PORT,
        Setting::UdpxyInterface => keys::WEB_APPS_SETTING_UDPXY_INTERFACE,
        _ => keys::WEB_APPS_FIELD_VALUE,
    }
}

/// The label of `setting`.
pub(super) fn setting_label(locale: Locale, setting: Setting) -> String {
    tr(locale, setting_key(setting), None)
}
