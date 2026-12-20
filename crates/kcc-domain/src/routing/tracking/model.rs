//! Typed tracking objects, VRRP attachments, and the lines of a change.

use serde::Serialize;

/// What a tracking object watches.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(tag = "type", content = "value", rename_all = "kebab-case")]
pub enum TrackKind {
    /// The routing state of one interface (`track ip-routing <id> interface <name>`).
    IpRouting(String),
    /// A boolean composition of other objects (`track list-boolean <id> <composition>`).
    ListBoolean(String),
}

impl TrackKind {
    /// The keyword the router names the kind with.
    #[inline]
    #[must_use]
    pub const fn keyword(&self) -> &'static str {
        match self {
            Self::IpRouting(_) => "ip-routing",
            Self::ListBoolean(_) => "list-boolean",
        }
    }

    /// What the object watches or combines: the interface, or the composition type.
    #[inline]
    #[must_use]
    pub const fn target(&self) -> &str {
        match self {
            Self::IpRouting(target) | Self::ListBoolean(target) => target.as_str(),
        }
    }
}

/// One tracking object of the running configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct TrackObject {
    /// The object's id.
    pub id: String,
    /// What it watches.
    pub kind: TrackKind,
    /// The state `show track object` reports, when it reports one.
    pub state: Option<String>,
}

/// One tracking object attached to a VRRP group.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct VrrpTrack {
    /// The interface of the group (the router's own id of it).
    pub interface: String,
    /// The VRRP group number.
    pub group: u32,
    /// The tracking object's id.
    pub track: String,
    /// The priority taken off the group while the object is down.
    pub decrement: u32,
}

impl VrrpTrack {
    /// An attachment of `track` to `group` of `interface`.
    #[inline]
    #[must_use]
    pub fn new(interface: &str, group: u32, track: &str, decrement: u32) -> Self {
        Self {
            interface: interface.to_owned(),
            group,
            track: track.to_owned(),
            decrement,
        }
    }

    /// The words of the group's own line, which an attachment names.
    pub(super) fn group_words(interface: &str, group: u32) -> Vec<String> {
        ["interface", interface, "vrrp", "group", &group.to_string()]
            .map(str::to_owned)
            .to_vec()
    }

    /// The words of the attachment up to its object: the key that names it.
    pub(super) fn key(&self) -> Vec<String> {
        let mut words = Self::group_words(&self.interface, self.group);
        words.extend(["track".to_owned(), self.track.clone()]);
        words
    }

    /// The command words of the attachment.
    pub(super) fn words(&self) -> Vec<String> {
        let mut words = self.key();
        words.extend(["decrement".to_owned(), self.decrement.to_string()]);
        words
    }
}

/// The tracking configuration of a router.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Tracking {
    /// The tracking objects.
    pub objects: Vec<TrackObject>,
    /// The VRRP groups the router keeps, as `interface`, `group`.
    pub groups: Vec<(String, u32)>,
    /// The attachments.
    pub attachments: Vec<VrrpTrack>,
}

impl Tracking {
    /// Every command line of the tracking configuration as words, in a stable order: the
    /// objects, the groups, the attachments.
    pub(super) fn lines(&self) -> Vec<Vec<String>> {
        let objects = self.objects.iter().map(|object| {
            let mut words = vec![
                "track".to_owned(),
                object.kind.keyword().to_owned(),
                object.id.clone(),
            ];
            match &object.kind {
                TrackKind::IpRouting(interface) => {
                    words.extend(["interface".to_owned(), interface.clone()]);
                }
                TrackKind::ListBoolean(composition) => words.push(composition.clone()),
            }
            words
        });
        let groups = self
            .groups
            .iter()
            .map(|(interface, group)| VrrpTrack::group_words(interface, *group));
        let attachments = self.attachments.iter().map(VrrpTrack::words);
        objects.chain(groups).chain(attachments).collect()
    }
}
