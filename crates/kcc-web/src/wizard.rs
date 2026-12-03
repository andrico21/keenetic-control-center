//! The wizard engine the migration wizard (`crate::migrate_wizard`) and the presets' apply
//! runs (`crate::presets_page`) share.
//!
//! Each wizard is a [`flow::Flow`]: its steps, its record and its pages. The engine keeps
//! every run's files under `<state>/migrations/<id>/` (`store`, `ids`) and its in-memory
//! side (`service`), opens a run for one request (`services`, `visit`), and moves every
//! wizard through the same steps: the record's step machine (`flow`), the page around a
//! step's panel (`screen`), resuming at the current step, Back and the result (`resume`),
//! the apply asked for, started and recorded when it ends (`apply`, `launch`, each
//! wizard's apply an [`applying::Applying`]), followed live with Stop (`running`, `live`,
//! `run`, `events`, `beats`), the result and the final choice (`results`, `finish`,
//! `settle`, each wizard's ending a [`finishing::Finishing`]) and the report (`report`);
//! `analysis` holds what both wizards' analyses share, and `names` the interface names and
//! maps both wizards' settings use.

pub(crate) mod analysis;
pub(crate) mod apply;
pub(crate) mod applying;
pub(crate) mod beats;
pub(crate) mod events;
pub(crate) mod expiry;
pub(crate) mod filters;
pub(crate) mod finish;
pub(crate) mod finishing;
pub(crate) mod flow;
pub(crate) mod ids;
pub(crate) mod index;
pub(crate) mod launch;
pub(crate) mod live;
pub(crate) mod names;
pub(crate) mod passwords;
pub(crate) mod refused;
pub(crate) mod report;
pub(crate) mod results;
pub(crate) mod resume;
pub(crate) mod retention;
pub(crate) mod run;
pub(crate) mod running;
pub(crate) mod runs;
pub(crate) mod screen;
pub(crate) mod service;
pub(crate) mod services;
pub(crate) mod settle;
pub(crate) mod source;
pub(crate) mod source_read;
pub(crate) mod store;
pub(crate) mod visit;
