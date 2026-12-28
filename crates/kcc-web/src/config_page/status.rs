//! The state of the router's configuration: unsaved changes and the fail-safe timer, read
//! from `show last-change`, with the controls the role may use on them.

use askama::Template;
use fluent_bundle::FluentArgs;
use kcc_app::saved_state::SavedState;
use kcc_domain::{
    RouterCtx,
    configuration::{self, FailSafeState, LastChangeState},
};
use kcc_i18n::{bundle::tr, format, keys, locale::Locale};

use crate::{
    WebState,
    admin_scheduled::next,
    authz::CurrentUser,
    page::{Localize as _, Shell},
    page_kit::{
        context::{Target, fragment_shell},
        family::Family,
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
    },
};

/// What `show last-change` says, as the page shows it.
#[derive(Debug, Clone)]
pub(crate) struct Facts {
    /// Whether the running configuration has unsaved changes.
    saved: SavedState,
    /// Who changed it last: the user and the agent, as the router reports them.
    changed_by: Option<String>,
    /// Whether the fail-safe timer runs.
    armed: bool,
    /// The timer's time left, as people read it.
    left: Option<String>,
}

impl Facts {
    /// The facts of `state` in `locale`.
    pub(crate) fn new(state: &LastChangeState, saved: SavedState, locale: Locale) -> Self {
        let who = state.user.as_ref().filter(|text| !text.is_empty());
        let via = state.agent.as_ref().filter(|text| !text.is_empty());
        let changed_by = match (who, via) {
            (Some(name), Some(tool)) => Some(format!("{name} ({tool})")),
            (Some(only), None) | (None, Some(only)) => Some(only.clone()),
            (None, None) => None,
        };
        let safe = state.fail_safe.as_ref();
        Self {
            saved,
            changed_by,
            armed: safe.is_some_and(FailSafeState::armed),
            left: safe
                .and_then(FailSafeState::seconds_left)
                .map(|seconds| format::duration(locale, seconds)),
        }
    }

    /// Whether the running configuration has unsaved changes.
    pub(crate) const fn unsaved(&self) -> bool {
        matches!(self.saved, SavedState::Unsaved)
    }

    /// Whether the configurations could not be compared.
    pub(crate) const fn unknown(&self) -> bool {
        matches!(self.saved, SavedState::Unknown)
    }

    /// Who changed it last.
    pub(crate) fn changed_by(&self) -> Option<&str> {
        self.changed_by.as_deref()
    }

    /// Whether the fail-safe timer runs.
    pub(crate) const fn armed(&self) -> bool {
        self.armed
    }

    /// The timer's time left.
    pub(crate) fn left(&self) -> Option<&str> {
        self.left.as_deref()
    }
}

/// The status region (`#config-status`): unsaved changes and the fail-safe timer.
#[derive(Template)]
#[template(path = "partials/config_status.html")]
pub(crate) struct StatusRegion {
    /// Locale carrier.
    shell: Shell,
    /// Router profile id.
    router: String,
    /// The router's answer.
    facts: Option<Facts>,
    /// Why the router could not be read.
    problem: Option<ReadProblem>,
    /// The configuration operations the role may run and the router's catalog has.
    controls: Controls,
    /// The scheduled action whose change the router has not saved, as a sentence.
    scheduled: Option<String>,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(StatusRegion);
fragment!(StatusRegion);

impl StatusRegion {
    /// The region of `target` for `user`, read from the router now.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn read(state: &WebState, target: Target<'_>, user: &CurrentUser) -> Self {
        let router = target.router();
        let mut region = Self {
            shell: fragment_shell(user.locale()),
            router: router.to_owned(),
            facts: None,
            problem: None,
            controls: Controls::default(),
            scheduled: None,
            oob: false,
        };
        match target.context(state).await {
            Ok((facts, domain)) => {
                region.controls = Controls::new(user.role(), router)
                    .with_operations(configuration::DESCRIPTOR.write_ops, Some(facts.catalog()));
                match last_change(&domain).await {
                    Ok(found) => {
                        // The page the operator reads to decide about saving compares afresh.
                        target.fleet().registry().saved_states().forget(router);
                        let saved = saved_state(target, &domain, &found).await;
                        region.scheduled = scheduled(target, &found, saved, user.locale()).await;
                        region.facts = Some(Facts::new(&found, saved, user.locale()));
                    }
                    Err(message) => region.problem = Some(message),
                }
            }
            Err(error) => region.problem = Some(error.problem(Family::Changes)),
        }
        region
    }

    /// The region for replacing the page's out of band.
    pub(crate) const fn out_of_band(mut self) -> Self {
        self.oob = true;
        self
    }

    /// Whether the role may save.
    fn may_save(&self) -> bool {
        self.controls.allows("save")
    }

    /// Whether the role may keep the changes the fail-safe timer guards.
    fn may_commit(&self) -> bool {
        self.controls.allows("fail_safe_commit")
    }

    /// Whether the role may roll them back.
    fn may_roll_back(&self) -> bool {
        self.controls.allows("fail_safe_rollback")
    }

    /// The fail-safe timer's time left, as a sentence.
    fn timer_text(&self) -> String {
        let locale = self.shell.locale();
        self.facts.as_ref().and_then(Facts::left).map_or_else(
            || tr(locale, keys::WEB_CONFIG_TIMER_LEFT_UNKNOWN, None),
            |left| {
                let mut args = FluentArgs::new();
                args.set("value", left.to_owned());
                tr(locale, keys::WEB_CONFIG_TIMER_LEFT, Some(&args))
            },
        )
    }

    /// Who changed the configuration last, as a sentence.
    fn changed_text(&self) -> Option<String> {
        let who = self.facts.as_ref()?.changed_by()?;
        let mut args = FluentArgs::new();
        args.set("user", who.to_owned());
        Some(tr(
            self.shell.locale(),
            keys::WEB_CONFIG_CHANGED_BY,
            Some(&args),
        ))
    }
}

/// The note naming the scheduled action whose change `state` reports unsaved: the
/// router reports unsaved changes and the checksum the run recorded.
// cancel-safe: it only reads local state on a blocking thread.
async fn scheduled(
    target: Target<'_>,
    state: &LastChangeState,
    saved: SavedState,
    locale: Locale,
) -> Option<String> {
    let checksum = state
        .checksum
        .as_deref()
        .filter(|_| saved == SavedState::Unsaved)?;
    let store = target.fleet().workflow().state().clone();
    next::unsaved_note(store, target.router(), checksum, locale).await
}

/// Whether the router runs unsaved changes, from the process's comparisons.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn saved_state(
    target: Target<'_>,
    domain: &RouterCtx,
    found: &LastChangeState,
) -> SavedState {
    let Ok(marker) = serde_json::to_value(found) else {
        return SavedState::Unknown;
    };
    let states = target.fleet().registry().saved_states();
    states.check(target.router(), &domain.client, &marker).await
}

/// The router's `show last-change`.
///
/// # Errors
///
/// Returns the message to show when the router did not answer with it.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn last_change(domain: &RouterCtx) -> Result<LastChangeState, ReadProblem> {
    configuration::read_last_change(domain)
        .await
        .map_err(|error| {
            tracing::warn!(%error, "router last change could not be read");
            domain_problem(&error)
        })
}
