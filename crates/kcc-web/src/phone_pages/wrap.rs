//! The two answers the telephony dialogs wrap their forms in: one that turns an item the router does
//! not list into 404, and one that shows what a failed line addition left on the router.

use axum::response::{IntoResponse as _, Response};
use kcc_domain::DomainError;
use kcc_i18n::locale::Locale;

use crate::{
    clients_pages::answer,
    markup::Rendered,
    page_kit::{
        form::FormDialog,
        outcome::{Failure, Outcome},
        request::missing,
        submit::{self, Invalid, unplanned::Unplanned},
    },
};

/// A submission of an item the router must list: an item it does not list is 404 and nothing is
/// sent; every other answer is the form's own.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the wrapper is private to the phone pages, which build it around a dialog"
)]
pub(super) struct Listed<F>(pub(super) F);

impl<F: submit::Form> submit::Form for Listed<F> {
    fn answer_invalid(self, invalid: Invalid, locale: Locale) -> Response {
        self.0.answer_invalid(invalid, locale)
    }

    fn answer_refused(self, failure: Failure, locale: Locale) -> Response {
        self.0.answer_refused(failure, locale)
    }

    // NOT cancel-safe: it hands any other refusal to the form's own answer, which may sign in
    // first, and a sign-in dropped mid-way can leave an orphaned router session.
    async fn answer_unplanned(self, unplanned: Unplanned<'_>, locale: Locale) -> Response {
        if matches!(unplanned.error(), DomainError::ItemAbsent) {
            missing().into_response()
        } else {
            self.0.answer_unplanned(unplanned, locale).await
        }
    }

    fn answer_changed(
        self,
        outcome: Outcome,
        refreshed: Option<Rendered>,
        locale: Locale,
    ) -> Response {
        self.0.answer_changed(outcome, refreshed, locale)
    }
}

/// The SIP line dialog, answering a change that ran with the note of its work beside the outcome:
/// what the router holds after a failed addition.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the wrapper is private to the phone pages, which build it around a dialog"
)]
pub(super) struct Noted(pub(super) FormDialog);

impl submit::Form for Noted {
    fn answer_invalid(self, invalid: Invalid, locale: Locale) -> Response {
        submit::Form::answer_invalid(self.0, invalid, locale)
    }

    fn answer_refused(self, failure: Failure, locale: Locale) -> Response {
        submit::Form::answer_refused(self.0, failure, locale)
    }

    fn answer_changed(
        self,
        outcome: Outcome,
        refreshed: Option<Rendered>,
        locale: Locale,
    ) -> Response {
        answer(outcome, refreshed, locale)
    }
}
