//! The removal of one item the router lists, confirmed by typing the item's name back.
//!
//! The item is named by a key in the removal's query. The dialog opens once the role may
//! remove it; the POST reads the router again and answers 404 for a key it does not list
//! (nothing is sent), asks for the typed name again when it does not match, and otherwise
//! plans and runs the removal through the change workflow and reads the page's region back.

use axum::response::{IntoResponse as _, Response};
use kcc_domain::{DomainError, RouterCtx};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use super::{
    action::Operation,
    confirm::{Dialog, Resubmit, TypedNameForm},
    request::missing,
    respond::{self, Answer},
    submit::{self, Invalid, Planned, Submission, rejected::Rejected},
};
use crate::{WebState, authz::CurrentUser, errors, markup::Rendered};

/// What a typed-name removal of one item needs.
pub(crate) struct Removal<'item> {
    /// The write that removes it and the audit action it is recorded as.
    operation: Operation,
    /// The address of the removal, with the item's key in its query.
    address: String,
    /// What the dialog asks to be typed back.
    typed: &'item str,
    /// The dialog's title (which may use `$name`) and its explanation.
    words: (MessageKey, MessageKey),
}

impl<'item> Removal<'item> {
    /// The removal by `operation` at `address`, which asks for `typed` in a dialog worded by
    /// `words`.
    pub(crate) const fn new(
        operation: Operation,
        address: String,
        typed: &'item str,
        words: (MessageKey, MessageKey),
    ) -> Self {
        Self {
            operation,
            address,
            typed,
            words,
        }
    }

    /// The typed-name dialog of the removal.
    fn dialog(&self, locale: Locale) -> Dialog {
        Dialog::typed_name(locale, self.address.clone(), self.typed, self.words)
    }

    /// The dialog asking for `typed`, once the role may remove the item.
    ///
    /// # Errors
    ///
    /// Answers what the kit answers when the router or the permission is missing.
    // NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
    // future is dropped; otherwise it only reads.
    pub(crate) async fn ask(
        &self,
        state: &WebState,
        user: &CurrentUser,
        router: &str,
    ) -> Result<Response, Answer> {
        let action = self.operation.open(state, user, router).await?;
        Ok(errors::render(&self.dialog(action.locale())))
    }

    /// Removes the item once its name is typed back: `listed` reads the router and says
    /// whether it lists the item, `plan` plans the removal, `refresh` reads the page's region
    /// back.
    ///
    /// # Errors
    ///
    /// Answers 404 for an item `listed` does not find, the dialog again (422) when the typed
    /// name does not match, and what the kit answers when the router or the permission is
    /// missing.
    // NOT cancel-safe: dropped after the change is sent, the router may keep it without its
    // read-back, audit entry or timer cleanup.
    pub(crate) async fn remove<Listed, Plan, Refresh>(
        &self,
        (state, user, router): (&WebState, &CurrentUser, &str),
        form: &TypedNameForm,
        (listed, plan, refresh): (Listed, Plan, Refresh),
    ) -> Result<Response, Answer>
    where
        Listed: AsyncFnOnce(&RouterCtx) -> Result<bool, Rejected>,
        Plan: AsyncFnOnce(&RouterCtx) -> Result<Planned, DomainError>,
        Refresh: AsyncFnOnce(&RouterCtx) -> Option<Rendered>,
    {
        let action = self.operation.open(state, user, router).await?;
        let locale = action.locale();
        let params = super::request::Params::of(Vec::new());
        let resubmit = Resubmit::new(self.address.clone(), "#page-outcome");
        Ok(
            Submission::new(action, &params, RemoveForm(self.dialog(locale)), resubmit)
                .landing_in("#page-outcome")
                .submit_reading(
                    async |_params, ctx| {
                        if !listed(ctx).await? || form.name() != self.typed {
                            Err(Rejected::Invalid(Invalid::at(
                                "item",
                                keys::WEB_DNS_ERROR_CHOICE,
                            )))
                        } else if form.confirmed() {
                            Ok(())
                        } else {
                            Err(Rejected::Invalid(Invalid::at(
                                "confirm_name",
                                keys::WEB_ADMIN_ERROR_CONFIRM,
                            )))
                        }
                    },
                    async |(), ctx| plan(ctx).await,
                    refresh,
                )
                .await,
        )
    }
}

/// The typed confirmation as the removal's form: a mistyped name is shown in it, an item
/// the router does not list is 404.
struct RemoveForm(Dialog);

impl submit::Form for RemoveForm {
    fn answer_invalid(self, invalid: Invalid, locale: Locale) -> Response {
        let Self(mut dialog) = self;
        for (field, rule) in invalid.into_findings() {
            if field != "confirm_name" {
                return missing().into_response();
            }
            dialog.set_error(tr(locale, rule, None));
        }
        respond::in_dialog(respond::unprocessable(&dialog))
    }
}
