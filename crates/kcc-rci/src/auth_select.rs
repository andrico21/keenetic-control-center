//! Which password scheme a sign-in answers, chosen from the advertised challenges.

use crate::{
    AuthError,
    auth::{NDW4_SCHEME, Ndw2Challenge, Ndw4Challenge, Scheme, WwwAuthenticate},
    auth_options::Mode,
};

/// The scheme a sign-in answers.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Choice<'challenge> {
    /// The three-phase ndw4 exchange.
    Ndw4 {
        /// The challenge to answer.
        challenge: &'challenge Ndw4Challenge,
        /// Whether a login the router refuses at the first phase is signed in with ndw2 instead.
        ndw2_if_login_refused: bool,
    },
    /// The ndw2 hash.
    Ndw2 {
        /// The challenge to answer.
        challenge: &'challenge Ndw2Challenge,
        /// Whether an ndw4 header was advertised but names no endpoint, so it was passed over.
        ndw4_untyped: bool,
    },
}

/// Chooses the scheme `mode` signs in with among the advertised ones, `login_refused` telling
/// whether the router refused this login at ndw4's first phase before.
///
/// An explicit mode never falls back to another scheme. Automatic selection prefers an ndw4
/// challenge that names an endpoint (a realm is not needed: KeeneticOS 5.2.2 sends none). An
/// ndw4 header without an endpoint is passed over for ndw2 when ndw2 is advertised, and so is a
/// login the router refuses at ndw4's first phase (KeeneticOS 5.2 holds no ndw4 form of an account
/// whose password predates 5.2, and its own web interface then signs in with ndw2), now and at
/// every later sign-in until ndw2 refuses the password. Both are safe:
/// no value derived from the password has been sent yet, and a party that can alter those
/// unauthenticated answers can as well strip the ndw4 header and so already forces ndw2. A typed
/// ndw4 exchange that fails otherwise is final: nothing here lets it continue with ndw2.
///
/// # Errors
///
/// [`AuthError::Unsupported`] when the scheme the mode needs is not advertised in a usable form.
pub(crate) fn select(
    authenticate: &WwwAuthenticate,
    mode: Mode,
    login_refused: bool,
) -> Result<Choice<'_>, AuthError> {
    let ndw2 = |ndw4_untyped| {
        authenticate
            .ndw2()
            .map(|challenge| Choice::Ndw2 {
                challenge,
                ndw4_untyped,
            })
            .ok_or(AuthError::Unsupported)
    };
    match mode {
        Mode::Ndw2 => ndw2(false),
        Mode::Ndw4 => ndw4(authenticate)
            .map(|challenge| Choice::Ndw4 {
                challenge,
                ndw2_if_login_refused: false,
            })
            .ok_or(AuthError::Unsupported),
        // A digest-proxy manager signs in with a password scheme only for an upload, and then
        // as automatic selection does.
        Mode::Auto | Mode::DigestProxy => {
            let ndw2_offered = authenticate.ndw2().is_some();
            match ndw4(authenticate) {
                Some(_) if login_refused && ndw2_offered => ndw2(false),
                Some(challenge) => Ok(Choice::Ndw4 {
                    challenge,
                    ndw2_if_login_refused: ndw2_offered,
                }),
                None => ndw2(offers_ndw4(authenticate)),
            }
        }
    }
}

/// The first ndw4 challenge that names an endpoint.
fn ndw4(authenticate: &WwwAuthenticate) -> Option<&Ndw4Challenge> {
    authenticate
        .schemes()
        .iter()
        .find_map(|scheme| match scheme {
            Scheme::Ndw4(challenge) => Some(challenge),
            Scheme::Ndw2(_) | Scheme::Unknown(_) => None,
        })
}

/// Whether any header, usable or not, offers ndw4.
fn offers_ndw4(authenticate: &WwwAuthenticate) -> bool {
    authenticate.schemes().iter().any(|scheme| match scheme {
        Scheme::Ndw4(_) => true,
        Scheme::Unknown(unknown) => unknown.name.eq_ignore_ascii_case(NDW4_SCHEME),
        Scheme::Ndw2(_) => false,
    })
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use super::{Choice, select};
    use crate::{AuthError, auth::WwwAuthenticate, auth_options::Mode};

    /// The complete ndw2 challenge.
    const NDW2: &str =
        "x-ndw2-interactive realm=\"r\" challenge=\"c\" session_id=\"s\" session_cookie=\"k\"";
    /// The ndw4 offer with a realm and an endpoint, as the public description gives it.
    const DOCUMENTED: &str = "x-ndw4-interactive realm=\"r\" endpoint=\"/auth\"";
    /// The ndw4 offer KeeneticOS 5.2.2 sends: an endpoint and `data`, no realm.
    const ENDPOINT_ONLY: &str = "x-ndw4-interactive endpoint=\"/auth\" data=\"e30=\"";
    /// An ndw4 offer without an endpoint.
    const NO_ENDPOINT: &str = "x-ndw4-interactive realm=\"r\"";

    /// What `mode` chooses among `headers`, given whether the router refused the login before.
    ///
    /// As the sign-in joins the headers: the scheme, and for ndw2 whether an untyped ndw4 header
    /// was passed over, for ndw4 whether a refused login is signed in with ndw2 instead.
    fn chosen_with(
        headers: &[&str],
        mode: Mode,
        login_refused: bool,
    ) -> Result<(&'static str, bool), AuthError> {
        let parsed =
            WwwAuthenticate::parse(&headers.join(", ")).map_err(|_error| AuthError::Unsupported)?;
        select(&parsed, mode, login_refused).map(|choice| match choice {
            Choice::Ndw4 {
                challenge: _,
                ndw2_if_login_refused,
            } => ("ndw4", ndw2_if_login_refused),
            Choice::Ndw2 {
                challenge: _,
                ndw4_untyped,
            } => ("ndw2", ndw4_untyped),
        })
    }

    /// What `mode` chooses among `headers` when the router has not refused the login before.
    fn chosen(headers: &[&str], mode: Mode) -> Result<(&'static str, bool), AuthError> {
        chosen_with(headers, mode, false)
    }

    #[test]
    fn a_remembered_login_refusal_skips_ndw4_only_in_automatic_selection_beside_ndw2() {
        for mode in [Mode::Auto, Mode::DigestProxy] {
            assert_eq!(
                chosen_with(&[NDW2, ENDPOINT_ONLY], mode, true),
                Ok(("ndw2", false)),
                "{mode:?}"
            );
        }
        assert_eq!(
            chosen_with(&[ENDPOINT_ONLY], Mode::Auto, true),
            Ok(("ndw4", false))
        );
        assert_eq!(
            chosen_with(&[NDW2, ENDPOINT_ONLY], Mode::Ndw4, true),
            Ok(("ndw4", false))
        );
    }

    #[test]
    fn automatic_selection_prefers_any_ndw4_offer_that_names_an_endpoint() {
        for offer in [DOCUMENTED, ENDPOINT_ONLY] {
            assert_eq!(
                chosen(&[NDW2, offer], Mode::Auto),
                Ok(("ndw4", true)),
                "{offer}"
            );
            assert_eq!(
                chosen(&[offer, NDW2], Mode::Auto),
                Ok(("ndw4", true)),
                "{offer}"
            );
            assert_eq!(
                chosen(&[NDW2, offer], Mode::DigestProxy),
                Ok(("ndw4", true)),
                "{offer}"
            );
            assert_eq!(chosen(&[offer], Mode::Auto), Ok(("ndw4", false)), "{offer}");
        }
    }

    #[test]
    fn automatic_selection_passes_over_an_ndw4_offer_without_an_endpoint_for_ndw2() {
        assert_eq!(chosen(&[NO_ENDPOINT, NDW2], Mode::Auto), Ok(("ndw2", true)));
        assert_eq!(chosen(&[NDW2], Mode::Auto), Ok(("ndw2", false)));
        assert_eq!(
            chosen(&[NO_ENDPOINT], Mode::Auto),
            Err(AuthError::Unsupported)
        );
    }

    #[test]
    fn explicit_ndw4_uses_an_endpoint_and_never_falls_back() {
        for offer in [DOCUMENTED, ENDPOINT_ONLY] {
            assert_eq!(
                chosen(&[NDW2, offer], Mode::Ndw4),
                Ok(("ndw4", false)),
                "{offer}"
            );
        }
        assert_eq!(
            chosen(&[NDW2, NO_ENDPOINT], Mode::Ndw4),
            Err(AuthError::Unsupported)
        );
        assert_eq!(chosen(&[NDW2], Mode::Ndw4), Err(AuthError::Unsupported));
    }

    #[test]
    fn explicit_ndw2_ignores_ndw4_and_needs_ndw2() {
        assert_eq!(
            chosen(&[ENDPOINT_ONLY, NDW2], Mode::Ndw2),
            Ok(("ndw2", false))
        );
        assert_eq!(
            chosen(&[DOCUMENTED], Mode::Ndw2),
            Err(AuthError::Unsupported)
        );
    }
}
