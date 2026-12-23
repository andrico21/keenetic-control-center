//! Where and why an ndw4 exchange stopped, in names and counts only: nothing here carries a value
//! of the router's answers, a cookie, a nonce, a salt or a proof.

use alloc::borrow::Cow;

use reqwest::{
    Response, StatusCode,
    header::{HeaderMap, SET_COOKIE},
};

use crate::{AuthError, RciError, session::journal::Cause};

/// The step of the exchange that failed: the request that got no usable answer, or the local step
/// (key derivation, proof) that precedes a request and failed before it was sent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stage {
    /// Phase one: the client nonce out, the router's Argon2 challenge in.
    Challenge,
    /// Phase two: the client proof out, the router's signature in.
    Proof,
    /// Phase three: the confirmation of the verified signature.
    Confirmation,
    /// The `GET /auth` that proves the session after phase three.
    SessionCheck,
}

impl Stage {
    /// `1`, `2`, `3` or `check`.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Challenge => "1",
            Self::Proof => "2",
            Self::Confirmation => "3",
            Self::SessionCheck => "check",
        }
    }
}

/// Why the exchange stopped.
#[derive(Debug)]
pub(crate) enum Fault {
    /// The challenge's endpoint is not a path on the router.
    EndpointRefused,
    /// A cookie of the router could not be held or sent; the error it raised.
    Cookie(RciError),
    /// The answer has no `X-NDM-Data` header.
    NoData,
    /// The `X-NDM-Data` header exceeds its bound.
    DataTooLong,
    /// The `X-NDM-Data` header is not base64.
    NotBase64,
    /// The `X-NDM-Data` payload is not a JSON object of the expected shape.
    NotJson,
    /// The payload declares an error (`error` or `e`).
    DeviceError,
    /// The combined nonce is absent or does not start with the client nonce.
    Nonce,
    /// The salt is absent, not base64 or not 16 bytes.
    Salt,
    /// An Argon2 cost is absent, not decimal or outside the protocol's range.
    Cost,
    /// An Argon2 cost is above the local ceiling.
    CostOverCeiling,
    /// The answer to the proof carries no signature.
    SignatureMissing,
    /// The signature is not base64.
    SignatureEncoding,
    /// The signature is not the one the password yields.
    SignatureMismatch,
    /// The status is not 200.
    Status,
    /// A request or a local step failed; the error it raised.
    Other(RciError),
}

impl Fault {
    /// A stable snake-case class of the fault.
    pub(crate) fn class(&self) -> Cow<'static, str> {
        let name = match self {
            Self::EndpointRefused => "endpoint_refused",
            Self::Cookie(_) => "cookie_unusable",
            Self::NoData => "no_data",
            Self::DataTooLong => "data_too_long",
            Self::NotBase64 => "not_base64",
            Self::NotJson => "not_json",
            Self::DeviceError => "device_error",
            Self::Nonce => "nonce_unusable",
            Self::Salt => "salt_unusable",
            Self::Cost => "cost_unusable",
            Self::CostOverCeiling => "cost_over_ceiling",
            Self::SignatureMissing => "signature_missing",
            Self::SignatureEncoding => "signature_encoding",
            Self::SignatureMismatch => "signature_mismatch",
            Self::Status => "status_not_ok",
            Self::Other(error) => return Cow::Owned(Cause::of(error).to_string()),
        };
        Cow::Borrowed(name)
    }

    /// The error the caller of the exchange sees.
    fn into_error(self) -> RciError {
        match self {
            Self::CostOverCeiling => RciError::Auth(AuthError::CostTooHigh),
            Self::SignatureMissing | Self::SignatureEncoding | Self::SignatureMismatch => {
                RciError::Auth(AuthError::ServerSignatureMismatch)
            }
            Self::Cookie(error) | Self::Other(error) => error,
            Self::EndpointRefused
            | Self::NoData
            | Self::DataTooLong
            | Self::NotBase64
            | Self::NotJson
            | Self::DeviceError
            | Self::Nonce
            | Self::Salt
            | Self::Cost
            | Self::Status => RciError::Auth(AuthError::Rejected),
        }
    }
}

/// One request of the exchange that stopped it.
#[derive(Debug)]
pub(crate) struct Failure {
    /// The step that failed; it is the log field `phase`.
    pub stage: Stage,
    /// The answer's status; absent when none arrived.
    pub status: Option<StatusCode>,
    /// How many `Set-Cookie` headers the answer carried.
    pub set_cookies: usize,
    /// Why it failed.
    pub fault: Fault,
}

impl Failure {
    /// A request that got no answer, or a step that ran before any.
    pub(crate) const fn unanswered(stage: Stage, fault: Fault) -> Self {
        Self {
            stage,
            status: None,
            set_cookies: 0,
            fault,
        }
    }

    /// A request or a local step that raised `error` before any answer was read.
    pub(crate) const fn raised(stage: Stage, error: RciError) -> Self {
        Self::unanswered(stage, Fault::Other(error))
    }

    /// A fault found in `response`.
    pub(crate) fn answered(stage: Stage, response: &Response, fault: Fault) -> Self {
        Self {
            stage,
            status: Some(response.status()),
            set_cookies: set_cookie_count(response.headers()),
            fault,
        }
    }

    /// Whether the router refused the login at the first phase: a 401 without `X-NDM-Data`, which
    /// KeeneticOS 5.2 answers for an account it holds no ndw4 form of (a password set before 5.2).
    /// Only the login and the client nonce were sent, nothing derived from the password.
    pub(crate) fn login_refused(&self) -> bool {
        self.stage == Stage::Challenge
            && self.status == Some(StatusCode::UNAUTHORIZED)
            && matches!(self.fault, Fault::NoData)
    }

    /// The class of the answer's status, such as `4xx`.
    pub(crate) fn status_class(&self) -> Option<&'static str> {
        self.status.map(|status| match status.as_u16() {
            100..=199 => "1xx",
            200..=299 => "2xx",
            300..=399 => "3xx",
            400..=499 => "4xx",
            500..=599 => "5xx",
            _ => "other",
        })
    }

    /// The error the caller of the exchange sees.
    pub(crate) fn into_error(self) -> RciError {
        self.fault.into_error()
    }
}

/// How many `Set-Cookie` headers `headers` holds.
pub(crate) fn set_cookie_count(headers: &HeaderMap) -> usize {
    headers.get_all(SET_COOKIE).iter().count()
}

#[cfg(test)]
mod tests {
    use reqwest::StatusCode;

    use super::{Failure, Fault, Stage};

    /// Only a first-phase 401 without data is a refused login (not 2xx/3xx/4xx/5xx, not later phases).
    #[test]
    #[expect(
        clippy::missing_panics_doc,
        reason = "test functions document their claim via #[test], not docstring panic semantics"
    )]
    fn only_a_first_phase_401_without_data_is_a_refused_login() {
        let make_failure = |stage, status| Failure {
            stage,
            status: Some(status),
            set_cookies: 0,
            fault: Fault::NoData,
        };
        assert!(make_failure(Stage::Challenge, StatusCode::UNAUTHORIZED).login_refused());
        for status in [
            StatusCode::OK,
            StatusCode::FORBIDDEN,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            assert!(
                !make_failure(Stage::Challenge, status).login_refused(),
                "non-401 at Challenge should not be login_refused"
            );
        }
        for stage in [Stage::Proof, Stage::Confirmation, Stage::SessionCheck] {
            assert!(
                !make_failure(stage, StatusCode::UNAUTHORIZED).login_refused(),
                "401 at {stage:?} should not be login_refused"
            );
        }
    }
}
