//! How the auth fixture ends the ndw4 exchange.

/// How the fixture ends the ndw4 exchange after it verified the client's signature proof.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum Ndw4Finish {
    /// The confirmation is answered 200 and the session cookie is recognised.
    #[default]
    Accept,
    /// The confirmation is answered 401 without data.
    RefuseConfirmation,
    /// The confirmation is answered 200 with an `X-NDM-Data` header that is not base64.
    UnreadableConfirmation,
    /// The confirmation is answered 200 but `GET /auth` with the session cookie is answered 401.
    RefuseSessionCheck,
}
