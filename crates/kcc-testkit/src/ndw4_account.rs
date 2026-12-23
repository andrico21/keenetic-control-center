//! Whether the auth fixture's account has an ndw4 sign-in.

/// Whether the router holds the fixture's account in the ndw4 form.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum Ndw4Account {
    /// The account has an ndw4 sign-in: the exchange runs.
    #[default]
    Enrolled,
    /// The account's password predates KeeneticOS 5.2, so the router holds only its ndw2 form: the
    /// first ndw4 phase is answered 401 with the sign-in challenge and no `X-NDM-Data`, that
    /// challenge's session is spent, and ndw2 on a fresh challenge signs in.
    Legacy,
}
