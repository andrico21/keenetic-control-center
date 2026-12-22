//! The `nvox` commands: the DECT base, SIP lines, phone ports, call history and the phone book.

use clap::Subcommand;

/// The `nvox` commands.
#[derive(Debug, Subcommand)]
#[non_exhaustive]
pub enum NvoxCommand {
    /// Show the telephony configuration: the DECT base, handsets, phone ports and SIP lines (a
    /// password or PIN only as set or not set).
    Show,
    /// Show what the telephony service reports: its state, phone ports, line registrations and
    /// handsets.
    Status,
    /// List the options this router offers: key, arguments, and whether each can be set or
    /// returned to its default.
    Options,
    /// List one page of the call history.
    Calls {
        /// How many calls to skip.
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// How many calls to show, at most 100.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// List one page of the phone book.
    Contacts {
        /// How many contacts to skip.
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// How many contacts to show, at most 100.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Set an option (`kcc nvox options` lists the keys): one value for each argument it takes,
    /// none to switch a switch on. A credential (a SIP password, the DECT PIN) is read from
    /// `--password-file`, `KCC_PASSWORD` or a hidden prompt, never from the command line.
    Set {
        /// The option's key, such as `sip.login`.
        key: String,
        /// The SIP line, phone port or handset the option belongs to, exactly as the router
        /// lists it.
        #[arg(long)]
        item: Option<String>,
        /// The values, one for each argument the option takes.
        values: Vec<String>,
    },
    /// Return an option to its default: switch a switch off, or take away the rows of a list
    /// option.
    Reset {
        /// The option's key.
        key: String,
        /// The SIP line, phone port or handset the option belongs to.
        #[arg(long)]
        item: Option<String>,
    },
    /// Add a SIP line: built disabled and read back, then enabled when `--enable` is given, and
    /// removed again when a step fails. The password is read like `set` reads a credential.
    LineAdd(LineArguments),
    /// Remove a SIP line with everything it holds.
    LineRemove {
        /// The line's id, exactly as the router lists it.
        id: String,
    },
    /// Clear the call history: every call is deleted (a destructive change).
    ClearHistory,
    /// Show the incoming call filter of every SIP line: its switches and the numbers of its blocked
    /// and allowed lists (private: nothing of them is logged).
    Filters,
    /// Add a number to the blocked or the allowed list of a SIP line.
    FilterAdd(FilterArguments),
    /// Replace a number of a list with another, in its place.
    FilterEdit {
        /// The list's word, `blacklist` or `whitelist`.
        list: String,
        /// The SIP line, exactly as the router lists it.
        line: String,
        /// The number to replace.
        from: String,
        /// Its replacement.
        to: String,
    },
    /// Remove a number from a list; the last number takes the list away.
    FilterRemove(FilterArguments),
}

/// The arguments of `nvox filter-add` and `nvox filter-remove`.
#[derive(Debug, clap::Args)]
#[non_exhaustive]
pub struct FilterArguments {
    /// The list's word, `blacklist` or `whitelist`.
    pub list: String,
    /// The SIP line, exactly as the router lists it.
    pub line: String,
    /// The number: digits with an optional leading `+`, at most 32 characters.
    pub number: String,
}

/// The arguments of `nvox line-add`.
#[derive(Debug, clap::Args)]
#[non_exhaustive]
pub struct LineArguments {
    /// The new line's id: letters, digits, `-` and `_`.
    pub id: String,
    /// The account name at the provider.
    #[arg(long)]
    pub login: String,
    /// The provider's domain.
    #[arg(long)]
    pub domain: String,
    /// The line's name.
    #[arg(long)]
    pub name: Option<String>,
    /// The outbound proxy.
    #[arg(long)]
    pub proxy: Option<String>,
    /// The transport, as the router's catalog spells it.
    #[arg(long)]
    pub transport: Option<String>,
    /// Enable the line once it is built.
    #[arg(long)]
    pub enable: bool,
}
