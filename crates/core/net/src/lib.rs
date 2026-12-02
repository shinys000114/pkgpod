// SPDX-License-Identifier: AGPL-3.0-only

//! Fetches from elsewhere, held to the reach of who set the address.
//!
//! [`Egress`] makes every outbound HTTP client and the address every
//! rsync is run against. A client is held to a [`Scope`]: the hosts it
//! fetches from at [`Reach::Internal`] (the trusted host of an address a
//! server admin set, or every host for the server's own settings);
//! every other host is at [`Reach::Public`], which takes global
//! addresses only. The server's `upstream_allow` ([`Allow`]) opens
//! names and networks to every fetch. Each client has:
//!
//! - a resolver that drops the addresses outside the reach, at connect
//!   time, so a name that resolves elsewhere later (DNS rebinding) is
//!   checked again;
//! - a check of a host written as an address, which no resolver sees,
//!   before a request is sent ([`Client::request`]) and at each redirect;
//! - redirects of at most [`MAX_REDIRECTS`] hops, never from https to
//!   http;
//! - no proxy from the environment (`HTTP_PROXY`, `HTTPS_PROXY`,
//!   `ALL_PROXY`): through a proxy the resolver is never asked;
//! - the server's `egress_proxy` ([`Proxy`]), if one is set. The proxy
//!   resolves names, so the check is weaker then: it sees host names
//!   only (an address is still checked by its class).
//!
//! rsync, a program of its own, is given the checked address in place
//! of the name and an environment cleared of what would take it
//! elsewhere ([`Egress::rsync_target`]).

mod allow;
mod egress;
mod policy;

pub use allow::{Allow, AllowError};
pub use egress::{
    Checked, Client, Egress, Lookup, Names, Options, Proxy, ProxyError, RsyncTarget, System,
};
pub use policy::{MAX_REDIRECTS, Reach, Refused, Scope, refused};
