// SPDX-License-Identifier: AGPL-3.0-only

//! What a format's protocol is held to, whichever crate serves it: who
//! may do what ([`gate`]) and how long an answer may be kept
//! ([`cache`]), pure tables, so that the formats that ask them answer
//! alike and a format's own tests can run them (some formats ask the
//! rights rule so far; every answer's Cache-Control is its cache
//! class's); what each of its routes declares to the rule ([`route`]) and
//! the words of its refusals ([`refuse`]); the bodies its requests and
//! replies carry ([`body`]) and the replies every format gives
//! ([`reply`]), how its query and its upload forms are read ([`query`],
//! [`form`]); what it asks of the server, which keeps its repositories'
//! state for it, and of its caller ([`host`]); what it says of the
//! files of its repositories' trees, which the server serves
//! ([`tree`]), and of its proxies and groups ([`rules`]), which member
//! of a group answers a name ([`group`]), and what its proxies ask
//! their upstreams through the server's fetch coordinator ([`fetch`]);
//! the client address of the request a blocking call is made for
//! ([`client`]).

pub mod body;
pub mod cache;
pub mod client;
pub mod fetch;
pub mod form;
pub mod gate;
pub mod group;
pub mod host;
pub mod query;
pub mod refuse;
pub mod reply;
pub mod route;
pub mod rules;
pub mod tree;

pub use gate::{Gate, Need, Refusal, Role, Visibility, decide};
pub use host::{Caller, Failed, StoreError, Who};
pub use refuse::{Refuse, Refused};
pub use route::{Credential, Label, Route, Words};
