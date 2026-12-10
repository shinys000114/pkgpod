// SPDX-License-Identifier: AGPL-3.0-only

//! What a format says of its proxies and its groups, which the server
//! serves alike for every format: which request is which document or
//! file of the upstream ([`ProxyRules`]), and which a group asks of its
//! members, and how it merges their answers ([`GroupRules`]). The
//! server keeps what is the same for all (fetching, keeping and
//! renewing what is kept, rights, listings, the members' order); a
//! format says only what is its own, and its own tests can ask it.

use std::collections::BTreeSet;

use http::{HeaderMap, StatusCode};
use pkgpod_base::addr::Address;
use pkgpod_engine::cache::CacheKind;
use serde_json::Value;

use crate::body::Response;

/// A future the rules give the server, which it may send between
/// threads.
pub use futures_util::future::BoxFuture;

/// What a request through a proxy is.
#[derive(Debug, Clone, PartialEq)]
pub struct Asked {
    /// The path under the upstream's base, and in the cache.
    pub path: String,
    pub kind: CacheKind,
    /// The package (for `exclude`, groups and statistics).
    pub name: String,
    /// A file's version (pins go by it).
    pub version: String,
    /// Served whole, it is a download.
    pub count: bool,
    /// Where upstream it is, when not at the path under the base (a URL
    /// the cached metadata named).
    pub url: Option<String>,
    /// What it must hash to, as the upstream's metadata says.
    pub expect: Option<Expect>,
}

/// Largest document a proxy fetches (a packument, a simple page, an
/// index file, maven-metadata, a files listing): past it the fetch
/// fails, and nothing is kept.
pub const MAX_META: u64 = 256 << 20;

/// Largest file a proxy fetches.
pub const MAX_FILE: u64 = 4 << 30;

/// Largest text a format's rules peek at ([`ProxyCx::peek`]): maven's
/// `.sha1` beside a file.
pub const MAX_PEEK: u64 = 4 << 10;

/// Largest document a format's rules read at a fallback to find a file
/// there ([`FallbackCx::get`]: pypi's project page): read whole into
/// memory and kept nowhere, so far below a document's [`MAX_META`]. A
/// larger one finds nothing there.
pub const MAX_LOCATE: u64 = 4 << 20;

/// The most a proxy fetches of `kind`, where its format's rules say no
/// other ([`ProxyRules::limit`]): a document [`MAX_META`], a file
/// [`MAX_FILE`].
pub fn limit_of(kind: CacheKind) -> u64 {
    match kind {
        CacheKind::Meta => MAX_META,
        _ => MAX_FILE,
    }
}

/// A digest a file must have.
#[derive(Debug, Clone, PartialEq)]
pub enum Expect {
    Sha1(String),
    Sha256(String),
    Sha512(Vec<u8>),
}

/// What a format's rules may ask of the proxy they prepare a request
/// for.
pub trait ProxyCx: Send + Sync {
    /// The upstream's base URL, ending in `/`.
    fn base(&self) -> &str;
    /// The document `a` names, as the proxy reads it for a request
    /// (from what it keeps, or fetched, kept and renewed as any): its
    /// bytes (none where what is kept cannot be read), or `None` where
    /// the upstream has none. An error is the upstream's or the
    /// server's, in words the proxy's answer gives.
    fn doc<'a>(&'a self, a: &'a Asked) -> BoxFuture<'a, Result<Option<Vec<u8>>, String>>;
    /// The text at `path` under the upstream's base (maven's `.sha1`
    /// beside a file): what a request for `path` kept, while it is
    /// fresh; else asked of the upstream once for all who peek at it
    /// meanwhile, and kept nowhere. `None` where the upstream has none,
    /// it is not text or larger than [`MAX_PEEK`], or it could not be
    /// had. A proxy that has no upstream to ask (a test's) answers
    /// `None`.
    fn peek<'a>(&'a self, _path: &'a str) -> BoxFuture<'a, Option<String>> {
        Box::pin(async { None })
    }
}

/// What a format's rules may ask of one of a proxy's fallbacks as they
/// find a file there ([`ProxyRules::locate`]).
pub trait FallbackCx: Send + Sync {
    /// The fallback's base URL, ending in `/`: an address as the
    /// proxy's upstream is.
    fn base(&self) -> &str;
    /// The bytes at `url` there (asked in `accept`, at most `limit` of
    /// them, and never more than [`MAX_LOCATE`]), kept nowhere and
    /// served to no one: what says where its files are. `None` where it
    /// has none or they could not be had.
    fn get<'a>(
        &'a self,
        url: &'a str,
        accept: Option<&'static str>,
        limit: u64,
    ) -> BoxFuture<'a, Option<Vec<u8>>>;
}

/// The refusal of a proxy's `fallbacks` where its format's files cannot
/// come from one: what one sends is taken only where its digest is
/// known before it is fetched.
pub fn no_fallbacks(fallbacks: &[&Address]) -> Result<(), String> {
    match fallbacks {
        [] => Ok(()),
        _ => Err("setting fallbacks: this format's proxies take none: a file's digest is not known before it is fetched, so one from elsewhere could not be checked".into()),
    }
}

/// The document a proxy keeps for a request, as [`ProxyRules::make`]
/// is given it with the request's parts it needs.
pub struct Doc<'a> {
    /// The document's bytes as kept (none where they could not be read).
    pub bytes: &'a [u8],
    /// Whether the request is another path's read from this document
    /// (see [`ProxyRules::view`]).
    pub view: bool,
    /// The proxy's address as the request reached it, ending in `/`.
    pub base: &'a str,
    /// The request's headers.
    pub headers: &'a HeaderMap,
    /// Whether it is a HEAD.
    pub head: bool,
    /// The versions of the document's package its answer leaves out
    /// (hidden, quarantined, or newer than the proxy's cooldown lets
    /// through), named as [`ProxyRules::versions`] names them. Empty
    /// ([`NO_VERSIONS`]): the answer is the one made without it, byte
    /// for byte.
    pub hidden: &'a BTreeSet<String>,
}

/// No versions to leave out of a document ([`Doc::hidden`]).
pub static NO_VERSIONS: BTreeSet<String> = BTreeSet::new();

/// Seconds since the Unix epoch of an RFC 3339 time
/// (`2026-12-10T08:00:00.123Z`, `2026-12-10T17:00:00+09:00`), as npm's
/// `time`, PyPI's `upload-time` and go's `.info` write them; a fraction
/// of a second is dropped. `None`: not such a time.
pub fn rfc3339(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |at: usize, n: usize| -> Option<i64> {
        let d = b.get(at..at + n)?;
        d.iter()
            .all(u8::is_ascii_digit)
            .then(|| d.iter().fold(0, |x, c| x * 10 + i64::from(c - b'0')))
    };
    let at = |i: usize, c: &[u8]| b.get(i).is_some_and(|x| c.contains(x));
    if !(at(4, b"-") && at(7, b"-") && at(10, b"Tt ") && at(13, b":") && at(16, b":")) {
        return None;
    }
    let (y, m, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (hh, mm, ss) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days_in = match m {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if !(1..=days_in).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let mut i = 19;
    if at(i, b".") {
        i += 1;
        let digits = b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        i += digits;
    }
    let offset = match b.get(i) {
        Some(b'Z' | b'z') if i + 1 == b.len() => 0,
        Some(sign @ (b'+' | b'-')) if i + 6 == b.len() && at(i + 3, b":") => {
            let (oh, om) = (num(i + 1, 2)?, num(i + 4, 2)?);
            if oh > 23 || om > 59 {
                return None;
            }
            let o = oh * 3600 + om * 60;
            if *sign == b'+' { o } else { -o }
        }
        _ => return None,
    };
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss - offset)
}

/// What a proxy's or a group's own document (cargo's config.json),
/// asked of no upstream and no member, is made for: the parts of the
/// request and of the repository it needs.
pub struct Own<'a> {
    /// The repository's address as the request reached it, ending in
    /// `/`.
    pub base: &'a str,
    /// Whether a caller is to say who it is: the repository is not
    /// effectively public (a group's every member it lists too).
    pub auth: bool,
    /// The request's headers.
    pub headers: &'a HeaderMap,
    /// Whether it is a HEAD.
    pub head: bool,
}

/// The answer [`ProxyRules::make`] makes of a kept document.
pub enum Made {
    /// This answer.
    Reply(Response),
    /// None: the proxy answers that it has nothing there.
    Lost,
    /// The document is not what the format reads: the proxy answers
    /// 502 with these words.
    Unreadable(&'static str),
}

/// What kind of failure a proxy met asking its upstream, as the
/// server's log tells them: each kind of each proxy once a while, so
/// that one going on keeps no other untold. A closed set, so that what
/// a caller asks for makes no more of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Failure {
    /// Nothing to ask: its upstream setting, with what was asked for,
    /// names nothing that can be asked.
    Nowhere,
    /// No answer: not reached, not in time, or cut off.
    Unanswered,
    /// An answer with this status, an error.
    Answered(u16),
    /// No answer or an error, where its client does not tell which (an
    /// OCI registry's).
    Asking,
    /// What it sent is not what its digest says.
    Digest,
    /// What it sent cannot be used: not the document its format reads,
    /// larger than is kept, or moved out of it.
    Unusable,
    /// Here: what it sent could not be stored or recorded.
    Here,
}

/// A format's rules for its proxies.
pub trait ProxyRules: Send + Sync {
    /// What a request is (its path in the repository), or `None` where
    /// nothing is to be asked of the upstream.
    fn classify(&self, rel: &[String]) -> Option<Asked>;
    /// The path of the document a request is read from where it is not
    /// its own (npm's dist-tags of a package, from its packument): then
    /// that path is classified, and [`ProxyRules::make`] told so.
    fn view<'r>(&self, _rel: &'r [String]) -> Option<&'r [String]> {
        None
    }
    /// Whether the request at `rel` is the proxy's own document
    /// ([`ProxyRules::own`]), which it asks no upstream for.
    fn is_own(&self, _rel: &[String]) -> bool {
        false
    }
    /// The proxy's own document at `rel` (see [`Own`]); `None`: the
    /// proxy answers that it has nothing there.
    fn own(&self, _rel: &[String], _o: Own<'_>) -> Option<Response> {
        None
    }
    /// The answer to a request at `rel` (its path as asked, `raw_path`)
    /// before anything is classified or asked of the upstream, where
    /// the format has one: a redirect to where the format names what is
    /// asked (pypi's project page by its name normalized).
    fn redirect(&self, _rel: &[String], _raw_path: &str) -> Option<Response> {
        None
    }
    /// What to ask the upstream for `a` in (an Accept header).
    fn accept(&self, _a: &Asked) -> Option<&'static str> {
        None
    }
    /// The most the proxy fetches for `a`: past it the fetch fails, and
    /// nothing is kept. As its kind says ([`limit_of`]), unless the
    /// format knows `a` to be smaller (cargo's `config.json`) or a file
    /// asked for again (a maven SNAPSHOT's). A document's above
    /// [`MAX_META`] is fetched as a file is: a minute for each part,
    /// with no cap on the whole.
    fn limit(&self, a: &Asked) -> u64 {
        limit_of(a.kind)
    }
    /// Before `a` is fetched (a file not kept yet; any document): where
    /// it is and what it must hash to, as the upstream says. False if
    /// the upstream has no such thing.
    fn prepare<'a>(
        &'a self,
        _cx: &'a dyn ProxyCx,
        _a: &'a mut Asked,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async { Ok(true) })
    }
    /// Whether the answer to `a` is made from the document kept for it
    /// by [`ProxyRules::make`] (else what is kept is served as it is).
    fn makes(&self, _a: &Asked) -> bool {
        false
    }
    /// The answer to `a` made from the document kept for it, the
    /// versions [`Doc::hidden`] names left out.
    fn make(&self, _a: &Asked, _doc: Doc<'_>) -> Made {
        Made::Lost
    }
    /// Whether [`ProxyRules::make`] leaves versions out of the answer to
    /// `a` ([`Doc::hidden`]). Where it does not make that answer
    /// otherwise ([`ProxyRules::makes`]: cargo's index file, go's list,
    /// maven's metadata, served as kept), the server makes it so only
    /// where it has versions to leave out.
    fn leaves_out(&self, _a: &Asked) -> bool {
        false
    }
    /// The versions the document kept for `a` lists, each with the time
    /// the upstream says it was published (seconds since the Unix
    /// epoch) where the document gives one: what a first sight and a
    /// cooldown read, and what [`Doc::hidden`] names. `None`: `a` is no
    /// document that lists versions, or it cannot be read.
    fn versions(&self, _a: &Asked, _bytes: &[u8]) -> Option<Vec<(String, Option<i64>)>> {
        None
    }
    /// Where `a` is a checksum of a document that versions may be left
    /// out of ([`ProxyRules::leaves_out`]: maven's
    /// `maven-metadata.xml.sha1` and the other digests beside it): that
    /// document's request. Where versions are left out of it, `a` is
    /// answered with [`ProxyRules::sum`], not as kept (the checksum of
    /// the upstream's whole document).
    fn sum_of(&self, _a: &Asked) -> Option<Asked> {
        None
    }
    /// The body that answers checksum `a` ([`ProxyRules::sum_of`]) where
    /// the versions `hidden` are left out of its document, whose bytes as
    /// kept are `doc`: the checksum of the body [`ProxyRules::make`]
    /// answers for that document. `None`: `doc` cannot be read.
    fn sum(&self, _a: &Asked, _doc: &[u8], _hidden: &BTreeSet<String>) -> Option<String> {
        None
    }
    /// The path of the document that says whether the upstream has
    /// package `name`, as a group names it, if it can have one.
    fn name_doc(&self, name: &str) -> Option<String>;
    /// The name the proxy knows package `name` by, as a group names it
    /// (its `exclude` list reads that name): maven's directory is
    /// `groupId:artifactId` to its proxy. `None`: no package the
    /// upstream can have.
    fn proxy_name(&self, name: &str) -> Option<String> {
        Some(name.to_string())
    }
    /// What a write at `rel` is told in the format's words where the
    /// format has some for that path (npm's own endpoints: its hosted
    /// registry's 404), when the gate refuses it as read through (to a
    /// caller who logged in: an anonymous one is asked to log in first);
    /// else the proxy's refusal.
    fn own_write(&self, _rel: &[String]) -> Option<Response> {
        None
    }
    /// What the proxy tells a reader of what it has not, in the format's
    /// words where it has some (npm's JSON, as its hosted registry's
    /// 404); none: the server's 404.
    fn not_found(&self) -> Option<Response> {
        None
    }
    /// Whether a proxy's upstream and fallbacks, as they are set
    /// (parsed for the format's proxies already; `None`: no upstream),
    /// are ones the format's proxies take: else the words of the
    /// refusal. Fallbacks are refused unless the format says where its
    /// files are at one ([`ProxyRules::locate`]).
    fn check_settings(
        &self,
        _upstream: Option<&Address>,
        fallbacks: &[&Address],
    ) -> Result<(), String> {
        no_fallbacks(fallbacks)
    }
    /// Where file `a`, whose digest the upstream's metadata gave
    /// (`a.expect`), is at fallback `cx` (a URL; `None`: not there), as
    /// the format lays its files out or as the fallback's own documents
    /// say. The file is asked there only where the upstream failed, and
    /// taken only of that digest.
    fn locate<'a>(
        &'a self,
        _cx: &'a dyn FallbackCx,
        _a: &'a Asked,
    ) -> BoxFuture<'a, Option<String>> {
        Box::pin(async { None })
    }
    /// Whether the upstream is a file server, whose directories are
    /// listings and whose files may be replaced under the same name: a
    /// directory is then read as its listing (followed where the
    /// upstream moves it), a file streamed to the client as it arrives
    /// while it is kept, and asked for again, as a document is, once
    /// old.
    fn file_server(&self) -> bool {
        false
    }
}

/// What a request through a group asks of its members.
#[derive(Debug, Clone, PartialEq)]
pub enum GroupAsk {
    /// Answered by the first member that has this state-tree directory
    /// (a proxy: whose upstream has this package).
    Name(String),
    /// By the first member that answers it (not with 404).
    First,
    /// The group's own note, which tells a client how to read through
    /// it ([`GroupRules::note`]).
    Note,
    /// A directory listing: the entries of the members it asks.
    Listing,
    /// The format's list of packages: the names of the directories the
    /// members it asks have there, merged, as the format answers them
    /// ([`GroupRules::packages`]); without its slash, the redirect to
    /// it.
    Packages,
    /// The address without its slash: the redirect to the listing.
    Slash,
    /// The group's own document ([`GroupRules::own`]), asked of no
    /// member.
    Own,
    /// A search: the hits of the members it asks, merged.
    Search,
    /// Not through a group (a member's label).
    Nothing,
}

/// A package as a group names it ([`GroupRules::key`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The state-tree directory a hosted member keeps it in, as
    /// [`GroupAsk::Name`] names it: what a member is asked whether it
    /// has (a cargo crate's lower-case name, maven's `com/acme/x`).
    pub exact: String,
    /// The format's canonical key of it, the one
    /// `pkgpod_engine::Format::name_key` gives its catalog name and a
    /// proxy's [`Asked::name`] of it: what the names a repository has
    /// held are kept by (a pypi project's PEP 503 name, maven's
    /// `com.acme:x`).
    pub canon: String,
}

/// A format's rules for its groups.
pub trait GroupRules: Send + Sync {
    /// What a request is (its path in the repository; `dir_url`: its
    /// URL ends in `/`).
    fn ask(&self, rel: &[String], dir_url: bool) -> GroupAsk;
    /// The canonical key ([`Key::canon`]) of the package at state-tree
    /// directory `exact`, a [`GroupAsk::Name`]'s: as it is, unless the
    /// format folds names its clients take as the same, or names a
    /// package otherwise than by its directory.
    fn canon(&self, exact: &str) -> String {
        exact.to_string()
    }
    /// The package a request at `rel` names ([`GroupRules::ask`]'s
    /// [`GroupAsk::Name`]) and its canonical key; `None` where it names
    /// none.
    fn key(&self, rel: &[String], dir_url: bool) -> Option<Key> {
        match self.ask(rel, dir_url) {
            GroupAsk::Name(exact) => Some(Key {
                canon: self.canon(&exact),
                exact,
            }),
            _ => None,
        }
    }
    /// The canonical keys whose being held keeps the package of key
    /// `canon` from the group's proxies (see [`crate::group`]): its own;
    /// go's every module path a segment shorter too, so that a module
    /// nested in one the group holds (`example.com/acme/x/sub`) is not
    /// taken from a proxy in its place.
    fn held_keys(&self, canon: &str) -> Vec<String> {
        vec![canon.to_string()]
    }
    /// The state-tree directories of the packages a name of key `canon`
    /// lies inside, where the format's clients ask for such a name as a
    /// package: where a hosted member has one of them, a name the group
    /// keeps from its proxies (held or reserved) is one it has not (its
    /// 404, still asked of no proxy), not a refusal. Go's `<module>/@v`
    /// of every module path a segment shorter: go asks each prefix of a
    /// package's path as a module, and stops at an answer other than
    /// 404 or 410 though a shorter one is the module. None by default.
    fn enclosing(&self, _canon: &str) -> Vec<String> {
        Vec::new()
    }
    /// The state-tree directories whose being in a hosted member's tree
    /// says that a name of key `canon` lies above packages it has, a
    /// path on the way to them that the format's clients ask for as a
    /// package. Where no member has the name itself and the group does
    /// not keep it, it is then one the group has not (its 404), asked
    /// of no proxy: a team's own paths never reach a proxy's upstream.
    /// Go's module path itself (`example.com/acme` above the module
    /// `example.com/acme/tool`): go asks each prefix of a package's
    /// path as a module. None by default.
    fn above(&self, _canon: &str) -> Vec<String> {
        Vec::new()
    }
    /// Whether what the group's policy reads of a request that names no
    /// package ([`GroupAsk::First`], a [`GroupAsk::Listing`]'s entries)
    /// is its path: files', whose patterns are path prefixes. Else such
    /// a request is answered by the members' order alone.
    fn by_path(&self) -> bool {
        false
    }
    /// What the group answers where its policy refuses a name, `words`
    /// saying why (blocked, or kept for its own members): plain text,
    /// 404, as a name it has not; in the format's shape where it has
    /// one (npm's JSON error), with the status its clients stop at
    /// (go's 403: with 404 a GOPROXY list goes on to the next proxy,
    /// or to the source, for a name the group keeps; but see
    /// [`GroupRules::enclosing`]).
    fn refused(&self, words: &str) -> Response {
        crate::reply::text(StatusCode::NOT_FOUND, format!("{words}\n"))
    }
    /// The lines of a group's note that tell a client how to read
    /// through group `group` at its address `base`.
    fn note(&self, _group: &str, _base: &str) -> Option<String> {
        None
    }
    /// The lines of a group's note that tell a client how to publish
    /// through group `group` at its address `base`, where it has a
    /// deploy member (its format's groups take one: see
    /// `pkgpod_engine::Format::deploys`), as [`GroupRules::note`]'s.
    fn publish(&self, _group: &str, _base: &str) -> Option<String> {
        None
    }
    /// The file, or directory, whose being in a hosted member's tree
    /// says that it has the package at state-tree directory `key`, where
    /// the directory alone does not say it (maven's metadata: `com/acme`
    /// may be only the way to `com.acme.tools:x`; go's `<module>/@v`:
    /// `example.com/acme/tool` may be only the way to the module
    /// `example.com/acme/tool/sub`, then a path above it: see
    /// [`GroupRules::above`]). `None`: the directory says it.
    fn name_file(&self, _key: &str) -> Option<String> {
        None
    }
    /// The group's own document at `rel` (see [`Own`]); `None`: the
    /// group answers that it has nothing there.
    fn own(&self, _rel: &[String], _o: Own<'_>) -> Option<Response> {
        None
    }
    /// What a write at `rel` is told in the format's words where the
    /// format has some for that path (npm's own endpoints: its hosted
    /// registry's 404), when the gate refuses it as read through (to a
    /// caller who logged in: an anonymous one is asked to log in first);
    /// else the group's refusal.
    fn own_write(&self, _rel: &[String]) -> Option<Response> {
        None
    }
    /// What the group tells a reader of what it has not, in the format's
    /// words where it has some (npm's JSON, as its hosted registry's
    /// 404); none: the server's 404.
    fn not_found(&self) -> Option<Response> {
        None
    }
    /// The list of packages `names` (sorted, each once) as the format
    /// answers it to a request with headers `h` (a HEAD if `head`);
    /// `incomplete`, words that say what it may lack, where some member
    /// could not be read. None where the format has no such list.
    fn packages(
        &self,
        _names: &[String],
        _h: &HeaderMap,
        _head: bool,
        _incomplete: Option<&str>,
    ) -> Option<Response> {
        None
    }
    /// The query a member's search is asked with, of the caller's
    /// `query`. A format that asks no search is never asked this.
    fn member_query(&self, query: &str) -> String {
        query.to_string()
    }
    /// The hits of a member's answer to a search.
    fn hits<'v>(&self, _answer: &'v Value) -> &'v [Value] {
        &[]
    }
    /// What names a hit: of two with the same, the first member's is
    /// kept.
    fn hit_name<'v>(&self, hit: &'v Value) -> &'v Value {
        hit
    }
    /// The search's answer: the merged `hits`, cut to the page the
    /// caller's `query` asks for.
    fn search_answer(&self, _hits: Vec<Value>, _query: &str) -> Value {
        Value::Null
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 3339 times as registries write them: UTC with or without a
    /// fraction, an offset either way, the epoch and a leap day; what
    /// is not one is none.
    #[test]
    fn reads_rfc3339_times() {
        for (s, want) in [
            ("1970-01-01T00:00:00Z", Some(0)),
            ("2026-12-10T08:00:00.123Z", Some(1_796_889_600)),
            ("2026-12-10T08:00:00.123456Z", Some(1_796_889_600)),
            ("2026-12-10T17:00:00+09:00", Some(1_796_889_600)),
            ("2026-12-10T03:30:00-04:30", Some(1_796_889_600)),
            ("2026-12-10t08:00:00z", Some(1_796_889_600)),
            ("2024-02-29T00:00:00Z", Some(1_709_164_800)),
            ("1969-12-31T23:59:59Z", Some(-1)),
            ("2023-02-29T00:00:00Z", None),
            ("2026-13-01T00:00:00Z", None),
            ("2026-12-10T24:00:00Z", None),
            ("2026-12-10T08:00:00", None),
            ("2026-12-10T08:00:00.Z", None),
            ("2026-12-10T08:00:00Zjunk", None),
            ("2026-12-10", None),
            ("", None),
        ] {
            assert_eq!(rfc3339(s), want, "{s}");
        }
    }
}
