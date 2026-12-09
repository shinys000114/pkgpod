// SPDX-License-Identifier: AGPL-3.0-only

//! The formats compiled into this server, one row each, and what the
//! server asks of each by its id. Built once, the first time it is
//! asked for; the App holds it.

use std::sync::{Arc, LazyLock};

use axum::extract::Request;
use axum::http::Method;
use axum::response::Response;
use futures_util::future::BoxFuture;
use pkgpod_engine::tree::Tree;
use pkgpod_engine::{Engine, Format, Kind, RepoInfo, Version};
use pkgpod_proto::refuse::{Refuse, Server};
use pkgpod_proto::route::Route;
use pkgpod_proto::rules::{GroupRules, ProxyRules};
use pkgpod_proto::tree::TreeRules;

use crate::App;
use crate::serving::At;

/// A format's client protocol on its repositories' addresses: the
/// requests it claims it answers, before and instead of the tree.
pub(crate) trait Serve: Send + Sync {
    /// Whether the request is the protocol's (if not, the repository's
    /// tree answers it), by its method and path in the repository alone.
    fn claims(&self, method: &Method, rel: &[String]) -> bool;
    /// What a request it claims declares to the rights gate, which the
    /// dispatch reads before [`Serve::serve`] (see
    /// [`crate::serving::serve_repo`]), by its method and path in a
    /// repository of kind `kind` (its label still on). Every protocol
    /// says it for every request it claims: the gate refuses by it
    /// before any handler runs.
    fn route(&self, method: &Method, rel: &[String], kind: Kind) -> Route;
    /// Whether a request to a proxy or a group of the format is a query
    /// the protocol answers there as at a hosted repository, a read
    /// though not a GET (`npm audit`'s POSTs), rather than one the
    /// proxy's or group's serving refuses as a write. None by default.
    fn query(&self, _method: &Method, _rel: &[String]) -> bool {
        false
    }
    /// Whether the query of a request whose route takes a signed URL
    /// ([`pkgpod_proto::Credential::Signed`]) signs its path `rel` (its
    /// label on) in `repo`: then a caller without a role may read it.
    fn signed(&self, _app: &App, _repo: &RepoInfo, _rel: &[String], _query: &str) -> bool {
        false
    }
    /// Answers a request it claims, which its route's declaration let
    /// on.
    fn serve(&self, app: Arc<App>, at: At, req: Request) -> BoxFuture<'static, Response>;
}

/// What a format answers itself in its repositories' trees, in place of
/// the tree serving's answer: its own pages and files on paths of the
/// tree. Each answers nothing unless the format says otherwise.
pub(crate) trait TreeHooks: Send + Sync {
    /// A file of a mirror's, answered in place of its received tree's
    /// (`inm`: the request's If-None-Match).
    fn mirror_file<'a>(
        &'a self,
        _app: &'a Arc<App>,
        _repo: &'a RepoInfo,
        _rel: &'a [String],
        _head: bool,
        _inm: Option<String>,
    ) -> BoxFuture<'a, Option<Response>> {
        Box::pin(async { None })
    }
    /// An answer to a path of the version asked for, before it is looked
    /// up in the tree (a redirect to the path's right spelling, say).
    fn redirect(&self, _rel: &[String], _raw_path: &str) -> Option<Response> {
        None
    }
    /// A directory's page in place of its listing (`head`: without a
    /// body; `accept` and `inm`: the request's Accept and If-None-Match,
    /// each field's lines joined), if the format has one for it.
    fn dir_page<'a>(
        &'a self,
        _repo: &'a RepoInfo,
        _t: &'a Tree,
        _accept: Option<String>,
        _inm: Option<String>,
        _head: bool,
    ) -> BoxFuture<'a, Option<Response>> {
        Box::pin(async { None })
    }
    /// Whether a file at `rel` (a path of the tree) the version asked for
    /// does not hold is served from a version before it that is kept
    /// ([`pkgpod_engine::Engine::held_before`]): a name a client read in
    /// that version's index, whose content the name says.
    fn kept_from_earlier(&self, _rel: &str) -> bool {
        false
    }
    /// A file of `version` asked for at a snapshot address (a label's, a
    /// version number's), answered in place of the one the version holds
    /// (`inm`: the request's If-None-Match): one the format makes anew
    /// for such an address.
    fn snapshot_file<'a>(
        &'a self,
        _app: &'a Arc<App>,
        _repo: &'a RepoInfo,
        _version: &'a Version,
        _rel: &'a [String],
        _head: bool,
        _inm: Option<String>,
    ) -> BoxFuture<'a, Option<Response>> {
        Box::pin(async { None })
    }
}

/// What a pin (or an unpin) of paths in a proxy's cache reaches there,
/// where its format keeps apart what a path names (an OCI tag's
/// manifest by its digest, its layers): the paths, and that. It blocks.
pub(crate) type PinClosure = fn(&Engine, &RepoInfo, &[String]) -> Vec<String>;

/// What a format answers at a host's root, outside its repositories'
/// addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostClaim {
    /// `/v2/`: the OCI distribution API.
    V2,
    /// `/.well-known/terraform.json`: Terraform's service discovery.
    TerraformDiscovery,
}

/// A format compiled into the server.
pub struct Row {
    pub format: Arc<dyn Format>,
    /// Its client protocol on its repositories' addresses, if it has one
    /// beside the tree.
    pub(crate) serving: Option<&'static dyn Serve>,
    /// Whether its repositories are trees to browse. A registry's (npm,
    /// OCI, cargo, Go, NuGet, …) answer their clients' API only, as
    /// public registries do: host pages list them with their How to install
    /// but link no name, and their address says how to use them.
    pub browsable: bool,
    /// What it answers at a host's root, if anything.
    pub claim: Option<HostClaim>,
    /// What it says of its trees' files, which the tree serving asks
    /// (its Cache-Control rows, …).
    pub tree: TreeRules,
    /// The most an upload by PUT to its trees takes, in bytes: its own
    /// limit on a file it takes in where it has one (it refuses more),
    /// else any upload's. The body is refused as it passes it.
    pub put_max: u64,
    /// What it answers itself in its trees, if anything.
    pub(crate) tree_hooks: Option<&'static dyn TreeHooks>,
    /// What it says of its proxies' requests, if its proxies are the
    /// proxy serving's (else that serving has no request to ask of an
    /// upstream for it).
    pub(crate) proxy_rules: Option<&'static dyn ProxyRules>,
    /// What it says of its groups' requests, if its groups are the
    /// group serving's (else that serving asks no member for it).
    pub(crate) group_rules: Option<&'static dyn GroupRules>,
    /// What a pin in its proxies' caches reaches, if more than the
    /// paths named.
    pub(crate) pin_closure: Option<PinClosure>,
    /// Its words for the rights gate's refusals (and its proxies' and
    /// groups' 404s): the server's, but where it has its own.
    pub(crate) refusals: &'static dyn Refuse,
}

impl Row {
    fn of(format: impl Format + 'static) -> Row {
        Row {
            format: Arc::new(format),
            serving: None,
            browsable: true,
            claim: None,
            tree: TreeRules::DEFAULT,
            put_max: pkgpod_proto::body::MAX_UPLOAD,
            tree_hooks: None,
            proxy_rules: None,
            group_rules: None,
            pin_closure: None,
            refusals: &Server,
        }
    }

    fn tree(self, tree: TreeRules) -> Row {
        Row { tree, ..self }
    }

    fn put_max(self, put_max: u64) -> Row {
        Row { put_max, ..self }
    }

    fn hooks(self, hooks: &'static dyn TreeHooks) -> Row {
        Row {
            tree_hooks: Some(hooks),
            ..self
        }
    }

    fn protocol(self, serving: &'static dyn Serve) -> Row {
        Row {
            serving: Some(serving),
            ..self
        }
    }

    fn proxy_rules(self, rules: &'static dyn ProxyRules) -> Row {
        Row {
            proxy_rules: Some(rules),
            ..self
        }
    }

    fn group_rules(self, rules: &'static dyn GroupRules) -> Row {
        Row {
            group_rules: Some(rules),
            ..self
        }
    }

    fn pin_closure(self, f: PinClosure) -> Row {
        Row {
            pin_closure: Some(f),
            ..self
        }
    }

    fn refusals(self, refusals: &'static dyn Refuse) -> Row {
        Row { refusals, ..self }
    }

    fn unlisted(self) -> Row {
        Row {
            browsable: false,
            ..self
        }
    }

    fn host(self, claim: HostClaim) -> Row {
        Row {
            claim: Some(claim),
            ..self
        }
    }
}

/// The formats compiled into the server, in the order the engine is
/// given them.
pub struct Registry {
    rows: Vec<Row>,
}

impl Registry {
    fn new() -> Registry {
        use crate::protocols as p;
        let registry = Registry {
            rows: vec![
                Row::of(pkgpod_deb::Deb)
                    .tree(pkgpod_deb::TREE)
                    .hooks(&p::deb::Hooks),
                Row::of(pkgpod_files::Files)
                    .tree(pkgpod_files::TREE)
                    .proxy_rules(&pkgpod_files::rules::Rules)
                    .group_rules(&pkgpod_files::rules::Rules),
                Row::of(pkgpod_oci::Oci)
                    .protocol(&p::oci::Serving)
                    .pin_closure(p::oci::pin_closure)
                    .unlisted()
                    .host(HostClaim::V2),
                Row::of(pkgpod_pypi::Pypi)
                    .hooks(&p::pypi::Hooks)
                    .proxy_rules(&pkgpod_pypi::rules::Rules)
                    .group_rules(&pkgpod_pypi::rules::Rules),
                Row::of(pkgpod_npm::Npm)
                    .protocol(&p::npm::Serving)
                    .proxy_rules(&pkgpod_npm::rules::Rules)
                    .group_rules(&pkgpod_npm::rules::Rules)
                    .refusals(&pkgpod_npm::protocol::Refusals)
                    .unlisted(),
                Row::of(pkgpod_cargo::Cargo)
                    .protocol(&p::cargo::Serving)
                    .proxy_rules(&pkgpod_cargo::rules::Rules)
                    .group_rules(&pkgpod_cargo::rules::Rules)
                    .refusals(&pkgpod_cargo::protocol::Refusals)
                    .unlisted(),
                Row::of(pkgpod_go::Go)
                    .protocol(&p::go::Serving)
                    .proxy_rules(&pkgpod_go::rules::Rules)
                    .group_rules(&pkgpod_go::rules::Rules)
                    .unlisted()
                    .put_max(pkgpod_go::MAX_ZIP),
                Row::of(pkgpod_apk::Apk)
                    .tree(pkgpod_apk::TREE)
                    .put_max(pkgpod_apk::MAX_APK),
                Row::of(pkgpod_rpm::Rpm)
                    .protocol(&p::rpm::Serving)
                    .tree(pkgpod_rpm::TREE)
                    .hooks(&p::rpm::Hooks)
                    .put_max(pkgpod_rpm::MAX_RPM),
                Row::of(pkgpod_helm::Helm)
                    .protocol(&p::helm::Serving)
                    .refusals(&pkgpod_helm::protocol::Refusals)
                    .put_max(pkgpod_helm::MAX_CHART),
                Row::of(pkgpod_maven::Maven)
                    .tree(pkgpod_maven::TREE)
                    .proxy_rules(&pkgpod_maven::rules::Rules)
                    .group_rules(&pkgpod_maven::rules::Rules),
                Row::of(pkgpod_gems::Gems)
                    .protocol(&p::gems::Serving)
                    .refusals(&pkgpod_gems::protocol::Refusals)
                    .put_max(pkgpod_gems::MAX_GEM),
                Row::of(pkgpod_arch::Arch)
                    .tree(pkgpod_arch::TREE)
                    .put_max(pkgpod_arch::MAX_PKG),
                Row::of(pkgpod_nuget::Nuget)
                    .protocol(&p::nuget::Serving)
                    .refusals(&pkgpod_nuget::protocol::Refusals)
                    .unlisted(),
                Row::of(pkgpod_composer::Composer)
                    .protocol(&p::composer::Serving)
                    .unlisted()
                    .put_max(pkgpod_composer::MAX_ZIP),
                Row::of(pkgpod_conda::Conda).put_max(pkgpod_conda::MAX_PKG),
                Row::of(pkgpod_cran::Cran).put_max(pkgpod_cran::MAX_PKG),
                Row::of(pkgpod_pub::Pub)
                    .protocol(&p::pub_api::Serving)
                    .refusals(&pkgpod_pub::protocol::Refusals)
                    .unlisted(),
                Row::of(pkgpod_ipk::Ipk)
                    .tree(pkgpod_ipk::TREE)
                    .put_max(pkgpod_ipk::MAX_PKG),
                Row::of(pkgpod_terraform::Terraform)
                    .protocol(&p::terraform::Serving)
                    .unlisted()
                    .host(HostClaim::TerraformDiscovery)
                    .put_max(pkgpod_terraform::MAX_PKG),
                Row::of(pkgpod_galaxy::Galaxy)
                    .protocol(&p::galaxy::Serving)
                    .refusals(&pkgpod_galaxy::protocol::Refusals)
                    .unlisted(),
                Row::of(pkgpod_conan::Conan)
                    .protocol(&p::conan::Serving)
                    .refusals(&pkgpod_conan::protocol::Refusals)
                    .unlisted(),
                Row::of(pkgpod_swift::Swift)
                    .protocol(&p::swift::Serving)
                    .refusals(&pkgpod_swift::protocol::Refusals)
                    .unlisted(),
            ],
        };
        // The server's own tests have one format more, which no build of
        // the server has.
        #[cfg(test)]
        let registry = {
            let mut registry = registry;
            registry.rows.push(
                Row::of(probe::Probe)
                    .protocol(&probe::Serving)
                    .refusals(&probe::Serving),
            );
            registry
        };
        registry
    }

    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The row of the format `id`, if it is compiled in.
    pub fn row(&self, id: &str) -> Option<&Row> {
        self.rows.iter().find(|r| r.format.id() == id)
    }

    /// The client protocol of `id`'s repositories, if it has one beside
    /// the tree.
    pub(crate) fn serving(&self, id: &str) -> Option<&'static dyn Serve> {
        self.row(id).and_then(|r| r.serving)
    }

    /// What `id`'s format says of its trees (a format not compiled in:
    /// nothing).
    pub fn tree(&self, id: &str) -> &TreeRules {
        self.row(id).map_or(&TreeRules::DEFAULT, |r| &r.tree)
    }

    /// The most an upload by PUT to `id`'s trees takes (`Row::put_max`;
    /// a format not compiled in: any upload's).
    pub fn put_max(&self, id: &str) -> u64 {
        self.row(id)
            .map_or(pkgpod_proto::body::MAX_UPLOAD, |r| r.put_max)
    }

    /// What `id`'s format answers itself in its trees, if anything.
    pub(crate) fn tree_hooks(&self, id: &str) -> Option<&'static dyn TreeHooks> {
        self.row(id).and_then(|r| r.tree_hooks)
    }

    /// What `id`'s format says of its proxies' requests, if it says it
    /// itself.
    pub(crate) fn proxy_rules(&self, id: &str) -> Option<&'static dyn ProxyRules> {
        self.row(id).and_then(|r| r.proxy_rules)
    }

    /// What `id`'s format says of its groups' requests, if it says it
    /// itself.
    pub(crate) fn group_rules(&self, id: &str) -> Option<&'static dyn GroupRules> {
        self.row(id).and_then(|r| r.group_rules)
    }

    /// What a pin in `id`'s proxies' caches reaches, where it is more
    /// than the paths named.
    pub(crate) fn pin_closure(&self, id: &str) -> Option<PinClosure> {
        self.row(id).and_then(|r| r.pin_closure)
    }

    /// `id`'s words for the rights gate's refusals (a format not
    /// compiled in: the server's).
    pub(crate) fn refusals(&self, id: &str) -> &'static dyn Refuse {
        self.row(id).map_or(&Server, |r| r.refusals)
    }

    /// Whether repositories of `id` are trees to browse (a format not
    /// compiled in: as a tree).
    pub fn browsable(&self, id: &str) -> bool {
        self.row(id).is_none_or(|r| r.browsable)
    }

    /// Whether proxy repositories of `id` are served.
    pub fn proxy(&self, id: &str) -> bool {
        self.row(id).is_some_and(|r| r.format.proxy())
    }

    /// What `id`'s repositories answer at a host's root, if anything.
    pub fn claim(&self, id: &str) -> Option<HostClaim> {
        self.row(id).and_then(|r| r.claim)
    }

    /// The formats, for the engine.
    pub fn formats(&self) -> Vec<Arc<dyn Format>> {
        self.rows.iter().map(|r| r.format.clone()).collect()
    }
}

static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::new);

/// A format in the server's own tests only, to show what the server does
/// with what no shipped format has: a setting of the JSON kind, the one
/// kind whose form value can fail to parse; a protocol whose routes
/// declare what they need and where their label is, refused in its own
/// words.
#[cfg(test)]
pub(crate) mod probe {
    use std::sync::Arc;

    use axum::extract::Request;
    use axum::http::{HeaderValue, Method, StatusCode, header};
    use axum::response::{IntoResponse, Response};
    use futures_util::future::BoxFuture;
    use pkgpod_engine::settings::Field;
    use pkgpod_engine::{Format, Kind, RepoInfo};
    use pkgpod_proto::Need;
    use pkgpod_proto::refuse::{Refuse, Refused};
    use pkgpod_proto::route::{Credential, Label, Route, Words};

    use crate::App;
    use crate::serving::At;

    /// Its id.
    pub(crate) const ID: &str = "probe";

    pub(crate) struct Probe;

    impl Format for Probe {
        fn id(&self) -> &'static str {
            ID
        }
        fn title(&self) -> &'static str {
            "Probe (tests only)"
        }
        fn kinds(&self) -> &'static [Kind] {
            &[Kind::Hosted]
        }
        fn settings(&self, _kind: Kind) -> Vec<Field> {
            vec![Field::json(
                "layout",
                serde_json::json!({}),
                "Any JSON value (a format of the server's tests only).",
            )]
        }
    }

    /// Its protocol: every request is its. A read needs read and a
    /// leading label names its version; a PUT writes, at a label too;
    /// a POST needs a login; any other method is a read; under
    /// `plain/`, a read refused in the server's words; a read with a
    /// `signed` segment may be signed, its query `sig=<its path>` (how
    /// many were checked: [`SIGNED`]).
    pub(crate) struct Serving;

    /// How many signatures the probe was asked to check.
    pub(crate) static SIGNED: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    impl crate::registry::Serve for Serving {
        fn claims(&self, _: &Method, _: &[String]) -> bool {
            true
        }

        fn route(&self, method: &Method, rel: &[String], _kind: Kind) -> Route {
            match *method {
                Method::PUT => Route::new(Need::WRITE).label(Label::Leading),
                Method::POST => Route::new(Need::READ.logged_in()),
                _ if rel.first().is_some_and(|f| f == "plain") => {
                    Route::new(Need::READ).words(Words::Server)
                }
                _ if rel.iter().any(|s| s == "signed") => Route::new(Need::READ)
                    .label(Label::Leading)
                    .credential(Credential::Signed),
                _ => Route::new(Need::READ).label(Label::Leading),
            }
        }

        fn signed(&self, _app: &App, _repo: &RepoInfo, rel: &[String], query: &str) -> bool {
            SIGNED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            query == format!("sig={}", rel.join("/"))
        }

        /// What it was handed: the method, the path left, the label
        /// the dispatch took and the version it found.
        fn serve(&self, _app: Arc<App>, at: At, req: Request) -> BoxFuture<'static, Response> {
            let said = format!(
                "{} /{} label {:?} version {:?}",
                req.method(),
                at.rel.join("/"),
                at.label,
                at.version.map(|v| v.seq)
            );
            Box::pin(async move { (StatusCode::OK, said).into_response() })
        }
    }

    impl Refuse for Serving {
        fn challenge(&self, _repo: &RepoInfo) -> Option<&'static str> {
            Some("Probe realm=\"pkgpod\"")
        }

        /// Its words: the refusal's name, said to be a 200, with a
        /// challenge it should not have.
        fn refusal(&self, r: &Refused<'_>) -> pkgpod_proto::body::Response {
            let mut res = pkgpod_proto::reply::text(StatusCode::OK, format!("probe {:?}", r.why));
            res.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"x\""),
            );
            res
        }
    }
}

/// The registry: one for the process, as the formats compiled in are.
pub fn get() -> &'static Registry {
    &REGISTRY
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use super::*;

    /// The ids of the rows `pick` picks, the tests' own format left out.
    fn ids(pick: impl Fn(&Row) -> bool) -> BTreeSet<&'static str> {
        get()
            .rows()
            .iter()
            .filter(|r| r.format.id() != probe::ID && pick(r))
            .map(|r| r.format.id())
            .collect()
    }

    fn set(ids: &[&'static str]) -> BTreeSet<&'static str> {
        ids.iter().copied().collect()
    }

    /// The format crates: the directories under crates/formats/.
    fn crates() -> Vec<(String, std::path::PathBuf)> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats");
        let mut v: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_dir())
            .map(|p| (p.file_name().unwrap().to_str().unwrap().to_string(), p))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn every_format_crate_has_one_row() {
        // But the tests' own format, which has no crate.
        let mut rows: Vec<&str> = get()
            .rows()
            .iter()
            .map(|r| r.format.id())
            .filter(|id| *id != probe::ID)
            .collect();
        rows.sort();
        let unique: BTreeSet<&str> = rows.iter().copied().collect();
        assert_eq!(unique.len(), rows.len(), "two rows share an id: {rows:?}");
        let dirs: Vec<String> = crates().into_iter().map(|(n, _)| n).collect();
        assert_eq!(rows, dirs);
        // The engine is given every row, in the registry's order.
        let given: Vec<&str> = crate::formats().iter().map(|f| f.id()).collect();
        let order: Vec<&str> = get().rows().iter().map(|r| r.format.id()).collect();
        assert_eq!(given, order);
    }

    /// Every mirror's source and proxy's upstream is read as an address
    /// for its format (none is kept as text it was given), and a
    /// proxy's built-in upstream is in its normal form.
    #[test]
    fn addr_setting_every_source_and_upstream_is_an_address() {
        use pkgpod_base::addr::{Address, Use};
        let (_d, app) = crate::serving::proxy::tests::app();
        let mut mirrors = Vec::new();
        for f in app.engine.formats() {
            let id = f.id();
            if f.kinds().contains(&Kind::Mirror) {
                let fields = app.engine.fields(id, Kind::Mirror).unwrap();
                let src = fields.iter().find(|x| x.name == "source").unwrap();
                assert_eq!(src.addr, Some(Use::MirrorSource { format: id }), "{id}");
                mirrors.push(id);
            }
            if f.proxy() {
                let fields = app.engine.fields(id, Kind::Proxy).unwrap();
                let up = fields.iter().find(|x| x.name == "upstream").unwrap();
                let read = Use::ProxyUpstream { format: id };
                assert_eq!(up.addr, Some(read), "{id}");
                let default = up.default.as_str().unwrap();
                assert_eq!(default.is_empty(), id == "files", "{id}");
                if !default.is_empty() {
                    let a = Address::parse(default, read).unwrap();
                    assert_eq!(a.to_string(), default, "{id}");
                    assert_eq!(Address::parse(f.proxy_upstream(), read), Ok(a), "{id}");
                }
            }
            let urls = app.engine.fields(id, Kind::Hosted).unwrap();
            let urls = urls.iter().find(|x| x.name == "urls").unwrap();
            assert_eq!(urls.addr, Some(Use::Served), "{id}");
        }
        mirrors.sort();
        assert_eq!(mirrors, ["apk", "arch", "deb", "files", "rpm"]);
    }

    #[test]
    fn the_derived_sets_are_the_lists_they_replaced() {
        let r = get();
        let proxies = set(&["go", "maven", "npm", "pypi", "cargo", "oci", "files"]);
        let groups = set(&["files", "npm", "pypi", "maven", "go", "cargo", "oci"]);
        assert_eq!(ids(|r| r.format.proxy()), proxies);
        assert_eq!(ids(|r| r.format.groups()), groups);
        assert_eq!(
            ids(|r| !r.browsable),
            set(&[
                "npm",
                "oci",
                "cargo",
                "go",
                "nuget",
                "composer",
                "pub",
                "terraform",
                "galaxy",
                "conan",
                "swift",
            ])
        );
        assert_eq!(ids(|r| r.claim == Some(HostClaim::V2)), set(&["oci"]));
        assert_eq!(
            ids(|r| r.claim == Some(HostClaim::TerraformDiscovery)),
            set(&["terraform"])
        );
        assert_eq!(ids(|r| r.claim.is_some()), set(&["oci", "terraform"]));
        // The proxies' refusal names the same formats, in its order.
        use crate::serving::proxy;
        assert_eq!(set(proxy::LISTED), proxies);
        assert_eq!(proxy::LISTED.len(), proxies.len());
        let refused = proxy::check_settings("deb", None, &[]).unwrap_err();
        assert_eq!(
            refused.to_string(),
            "deb repositories have no proxies (yet): go, maven, npm, pypi, cargo, oci, files"
        );
        // A format not compiled in: a tree, as before.
        assert!(r.row("nope").is_none());
        assert!(r.browsable("nope"));
        assert!(!r.proxy("nope"));
        assert!(r.claim("nope").is_none() && r.serving("nope").is_none());
        assert!(r.tree_hooks("nope").is_none());
        assert!(!r.tree("nope").plain && !r.tree("nope").put_path);
    }

    /// A format says what its proxies' and groups' requests are where
    /// the proxy and group serving serve them: every format with
    /// proxies or groups but oci, whose protocol serves its own.
    #[test]
    fn formats_with_proxy_or_group_rules_have_proxies_or_groups() {
        let r = get();
        assert_eq!(
            ids(|r| r.proxy_rules.is_some()),
            set(&["npm", "pypi", "cargo", "go", "maven", "files"])
        );
        assert_eq!(
            ids(|r| r.group_rules.is_some()),
            set(&["npm", "pypi", "cargo", "go", "maven", "files"])
        );
        // And the other way: every format with proxies or groups has
        // the rules the proxy and group serving ask (it has no format
        // names of its own), but oci.
        assert_eq!(
            ids(|r| r.format.proxy() && r.proxy_rules.is_none()),
            set(&["oci"])
        );
        assert_eq!(
            ids(|r| r.format.groups() && r.group_rules.is_none()),
            set(&["oci"])
        );
        for row in r.rows() {
            let id = row.format.id();
            assert!(row.proxy_rules.is_none() || row.format.proxy(), "{id}");
            assert!(row.group_rules.is_none() || row.format.groups(), "{id}");
            assert_eq!(r.proxy_rules(id).is_some(), row.proxy_rules.is_some());
            assert_eq!(r.group_rules(id).is_some(), row.group_rules.is_some());
        }
        assert!(r.proxy_rules("nope").is_none() && r.group_rules("nope").is_none());
    }

    /// A pin in a proxy's cache reaches more than the paths named only
    /// where the format keeps that apart: oci's, whose tag's manifest
    /// and layers are rows of their own (the others' go by the row's
    /// name and version, which the engine's pin reads).
    #[test]
    fn pin_closure_is_oci_s_alone() {
        let r = get();
        assert_eq!(ids(|r| r.pin_closure.is_some()), set(&["oci"]));
        for row in r.rows() {
            let id = row.format.id();
            assert!(row.pin_closure.is_none() || row.format.proxy(), "{id}");
            assert_eq!(r.pin_closure(id).is_some(), row.pin_closure.is_some());
        }
        assert!(r.pin_closure("nope").is_none());
    }

    #[test]
    fn formats_with_a_client_protocol_have_a_serving_entry() {
        assert_eq!(
            ids(|r| r.serving.is_some()),
            set(&[
                "npm",
                "terraform",
                "composer",
                "go",
                "rpm",
                "helm",
                "gems",
                "swift",
                "conan",
                "galaxy",
                "pub",
                "nuget",
                "cargo",
                "oci",
            ])
        );
        // Their repositories are trees only.
        assert_eq!(
            ids(|r| r.serving.is_none()),
            set(&[
                "deb", "files", "pypi", "apk", "maven", "arch", "conda", "cran", "ipk",
            ])
        );
        // A format crate with a client protocol has a serving entry,
        // but pypi, whose upload is the tree serving's and its index
        // pages the tree's hooks; rpm has one without: the dnf
        // repository file is the server's.
        // deb answers a re-signing mirror's Release files itself; deb
        // and rpm serve the content-named indexes of earlier versions.
        assert_eq!(
            ids(|r| r.tree_hooks.is_some()),
            set(&["deb", "pypi", "rpm"])
        );
        for (name, dir) in crates() {
            let protocol =
                dir.join("src/protocol.rs").is_file() || dir.join("src/protocol").is_dir();
            let entry = get().serving(&name).is_some();
            assert_eq!(
                entry,
                (protocol && name != "pypi") || name == "rpm",
                "{name}: a protocol {protocol}, a serving entry {entry}"
            );
        }
    }

    #[test]
    fn formats_with_tree_rules_have_them_in_their_row() {
        let says = |t: &TreeRules| {
            !t.cache.is_empty()
                || t.content_named.is_some()
                || t.content_type.is_some()
                || t.put_path
                || t.plain
        };
        assert_eq!(
            ids(|r| !r.tree.cache.is_empty()),
            set(&["deb", "apk", "rpm", "maven", "arch"])
        );
        assert_eq!(ids(|r| r.tree.content_type.is_some()), set(&["deb", "ipk"]));
        assert_eq!(
            ids(|r| r.tree.content_named.is_some()),
            set(&["deb", "rpm"])
        );
        assert_eq!(ids(|r| r.tree.put_path), set(&["files", "maven"]));
        assert_eq!(ids(|r| r.tree.plain), set(&["files"]));
        // A format crate that says what its trees are has it in its row,
        // the others the default.
        for (name, dir) in crates() {
            let declared = std::fs::read_dir(dir.join("src")).unwrap().any(|e| {
                std::fs::read_to_string(e.unwrap().path())
                    .is_ok_and(|s| s.contains("pub const TREE: TreeRules"))
            });
            let row = get().row(&name).unwrap();
            assert_eq!(says(&row.tree), declared, "{name}");
        }
    }

    /// A format whose ingest refuses a file past a size of its own
    /// (`if up.size > MAX_X`) has that size as the most a PUT to its
    /// trees takes, so that such a body is refused as it comes, not
    /// stored whole first; where its protocol answers every PUT, its
    /// trees take none and the row says any upload's.
    #[test]
    fn put_max_is_the_formats_own_limit() {
        for (name, dir) in crates() {
            let lib = std::fs::read_to_string(dir.join("src/lib.rs")).unwrap();
            let own = lib
                .split("if up.size > ")
                .nth(1)
                .and_then(|r| r.split_whitespace().next())
                .map(|c| {
                    let decl = format!("const {c}: u64 = ");
                    let v = lib.split(&decl).nth(1).unwrap().split(';').next().unwrap();
                    let (a, b) = v.split_once(" << ").unwrap();
                    a.trim().parse::<u64>().unwrap() << b.trim().parse::<u32>().unwrap()
                });
            let row = get().row(&name).unwrap();
            let tree_puts = row
                .serving
                .is_none_or(|p| !p.claims(&Method::PUT, &["x.bin".to_string()]));
            let want = match own {
                Some(n) if tree_puts => n,
                _ => pkgpod_proto::body::MAX_UPLOAD,
            };
            assert_eq!(row.put_max, want, "{name}");
        }
        assert_eq!(
            ids(|r| r.put_max < pkgpod_proto::body::MAX_UPLOAD),
            set(&[
                "go",
                "apk",
                "rpm",
                "helm",
                "gems",
                "arch",
                "composer",
                "conda",
                "cran",
                "ipk",
                "terraform",
            ])
        );
    }

    /// Each row holds its own crate's rules, not another format's: a
    /// format's trees are served by its rows alone.
    #[test]
    fn every_row_holds_its_own_crates_tree() {
        let own: &[(&str, TreeRules)] = &[
            ("deb", pkgpod_deb::TREE),
            ("files", pkgpod_files::TREE),
            ("apk", pkgpod_apk::TREE),
            ("rpm", pkgpod_rpm::TREE),
            ("maven", pkgpod_maven::TREE),
            ("arch", pkgpod_arch::TREE),
            ("ipk", pkgpod_ipk::TREE),
        ];
        let paths = [
            "dists/noble/by-hash/SHA256/abababababababababababababababababababababababababababababababab",
            "el/repodata/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef-primary.xml.gz",
            "Packages",
            "Release",
            "pool/main/h/hello/hello_1.0_all.deb",
            "hello.ipk",
        ];
        for (id, t) in own {
            let row = &get().row(id).unwrap().tree;
            assert_eq!(row.cache, t.cache, "{id}");
            assert_eq!((row.put_path, row.plain), (t.put_path, t.plain), "{id}");
            for p in paths {
                assert_eq!(
                    row.content_named.map(|f| f(p)),
                    t.content_named.map(|f| f(p)),
                    "{id} {p}"
                );
                assert_eq!(
                    row.content_type.map(|f| f(p)),
                    t.content_type.map(|f| f(p)),
                    "{id} {p}"
                );
            }
        }
    }

    #[test]
    fn what_the_partial_entries_claim() {
        let r = get();
        let rel = |p: &str| -> Vec<String> {
            p.split('/')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        };
        let claims = |f: &str, m: Method, p: &str| r.serving(f).unwrap().claims(&m, &rel(p));
        // rpm: a group's repository file, at the address or a label's.
        assert!(claims("rpm", Method::GET, "el9.repo"));
        assert!(claims("rpm", Method::HEAD, "@stable/el9.repo"));
        assert!(!claims("rpm", Method::PUT, "el9.repo"));
        assert!(!claims("rpm", Method::GET, "el9/el9.repo"));
        assert!(!claims("rpm", Method::GET, "@stable/el9/el9.repo"));
        assert!(!claims("rpm", Method::GET, "el9/repodata/repomd.xml"));
        assert!(!claims("rpm", Method::GET, ""));
        // Reads only: uploads are the tree's.
        for f in ["terraform", "composer", "go"] {
            assert!(claims(f, Method::GET, "x") && claims(f, Method::HEAD, ""));
            assert!(!claims(f, Method::PUT, "x") && !claims(f, Method::POST, ""));
            assert!(!claims(f, Method::DELETE, "x"));
        }
        assert!(claims("helm", Method::GET, "api/charts"));
        assert!(!claims("helm", Method::GET, "index.yaml"));
        assert!(claims("gems", Method::POST, "api/v1/gems"));
        assert!(!claims("gems", Method::GET, "api/v1/gems"));
        for f in [
            "npm", "swift", "conan", "galaxy", "pub", "nuget", "cargo", "oci",
        ] {
            assert!(claims(f, Method::GET, "") && claims(f, Method::PUT, "x/y"));
            assert!(claims(f, Method::DELETE, "x") && claims(f, Method::POST, ""));
        }
    }
}
