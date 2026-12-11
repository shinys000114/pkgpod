// SPDX-License-Identifier: AGPL-3.0-only

//! Versions, labels, activity and changes.
//!
//! The Versions tab: the labels in a band (those of the repository's
//! `label_path` first, in its order), the versions kept, newest first,
//! with their lineage drawn beside them where they are more than one
//! line (a hotfix beside the current ones), and one version in detail:
//! how it was made and where that came from, step by step as far as
//! the viewer may read, its labels and addresses (its number's, its
//! time's), what it changed from the version it was made from (by
//! package), what its dependency check found, and Export (the version
//! as one tar, [`api::export`], for every reader).
//!
//! A mirror that keeps its syncs as versions has the tab too: each sync
//! that changed something is a version, labelled and pinned to as a
//! hosted repository's; it takes no rollback.

use std::collections::HashSet;

use pkgpod_engine::Origin;

use super::*;

/// A version in the list.
pub struct VersionRow {
    pub seq: i64,
    pub when: String,
    pub actor: String,
    pub summary: String,
    /// The repository's current version.
    pub current: bool,
    /// Made beside the current ones (a hotfix): never current.
    pub detached: bool,
    /// Where its deploy came from ([`provenance_line`]); empty for none,
    /// or not shown.
    pub provenance: String,
    /// The lineage's cells left of it ([`lanes`]); none where the
    /// versions are one line.
    pub lanes: Vec<Cell>,
    /// The one shown in detail.
    pub on: bool,
    /// Its labels as chips, each with its popover.
    pub chips: Vec<LabelChip>,
    /// The version it was made from, to compare with.
    pub parent: Option<i64>,
    /// What the checks before publishing warned of and the hooks told
    /// after noted, a line each ([`checks_lines`]): to its admins.
    pub checks: Vec<String>,
}

/// What a version's `checks` hold of its upload's checks, a line each:
/// each warning of the gate before it was published (`gate.warnings`,
/// as `hook: message`), each note a hook told after left
/// (`hooks.<name>`), the built-in secret scan said so.
pub(crate) fn checks_lines(checks: &Value) -> Vec<String> {
    // In a sentence: the secret scan, else the hook by its name.
    let check_words = |hook: &str| match hook {
        crate::hooks::gate::SCANNER => "the secret scan".to_string(),
        h => h.to_string(),
    };
    let mut out = Vec::new();
    for w in checks["gate"]["warnings"].as_array().into_iter().flatten() {
        let w = s(w);
        out.push(match w.split_once(": ") {
            Some((hook, msg)) if !hook.contains(' ') => {
                format!("{} warned “{msg}”.", check_words(hook))
            }
            Some((h, msg)) if h.ends_with(" failed") => {
                let hook = h.trim_end_matches(" failed");
                format!("{} failed: {msg}.", check_words(hook))
            }
            _ => format!("{w}."),
        });
    }
    if let Some(hooks) = checks["hooks"].as_object() {
        for (name, notes) in hooks {
            for n in notes.as_array().into_iter().flatten() {
                out.push(format!("{} noted “{}”.", check_words(name), s(n)));
            }
        }
    }
    out
}

/// A cell of the lineage drawn beside the list: a line from the row's
/// top to its version's dot (`up`), from there to its bottom (`down`),
/// the dot (a version of this column), and arms at the dot's height to
/// the cell's left and right edges (a line joining another).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cell {
    pub up: bool,
    pub down: bool,
    pub dot: bool,
    pub left: bool,
    pub right: bool,
}

/// The lineage of versions `list` (number and the number of the version
/// it was made from, newest first) as cells, a row for each: a column
/// for each line of versions, a version on its own column, a line on to
/// the version it was made from where that is kept, and the lines that
/// go on to the same version joining it there (the CLI's `versions
/// --graph`, drawn). Every row as wide as the widest; none at all when
/// the versions are one line.
pub(crate) fn lanes(list: &[(i64, Option<i64>)]) -> Vec<Vec<Cell>> {
    let kept: HashSet<i64> = list.iter().map(|x| x.0).collect();
    // What each column waits for: the version its line goes on to.
    let mut cols: Vec<Option<i64>> = Vec::new();
    let mut rows = Vec::with_capacity(list.len());
    for &(seq, parent) in list {
        let waiting: Vec<usize> = (0..cols.len()).filter(|i| cols[*i] == Some(seq)).collect();
        let at = match waiting.first() {
            Some(i) => *i,
            None => match cols.iter().position(Option::is_none) {
                Some(i) => i,
                None => {
                    cols.push(None);
                    cols.len() - 1
                }
            },
        };
        let mut row = vec![Cell::default(); cols.len()];
        for (i, c) in cols.iter().enumerate() {
            if c.is_some() && !waiting.contains(&i) {
                row[i].up = true;
                row[i].down = true;
            }
        }
        row[at].dot = true;
        row[at].up = !waiting.is_empty();
        // The other lines that go on to it join it here.
        let far = waiting.last().copied().unwrap_or(at);
        for &i in waiting.iter().skip(1) {
            row[i].up = true;
            row[i].left = true;
            cols[i] = None;
        }
        if far > at {
            row[at].right = true;
            for cell in &mut row[at + 1..far] {
                cell.left = true;
                cell.right = true;
            }
        }
        cols[at] = parent.filter(|p| kept.contains(p));
        row[at].down = cols[at].is_some();
        while cols.last() == Some(&None) {
            cols.pop();
        }
        rows.push(row);
    }
    let wide = rows.iter().map(Vec::len).max().unwrap_or(0);
    if wide < 2 {
        return vec![Vec::new(); rows.len()];
    }
    for r in &mut rows {
        r.resize(wide, Cell::default());
    }
    rows
}

/// A version's provenance, the claims its CI job's token said, as its
/// row shows it: `name value` each, in their order.
fn provenance_line(p: &Value) -> String {
    p.as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| format!("{k} {}", s(v)))
        .collect::<Vec<_>>()
        .join(" · ")
}

/// A label, as the band and a version's detail show it.
#[derive(Clone)]
pub struct LabelChip {
    pub name: String,
    pub seq: i64,
    /// pinned or rolling.
    pub kind: &'static str,
    pub protected: bool,
    /// The address clients use for it.
    pub url: String,
    pub note: String,
    /// When it was set, and by whom to who may change it: `set by ann 2
    /// days ago`.
    pub set: String,
}

/// A step of where a version came from.
pub struct Step {
    pub words: String,
    /// Its version's place in the console; empty for none.
    pub href: String,
}

/// What a version changed against another: by package where the
/// format says its packages, and by path.
#[derive(Default)]
pub struct Changes {
    pub pkgs: Vec<PkgLine>,
    pub pkg_total: usize,
    pub paths: Vec<ChangeLine>,
    /// The paths listed, by folder ([`by_folder`]), when they are many
    /// and listed alone; empty: listed as they are.
    pub groups: Vec<PathGroup>,
    pub path_total: usize,
    /// In words: `2 added · 1 changed`.
    pub counts: String,
    /// By path only, as so many diffs by package run now.
    pub busy: bool,
}

/// Whether two versions are compared by package too: not for who has
/// not logged in (by path alone), else in a place among the diffs by
/// package that run at once ([`api::package_diff_place`]), by path
/// while none is free.
pub(crate) enum ByPackage {
    Not,
    Busy,
    In(crate::api::places::Place<'static>),
}

impl ByPackage {
    /// A place for caller `c`, if one is free.
    fn of(c: &Caller) -> ByPackage {
        match api::package_diff_place(c) {
            Some(p) => ByPackage::In(p),
            None => ByPackage::Busy,
        }
    }
}

impl Changes {
    /// Packages not listed.
    pub fn pkg_more(&self) -> usize {
        self.pkg_total.saturating_sub(self.pkgs.len())
    }
    /// Paths not listed.
    pub fn path_more(&self) -> usize {
        self.path_total.saturating_sub(self.paths.len())
    }
}

/// Changed paths of one folder: the folder (`/` for the top) and its
/// changes, each by its name there.
pub struct PathGroup {
    pub dir: String,
    pub lines: Vec<ChangeLine>,
}

/// Paths listed alone are grouped by folder from this many on.
const GROUP_FROM: usize = 10;

/// `lines` by folder, each folder where its first change is: none
/// where they are fewer than [`GROUP_FROM`] or all in one folder.
fn by_folder(lines: &[ChangeLine]) -> Vec<PathGroup> {
    let mut groups: Vec<PathGroup> = Vec::new();
    for l in lines {
        let (dir, name) = match l.path.rsplit_once('/') {
            Some((d, n)) => (format!("{d}/"), n),
            None => ("/".to_string(), l.path.as_str()),
        };
        let line = ChangeLine {
            sign: l.sign,
            path: name.to_string(),
        };
        match groups.iter_mut().find(|g| g.dir == dir) {
            Some(g) => g.lines.push(line),
            None => groups.push(PathGroup {
                dir,
                lines: vec![line],
            }),
        }
    }
    if lines.len() < GROUP_FROM || groups.len() < 2 {
        groups.clear();
    }
    groups
}

/// A package's change.
pub struct PkgLine {
    pub sign: &'static str,
    pub package: String,
    /// The versions gone and come: `1.0 → 1.1`, `1.0`.
    pub versions: String,
    pub place: String,
}

/// What a version's dependency check found (deb).
pub struct Deps {
    pub ok: bool,
    /// Its dists' packages checked.
    pub packages: u64,
    pub dists: String,
    /// The `deps_from` repositories read, as far as the viewer may read
    /// them.
    pub from: String,
    pub missing: Vec<String>,
    pub more: usize,
    /// The dists whose unmet needs are not shown: checked with a
    /// `deps_from` repository the viewer may not read.
    pub withheld: String,
    /// What could not be read, to who may write here.
    pub notes: Vec<String>,
}

/// One version in detail.
pub struct Detail {
    pub seq: i64,
    pub when: String,
    pub summary: String,
    pub actor: String,
    pub provenance: Vec<(String, String)>,
    pub current: bool,
    pub detached: bool,
    /// How it was made, in words, and the steps before that.
    pub origin: String,
    pub chain: Vec<Step>,
    /// The version it was made from, and whether that is kept.
    pub parent: Option<i64>,
    pub parent_kept: bool,
    /// The labels that name it.
    pub labels: Vec<LabelChip>,
    /// Its number's address, and its time's (empty when none names it,
    /// `stamp_note` saying why).
    pub address: String,
    pub stamp: String,
    pub stamp_url: String,
    pub stamp_note: String,
    /// How apt reads its time (`apt --snapshot`), for a deb
    /// repository; empty for another.
    pub apt: String,
    pub changes: Changes,
    pub deps: Option<Deps>,
    /// The other versions kept, to compare with, and which one is
    /// picked first (the one it was made from).
    pub others: Vec<(i64, bool)>,
}

#[derive(Template)]
#[template(path = "versions.html")]
pub(crate) struct VersionsPart {
    pub(crate) repo: String,
    pub(crate) rows: Vec<VersionRow>,
    /// A mirror's: its versions are its syncs (no rollback).
    pub(crate) mirror: bool,
    pub(crate) can_write: bool,
    /// Whether the viewer may protect and unprotect labels.
    pub(crate) can_admin: bool,
    /// The labels, those of the label path first.
    pub(crate) labels: Vec<LabelChip>,
    /// The repository's label path in words; empty for none.
    pub(crate) path: String,
    /// What retention keeps, in words.
    pub(crate) keep: String,
    pub(crate) detail: Option<Detail>,
    /// The lineage is drawn (more than one line).
    pub(crate) graph: bool,
    /// The label its Label form moves (the label popover's Move…);
    /// empty for none.
    pub(crate) moving: String,
    /// The viewer has not logged in: versions are not compared (each
    /// one's changes from the one before are still shown).
    pub(crate) guest: bool,
}

#[derive(Deserialize, Default)]
pub(crate) struct VerQ {
    /// The version shown in detail; none: the current one.
    #[serde(default)]
    pub(crate) v: String,
    /// A label to move: its name in the Label form, to move.
    #[serde(default)]
    pub(crate) label: String,
}

pub(crate) async fn versions_part(
    State(app): St,
    AnonOk(v): AnonOk,
    Path(repo): Path<String>,
    Query(q): Query<VerQ>,
    headers: HeaderMap,
) -> Response {
    let sel = q.v.parse().ok();
    versions_tab_moving(app, &v, repo, &host_of(&headers), sel, q.label).await
}

/// At most this many packages or paths of a version's changes.
const SHOWN_CHANGES: usize = 50;

/// At most this many unmet needs of a version's check.
const SHOWN_MISSING: usize = 20;

/// The Versions tab of `repo`, version `sel` (none, or one not kept:
/// the current one) in detail.
pub(crate) async fn versions_tab(
    app: Arc<App>,
    v: &Viewer,
    repo: String,
    host: &str,
    sel: Option<i64>,
) -> Response {
    versions_tab_moving(app, v, repo, host, sel, String::new()).await
}

/// The Versions tab, its Label form set to move label `moving` (none:
/// empty).
async fn versions_tab_moving(
    app: Arc<App>,
    v: &Viewer,
    repo: String,
    host: &str,
    sel: Option<i64>,
    moving: String,
) -> Response {
    // Every version with whether it is current and its chain, as the
    // viewer is shown them.
    let all: api::lineage::LineageQ =
        serde_json::from_value(json!({})).expect("a lineage query without a version");
    let lineage =
        api::lineage::lineage(State(app.clone()), v.who(), Path(repo.clone()), Query(all));
    let lineage = match json_of(lineage.await) {
        Ok(l) => l,
        Err(e) => return v.part_err(e),
    };
    let list: Vec<Value> = lineage["versions"].as_array().cloned().unwrap_or_default();
    let seq_of = |x: &Value| x["seq"].as_i64().unwrap_or(0);
    let sel = sel
        .filter(|n| list.iter().any(|x| seq_of(x) == *n))
        .or(lineage["current"].as_i64())
        .or(list.first().map(seq_of));
    let (c, name, host) = (v.caller.clone(), repo.clone(), host.to_string());
    let list2 = list.clone();
    let read = api::blocking(&app, move |app| {
        let r = app.engine.repo(&name)?;
        let role = crate::serving::role(app, &c, &r);
        let base = base_url(app, &r, &r.setting_list("urls"), &host);
        let labels = app.engine.labels(&name)?;
        let detail = match list2.iter().find(|x| Some(seq_of(x)) == sel) {
            Some(x) => Some(detail_of(app, &c, &r, role, &base, &labels, &list2, x)?),
            None => None,
        };
        // Who set each label, as what was done to it says, to who may
        // read that (its writers).
        let mut setters: HashMap<String, String> = HashMap::new();
        if role >= Some(Role::Write) {
            for a in app.auth.audit_for(r.id, 500).unwrap_or_default() {
                if a["action"] != "label" {
                    continue;
                }
                let detail = s(&a["detail"]);
                if let Some((name, _)) = detail.split_once(" -> ") {
                    setters
                        .entry(name.to_string())
                        .or_insert_with(|| s(&a["actor"]));
                }
            }
        }
        Ok((r, role, base, labels, detail, setters))
    })
    .await;
    let (r, role, base, labels, detail, setters) = match read {
        Ok(x) => x,
        Err(e) => return v.part_err(e),
    };
    let (can_write, can_admin) = (role >= Some(Role::Write), role >= Some(Role::Admin));
    let cells = lanes(
        &list
            .iter()
            .map(|x| (seq_of(x), x["parent"].as_i64()))
            .collect::<Vec<_>>(),
    );
    let graph = cells.iter().any(|c| !c.is_empty());
    let path = r.setting_list("label_path");
    let chips = label_chips(labels, &path, &base, &setters);
    let rows: Vec<VersionRow> = list
        .iter()
        .zip(cells)
        .map(|(x, lanes)| VersionRow {
            seq: seq_of(x),
            when: when(x["created"].as_i64()),
            actor: actor_of(x),
            summary: summary_for(v.guest(), x),
            current: x["current"] == true,
            detached: x["detached"] == true,
            provenance: provenance_line(&x["provenance"]),
            lanes,
            on: Some(seq_of(x)) == sel,
            chips: strs(&x["labels"])
                .iter()
                .filter_map(|l| chips.iter().find(|c| c.name == *l).cloned())
                .collect(),
            parent: x["parent"].as_i64(),
            checks: match can_admin {
                true => checks_lines(&x["checks"]),
                false => Vec::new(),
            },
        })
        .collect();
    let int = |k: &str, d: i64| r.settings.get(k).and_then(Value::as_i64).unwrap_or(d);
    let keep = keep_words(int("keep_versions", 50), int("keep_days", 30));
    render(&VersionsPart {
        repo,
        rows,
        mirror: r.kind == Kind::Mirror,
        can_write,
        can_admin,
        labels: chips,
        path: path.join(" → "),
        keep,
        detail,
        graph,
        moving: moving.trim().to_string(),
        guest: v.guest(),
    })
}

/// Who made version `x`: no one for a dump's import (its rows say
/// "import"), which its origin says once ("imported from a dump"), as
/// a package's page does.
fn actor_of(x: &Value) -> String {
    match serde_json::from_value::<Origin>(x["origin"].clone()) {
        Ok(o) if dump_import(&o) => String::new(),
        _ => s(&x["actor"]),
    }
}

/// Version `x`'s summary as the viewer is shown it: to who has not
/// logged in, an import's without the address it came from (not
/// theirs to know, as an upstream is not).
fn summary_for(guest: bool, x: &Value) -> String {
    let said = s(&x["summary"]);
    match guest && x["origin"]["kind"] == "import" {
        true => said.split(" from ").next().unwrap_or_default().to_string(),
        false => said,
    }
}

/// What retention keeps, in words: the newest `versions` (0: none by
/// count) and those of the last `days` (0: none by age).
fn keep_words(versions: i64, days: i64) -> String {
    let kept = match (versions, days) {
        (0, 0) => "no other".to_string(),
        (0, d) => format!("those of the last {d} days"),
        (n, 0) => format!("the newest {n}"),
        (n, d) => format!("the newest {n} and those of the last {d} days"),
    };
    format!(
        "Every version stays served at its own address while it is kept: {kept}; the current one and labelled ones always."
    )
}

/// Labels as chips, those of label path `path` first in its order, then
/// the others by name.
fn label_chips(
    labels: Vec<pkgpod_engine::Label>,
    path: &[String],
    base: &str,
    setters: &HashMap<String, String>,
) -> Vec<LabelChip> {
    let now = pkgpod_base::now();
    let mut out: Vec<LabelChip> = labels
        .into_iter()
        .map(|l| LabelChip {
            set: match setters.get(&l.name) {
                Some(who) => format!("set by {who} {}", since(l.created, now)),
                None => format!("set {}", since(l.created, now)),
            },
            url: format!("{base}@{}/", l.name),
            seq: l.version,
            kind: l.kind.as_str(),
            protected: l.protected,
            note: l.note,
            name: l.name,
        })
        .collect();
    out.sort_by_key(|c| {
        let at = path.iter().position(|p| *p == c.name).unwrap_or(path.len());
        (at, c.name.clone())
    });
    out
}

/// A time address of unix time `t`: `YYYYMMDDTHHMMSSZ`, UTC.
pub(crate) fn time_stamp(t: i64) -> String {
    jiff::Timestamp::from_second(t)
        .map(|t| t.strftime("%Y%m%dT%H%M%SZ").to_string())
        .unwrap_or_default()
}

/// Version `x` (of lineage `list`) of repository `r` in detail, as
/// caller `c` of role `role` is shown it. Blocking.
#[allow(clippy::too_many_arguments)]
fn detail_of(
    app: &App,
    c: &Caller,
    r: &pkgpod_engine::RepoInfo,
    role: Option<Role>,
    base: &str,
    labels: &[pkgpod_engine::Label],
    list: &[Value],
    x: &Value,
) -> Result<Detail> {
    let seq = x["seq"].as_i64().unwrap_or(0);
    let created = x["created"].as_i64().unwrap_or(0);
    let detached = x["detached"] == true;
    let origin: Option<Origin> = serde_json::from_value(x["origin"].clone()).ok();
    let chain = x["chain"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|st| step(app, c, st))
        .collect();
    let parent = x["parent"].as_i64();
    let kept = |n: i64| list.iter().any(|y| y["seq"].as_i64() == Some(n));
    let parent_kept = parent.is_some_and(kept);
    let changes = match parent.filter(|p| kept(*p)) {
        // By path alone to who has not logged in: by package, a
        // mirror's reads its indexes, which run a few at once.
        Some(p) => {
            let by = if c.is_anonymous() {
                ByPackage::Not
            } else {
                ByPackage::of(c)
            };
            changes_between(app, &r.name, p, seq, by)?
        }
        None => Changes::default(),
    };
    // Its time names it unless a later version (not a hotfix) was made
    // in the same second; a hotfix's names none.
    let same_second = list
        .iter()
        .filter(|y| y["detached"] != true)
        .filter_map(|y| Some((y["seq"].as_i64()?, y["created"].as_i64()?)))
        .filter(|(n, t)| *n > seq && *t <= created)
        .map(|(n, _)| n)
        .max();
    let (stamp, stamp_note) = match (detached, same_second) {
        (true, _) => (
            String::new(),
            "none: it was never current, and a time names the version current then".to_string(),
        ),
        (false, Some(n)) => (
            String::new(),
            format!("none of its own: @{n} was made in the same second, and that time names it"),
        ),
        (false, None) => (time_stamp(created), String::new()),
    };
    let named = label_chips(
        labels
            .iter()
            .filter(|l| l.version == seq)
            .cloned()
            .collect(),
        &r.setting_list("label_path"),
        base,
        &HashMap::new(),
    );
    // A mirror's Release names the upstream's snapshots, unless it
    // names its own (re-signed, with an address, every dist's upstream
    // Release with an Origin or a Label).
    let own = || {
        pkgpod_deb::format::mirror_snapshots(&r.settings).is_some()
            && pkgpod_deb::format::unnamed_dists(&r.tree_dir(), &r.settings).is_empty()
    };
    let apt = match (r.format.as_str(), r.kind) {
        ("deb", Kind::Mirror) if !own() => {
            format!("apt --snapshot {stamp}, with How to install's Pin a snapshot setting")
        }
        ("deb", _) => format!("apt --snapshot {stamp}"),
        _ => String::new(),
    };
    let provenance = x["provenance"]
        .as_object()
        .map(|p| p.iter().map(|(k, v)| (k.clone(), s(v))).collect())
        .unwrap_or_default();
    Ok(Detail {
        seq,
        when: when(Some(created)),
        summary: summary_for(c.is_anonymous(), x),
        actor: actor_of(x),
        provenance,
        current: x["current"] == true,
        detached,
        origin: origin
            .as_ref()
            .map(|o| origin_words(app, c, o))
            .unwrap_or_default(),
        chain,
        parent,
        parent_kept,
        labels: named,
        address: format!("{base}@{seq}/"),
        stamp_url: if stamp.is_empty() {
            String::new()
        } else {
            format!("{base}@{stamp}/")
        },
        stamp,
        stamp_note,
        apt,
        changes,
        deps: deps_of(role, &x["checks"]),
        others: list
            .iter()
            .filter_map(|y| y["seq"].as_i64())
            .filter(|n| *n != seq)
            .map(|n| (n, Some(n) == parent))
            .collect(),
    })
}

/// A step of a lineage's chain ([`api::lineage`]) in words, with its
/// version's place in the console: the chain names only repositories
/// the viewer may read.
fn step(app: &App, c: &Caller, st: &Value) -> Step {
    let repo = s(&st["repo"]);
    let origin: Option<Origin> = serde_json::from_value(st["origin"].clone()).ok();
    let words = origin
        .as_ref()
        .map(|o| origin_words(app, c, o))
        .unwrap_or_default();
    match (st["version"].as_i64(), repo.is_empty()) {
        (Some(n), false) if st["kept"] == false => Step {
            words: format!("{repo} @{n}, kept no more"),
            href: String::new(),
        },
        (Some(n), false) => Step {
            words: format!("{repo} @{n}: {words}"),
            href: format!("/r/{repo}?tab=versions&v={n}"),
        },
        (None, false) => Step {
            words: format!("{repo}, a mirror's dist"),
            href: format!("/r/{repo}"),
        },
        _ => Step {
            words: format!("before the dump: {words}"),
            href: String::new(),
        },
    }
}

/// What version `b` of repository `name` changed against version `a`:
/// by package as `by` lets it, and by path. Blocking.
fn changes_between(app: &App, name: &str, a: i64, b: i64, by: ByPackage) -> Result<Changes> {
    // Versions of a mirror too far apart to compare by package (its
    // format refuses: too many differ, or it takes too long) are shown
    // by path.
    // A files repository's are its paths: its folders named like
    // versions (2d11768/, v1/) are no package's versions.
    let files = app.engine.repo(name)?.format == "files";
    let (busy, place) = match by {
        _ if files => (false, None),
        ByPackage::Not => (false, None),
        ByPackage::Busy => (true, None),
        ByPackage::In(p) => (false, Some(p)),
    };
    // Its place held while it runs.
    let mut pkgs = match place {
        Some(_held) => match app.engine.package_diff(name, a, b) {
            Ok(pkgs) => pkgs,
            Err(e) if e.is_client() => Vec::new(),
            Err(e) => return Err(e.into()),
        },
        None => Vec::new(),
    };
    // Files without versions are their paths.
    if pkgs
        .iter()
        .all(|p| p.old.iter().chain(&p.new).all(String::is_empty))
    {
        pkgs.clear();
    }
    let paths = app.engine.diff(name, a, b)?;
    let sign = |change: &str| match change {
        "added" => "+",
        "removed" => "-",
        _ => "~",
    };
    let path_sign = |c: &pkgpod_engine::Change| match (&c.old, &c.new) {
        (None, _) => "+",
        (_, None) => "-",
        _ => "~",
    };
    let signs: Vec<&str> = if pkgs.is_empty() {
        paths.iter().map(path_sign).collect()
    } else {
        pkgs.iter().map(|p| sign(p.change)).collect()
    };
    let counts = [("+", "added"), ("-", "removed"), ("~", "changed")]
        .iter()
        .map(|(s, w)| (signs.iter().filter(|x| *x == s).count(), w))
        .filter(|(n, _)| *n > 0)
        .map(|(n, w)| format!("{n} {w}"))
        .collect::<Vec<_>>()
        .join(" · ");
    let lines: Vec<ChangeLine> = paths
        .iter()
        .take(SHOWN_CHANGES)
        .map(|c| ChangeLine {
            sign: path_sign(c),
            path: c.path.clone(),
        })
        .collect();
    Ok(Changes {
        pkg_total: pkgs.len(),
        pkgs: pkgs
            .iter()
            .take(SHOWN_CHANGES)
            .map(|p| PkgLine {
                sign: sign(p.change),
                package: p.package.clone(),
                versions: match (p.old.is_empty(), p.new.is_empty()) {
                    (false, false) => format!("{} → {}", p.old.join(", "), p.new.join(", ")),
                    (true, _) => p.new.join(", "),
                    (_, true) => p.old.join(", "),
                },
                place: p.place.clone(),
            })
            .collect(),
        path_total: paths.len(),
        groups: match pkgs.is_empty() {
            true => by_folder(&lines),
            false => Vec::new(),
        },
        paths: lines,
        counts,
        busy,
    })
}

/// What a version's dependency check found (`checks.deps`, as the API
/// shows it to caller `c`: [`api::version_json`]), to a viewer of role
/// `role`: the `deps_from` repositories it may read, what could not be
/// read to who may write here. None where no check ran.
fn deps_of(role: Option<Role>, checks: &Value) -> Option<Deps> {
    let deps = checks.get("deps")?;
    let dists = deps["dists"].as_object()?;
    let mut missing = Vec::new();
    let mut withheld = Vec::new();
    let (mut packages, mut unmet) = (0, 0);
    for (d, f) in dists {
        packages += f["packages"].as_u64().unwrap_or(0);
        if f["withheld"] == true {
            withheld.push(d.clone());
        }
        // The first kept of each dist, and how many there are.
        let kept = f["missing"].as_array().map_or(0, Vec::len);
        unmet += f["unmet"].as_u64().map_or(kept, |n| n as usize);
        for m in f["missing"].as_array().into_iter().flatten() {
            missing.push(format!(
                "{} {} ({}) in {d} needs {}",
                s(&m["package"]),
                s(&m["version"]),
                s(&m["arch"]),
                s(&m["needs"])
            ));
        }
    }
    let mut shown = strs(&deps["from"]);
    match deps["hidden"].as_u64().unwrap_or(0) {
        0 => {}
        1 => shown.push("a repository not shown".into()),
        n => shown.push(format!("{n} repositories not shown")),
    }
    missing.truncate(SHOWN_MISSING);
    let more = unmet.saturating_sub(missing.len());
    Some(Deps {
        ok: unmet == 0 && withheld.is_empty(),
        withheld: withheld.join(", "),
        packages,
        dists: dists.keys().cloned().collect::<Vec<_>>().join(", "),
        from: shown.join(", "),
        missing,
        more,
        notes: if role >= Some(Role::Write) {
            strs(&deps["notes"])
        } else {
            Vec::new()
        },
    })
}

#[derive(Template)]
#[template(path = "activity.html")]
pub(crate) struct ActivityPart {
    pub(crate) rows: Vec<AuditRow>,
}

/// What was done to a repository (uploads, changes, settings, labels,
/// rights), for those who may change it, as they are shown it
/// ([`api::repo_audit`]): read on a blocking thread.
pub(crate) async fn activity_part(State(app): St, v: Viewer, Path(repo): Path<String>) -> Response {
    let c = v.caller.clone();
    let rows = api::blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Write)?;
        api::repo_audit(app, &c, &r, 300)
    })
    .await;
    match rows {
        Ok(rows) => render(&ActivityPart {
            rows: rows.iter().map(audit_row).collect(),
        }),
        Err(e) => err_part(e),
    }
}

pub struct ChangeLine {
    pub sign: &'static str,
    pub path: String,
}

#[derive(Template)]
#[template(path = "changes.html")]
pub(crate) struct ChangesPart {
    pub(crate) title: String,
    pub(crate) changes: Changes,
}

/// The changes of a plan's JSON (`changes`, `total_changes`) and how
/// many are not listed.
pub(crate) fn change_lines(v: &Value) -> (Vec<ChangeLine>, u64) {
    let lines: Vec<ChangeLine> = v["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| ChangeLine {
            sign: match c["change"].as_str() {
                Some("added") => "+",
                Some("removed") => "-",
                _ => "~",
            },
            path: s(&c["path"]),
        })
        .collect();
    let more = v["total_changes"]
        .as_u64()
        .unwrap_or(0)
        .saturating_sub(lines.len() as u64);
    (lines, more)
}

#[derive(Deserialize)]
pub(crate) struct DiffForm {
    #[serde(default)]
    pub(crate) from: String,
    #[serde(default)]
    pub(crate) to: String,
}

/// Two versions compared (`to` empty: the current one), the older
/// first: by package, and by path.
pub(crate) async fn diff_part(
    State(app): St,
    v: Viewer,
    Path(repo): Path<String>,
    Query(q): Query<DiffForm>,
) -> Response {
    if q.from.trim().is_empty() {
        return msg(true, "Pick a version to compare with.");
    }
    let c = v.caller.clone();
    let res = api::blocking(&app, move |app| {
        let r = app.repo_for(&c, &repo, Role::Read)?;
        let a = app.engine.resolve(&repo, &q.from)?;
        let b = match q.to.trim() {
            "" => app
                .engine
                .current(&r)?
                .ok_or_else(|| Error::NotFound("no current version".into()))?,
            t => app.engine.resolve(&repo, t)?,
        };
        let (a, b) = if a.seq <= b.seq { (a, b) } else { (b, a) };
        Ok((
            a.seq,
            b.seq,
            changes_between(app, &repo, a.seq, b.seq, ByPackage::of(&c))?,
        ))
    })
    .await;
    match res {
        Ok((a, b, changes)) => render(&ChangesPart {
            title: format!("Version @{a} → @{b}"),
            changes,
        }),
        Err(e) => err_part(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A version a dump's import made is no one's (its origin says it
    /// once); an import job's and an upload's say who made them.
    #[test]
    fn console_versions_a_dump_import_has_no_actor() {
        let x = |origin: Origin| json!({"actor": "import", "origin": origin});
        let dump = Origin::Import {
            dump: true,
            version: Some(10),
            was: None,
        };
        let job = Origin::Import {
            dump: false,
            version: None,
            was: None,
        };
        assert_eq!(actor_of(&x(dump)), "");
        assert_eq!(actor_of(&x(job)), "import");
        assert_eq!(actor_of(&json!({"actor": "ann"})), "ann");
    }

    /// The lineage beside the list: one line of versions draws nothing;
    /// a hotfix on an older version is a column of its own, joining the
    /// current line at the version it was made on; a version whose
    /// parent is kept no more ends its line.
    #[test]
    fn console_versions_lineage_cells() {
        let one = lanes(&[(3, Some(2)), (2, Some(1)), (1, None)]);
        assert!(one.iter().all(Vec::is_empty), "{one:?}");
        // 5 is a hotfix on 3; 4 the current one, made from 3 too.
        let rows = lanes(&[
            (5, Some(3)),
            (4, Some(3)),
            (3, Some(2)),
            (2, Some(1)),
            (1, None),
        ]);
        let draw = |c: &Cell| match (c.dot, c.up, c.down, c.left, c.right) {
            (true, _, _, _, true) => "*-",
            (true, ..) => "* ",
            (false, true, true, ..) => "| ",
            (false, true, false, true, _) => "' ",
            _ => "  ",
        };
        let text: Vec<String> = rows
            .iter()
            .map(|r| r.iter().map(draw).collect::<String>())
            .collect();
        assert_eq!(text, ["*   ", "| * ", "*-' ", "*   ", "*   "]);
        assert!(rows[0][0].down && !rows[0][0].up);
        assert!(rows[2][0].up && rows[2][0].down);
        assert!(!rows[4][0].down, "the first version goes on to none");
        // 4 was made from 9, kept no more: its line ends there.
        let cut = lanes(&[(5, Some(3)), (4, Some(9)), (3, None)]);
        assert!(cut[1][1].dot && !cut[1][1].down, "{cut:?}");
        assert!(cut[1][0].up && cut[1][0].down && cut[2][0].up, "{cut:?}");
    }

    /// While no diff by package is free, two versions are compared by
    /// path, and the comparison says so; who has not logged in is shown
    /// paths, and nothing said.
    #[test]
    fn console_compares_by_path_while_package_diffs_are_busy() {
        let (_d, app) = crate::serving::proxy::tests::app();
        let n = pkgpod_engine::NewRepo {
            name: "acme".into(),
            format: "maven".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        for v in ["1.0.0", "1.1.0"] {
            let (sha256, size) = r
                .store()
                .put_bytes(format!("hello {v}").as_bytes())
                .unwrap();
            let up = pkgpod_engine::Upload {
                sha256,
                size,
                filename: None,
            };
            let p = json!({ "path": format!("org/acme/hello/{v}/hello-{v}.pom") });
            app.engine.upload(&r, &up, &p, "test").unwrap();
        }
        let busy = changes_between(&app, "acme", 1, 2, ByPackage::Busy).unwrap();
        assert!(busy.busy && busy.pkg_total == 0 && busy.path_total == 1);
        let not = changes_between(&app, "acme", 1, 2, ByPackage::Not).unwrap();
        assert!(!not.busy && not.path_total == 1);
        let free = ByPackage::of(&Caller::anonymous());
        let by = changes_between(&app, "acme", 1, 2, free).unwrap();
        assert!(!by.busy && by.pkg_total == 1, "{}", by.counts);
        // A files repository's are its paths, though its folders look
        // like versions: never busy, nothing to wait for.
        let n = pkgpod_engine::NewRepo {
            name: "tree".into(),
            format: "files".into(),
            kind: Kind::Hosted,
            storage: None,
            settings: json!({}),
        };
        let r = app.engine.create_repo(n, "test").unwrap();
        for v in ["2d11768", "03f42ef"] {
            let (sha256, size) = r.store().put_bytes(v.as_bytes()).unwrap();
            let up = pkgpod_engine::Upload {
                sha256,
                size,
                filename: None,
            };
            let p = json!({ "path": format!("builds/{v}/app.bin") });
            app.engine.upload(&r, &up, &p, "test").unwrap();
        }
        let files = changes_between(&app, "tree", 1, 2, ByPackage::Busy).unwrap();
        assert!(!files.busy && files.pkg_total == 0 && files.path_total == 1);
        assert_eq!(files.paths[0].path, "builds/2d11768/app.bin");
        let page = ChangesPart {
            title: String::new(),
            changes: busy,
        }
        .render()
        .unwrap();
        assert!(page.contains("By path only"), "{page}");
    }

    /// Paths listed alone are grouped by folder when they are many and
    /// in more than one, each by its name there.
    #[test]
    fn changed_paths_by_folder() {
        let line = |p: &str| ChangeLine {
            sign: "+",
            path: p.into(),
        };
        let few: Vec<ChangeLine> = ["a/x", "b/y"].iter().map(|p| line(p)).collect();
        assert!(by_folder(&few).is_empty());
        let one: Vec<ChangeLine> = (0..12).map(|i| line(&format!("a/{i}"))).collect();
        assert!(by_folder(&one).is_empty());
        let mut many: Vec<ChangeLine> = (0..9).map(|i| line(&format!("b/2d11768/{i}"))).collect();
        many.insert(0, line("top.txt"));
        many.push(line("b/03f42ef/app.bin"));
        let g = by_folder(&many);
        let dirs: Vec<(&str, usize)> = g.iter().map(|g| (g.dir.as_str(), g.lines.len())).collect();
        assert_eq!(dirs, [("/", 1), ("b/2d11768/", 9), ("b/03f42ef/", 1)]);
        assert_eq!(g[2].lines[0].path, "app.bin");
    }

    /// A version's checks, to its admins: the gate's warnings (the
    /// secret scan by its name, a hook that failed), the hooks' notes.
    #[test]
    fn console_versions_say_their_checks() {
        let checks = json!({
            "gate": {"verdict": "warn", "warnings": [
                "secrets: Not every file could be scanned",
                "lic failed: timed out",
                "lic says warn",
            ]},
            "hooks": {"sbom-store": ["SBOM kept as hello.cdx.json"]},
            "deps": {"ok": true},
        });
        assert_eq!(
            checks_lines(&checks),
            [
                "the secret scan warned “Not every file could be scanned”.",
                "lic failed: timed out.",
                "lic says warn.",
                "sbom-store noted “SBOM kept as hello.cdx.json”.",
            ]
        );
        assert!(checks_lines(&json!({"deps": {"ok": true}})).is_empty());
        assert!(checks_lines(&Value::Null).is_empty());
    }

    #[test]
    fn console_versions_time_stamps_are_utc() {
        assert_eq!(time_stamp(0), "19700101T000000Z");
        assert_eq!(time_stamp(1_796_083_200), "20261201T000000Z");
        assert_eq!(
            pkgpod_engine::time_address(&time_stamp(1_796_083_261)),
            Some(1_796_083_261)
        );
    }
}
