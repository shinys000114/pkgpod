// SPDX-License-Identifier: AGPL-3.0-only

//! Settings described by a schema: the engine's common fields and each
//! format's own. The console builds its forms from the same schema the
//! API checks against.

use pkgpod_base::addr::{Address, Use};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::{Error, Result};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "lowercase", tag = "type")]
pub enum FieldKind {
    Text,
    Bool,
    Integer,
    /// A list of strings.
    List,
    /// One of the given strings.
    Choice {
        choices: Vec<String>,
    },
    /// Any of the given strings (a list).
    Multi {
        choices: Vec<String>,
    },
    /// Any JSON value (format editors such as deb's dists).
    Json,
    /// Text of several lines (an armored keyring).
    Long,
}

#[derive(Debug, Clone, Serialize)]
pub struct Field {
    pub name: &'static str,
    #[serde(flatten)]
    pub kind: FieldKind,
    pub help: &'static str,
    pub default: Value,
    /// The range of an integer (counts, sizes and times: none is below
    /// zero; a bound above keeps the arithmetic on it in range).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<i64>,
    /// What an address field's value (a text, or each item of a list)
    /// is for: it is parsed for that and kept in its normal form.
    #[serde(skip)]
    pub addr: Option<Use<'static>>,
    /// What a list of package names takes ([`Field::patterns`],
    /// [`Field::names`]): each item is checked for it.
    #[serde(skip)]
    pub pattern: Option<Pattern>,
}

/// What each item of a list of names may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pattern {
    /// A package name, or a prefix ending in `*` (`@acme/*`,
    /// `com.acme:*`): a `*` anywhere else is refused.
    Prefix,
    /// A package name alone: a `*` is refused.
    Exact,
    /// A label's name ([`crate::check_label`]), each once.
    Label,
}

impl Field {
    pub fn text(name: &'static str, default: &str, help: &'static str) -> Field {
        Field {
            name,
            kind: FieldKind::Text,
            help,
            default: json!(default),
            min: None,
            max: None,
            addr: None,
            pattern: None,
        }
    }
    /// An address for `u` (empty: none), kept in its normal form.
    pub fn address(name: &'static str, u: Use<'static>, help: &'static str) -> Field {
        Field {
            addr: Some(u),
            ..Field::text(name, "", help)
        }
    }
    /// A list of addresses for `u`, each kept in its normal form.
    pub fn addresses(name: &'static str, u: Use<'static>, help: &'static str) -> Field {
        Field {
            addr: Some(u),
            ..Field::list(name, help)
        }
    }
    pub fn bool(name: &'static str, default: bool, help: &'static str) -> Field {
        Field {
            name,
            kind: FieldKind::Bool,
            help,
            default: json!(default),
            min: None,
            max: None,
            addr: None,
            pattern: None,
        }
    }
    pub fn int(name: &'static str, default: i64, help: &'static str) -> Field {
        Field {
            name,
            kind: FieldKind::Integer,
            help,
            default: json!(default),
            min: Some(0),
            max: None,
            addr: None,
            pattern: None,
        }
    }

    /// An integer field taking at most `max`.
    pub fn at_most(self, max: i64) -> Field {
        Field {
            max: Some(max),
            ..self
        }
    }
    /// A list of package names, each a name or a prefix ending in `*`
    /// ([`Pattern::Prefix`]).
    pub fn patterns(name: &'static str, help: &'static str) -> Field {
        Field {
            pattern: Some(Pattern::Prefix),
            ..Field::list(name, help)
        }
    }
    /// A list of label names, each once ([`Pattern::Label`]).
    pub fn labels(name: &'static str, help: &'static str) -> Field {
        Field {
            pattern: Some(Pattern::Label),
            ..Field::list(name, help)
        }
    }
    /// A list of package names, each one name ([`Pattern::Exact`]).
    pub fn names(name: &'static str, help: &'static str) -> Field {
        Field {
            pattern: Some(Pattern::Exact),
            ..Field::list(name, help)
        }
    }
    pub fn list(name: &'static str, help: &'static str) -> Field {
        Field {
            name,
            kind: FieldKind::List,
            help,
            default: json!([]),
            min: None,
            max: None,
            addr: None,
            pattern: None,
        }
    }
    pub fn choice(
        name: &'static str,
        choices: Vec<&'static str>,
        default: &str,
        help: &'static str,
    ) -> Field {
        Field {
            name,
            kind: FieldKind::Choice {
                choices: choices.into_iter().map(String::from).collect(),
            },
            help,
            default: json!(default),
            min: None,
            max: None,
            addr: None,
            pattern: None,
        }
    }
    pub fn multi(name: &'static str, choices: Vec<String>, help: &'static str) -> Field {
        Field {
            name,
            kind: FieldKind::Multi { choices },
            help,
            default: json!([]),
            min: None,
            max: None,
            addr: None,
            pattern: None,
        }
    }
    pub fn long(name: &'static str, help: &'static str) -> Field {
        Field {
            name,
            kind: FieldKind::Long,
            help,
            default: json!(""),
            min: None,
            max: None,
            addr: None,
            pattern: None,
        }
    }
    pub fn json(name: &'static str, default: Value, help: &'static str) -> Field {
        Field {
            name,
            kind: FieldKind::Json,
            help,
            default,
            min: None,
            max: None,
            addr: None,
            pattern: None,
        }
    }
}

/// Days a setting counts at most: a hundred years.
pub const DAYS: i64 = 36_500;

/// The signing key setting, for formats that sign with the server's
/// OpenPGP keys (others have none to choose).
pub fn key_field() -> Field {
    Field::text(
        "key",
        "",
        "Signing key for generated indexes; empty: the server's default key.",
    )
}

/// What every mirror is synced with, whatever its format: a schedule,
/// pruning, bandwidth, parallel downloads; and what it keeps of its
/// syncs ([`mirror_kept`]).
pub fn mirror_common() -> Vec<Field> {
    let mut v = vec![
        Field::text(
            "schedule",
            "",
            "When to sync, as cron (0 */6 * * *); empty: only when asked.",
        ),
        Field::bool(
            "prune",
            false,
            "Delete files upstream no longer lists (otherwise only reported).",
        ),
        Field::int(
            "max_delete",
            10000,
            "Delete nothing when more files than this would go.",
        ),
        Field::int("bwlimit", 0, "Bandwidth limit in KiB/s; 0: none.").at_most(u32::MAX as i64),
        Field::int("parallel", 8, "Parallel downloads (http).").at_most(1000),
    ];
    v.extend(mirror_kept());
    v
}

/// What every mirror keeps of its syncs, whatever its format: each
/// sync's tree as a version where `versions` is on (its files copied
/// where they cannot be linked only with `versions_copy`), and for how
/// long;
/// and how far behind its upstream it may fall before it is told as
/// late (`lag_alert_hours`: the lag watch asks deb mirrors' upstreams
/// alone, so the other formats leave it out). Formats whose mirrors
/// have settings of their own add these.
pub fn mirror_kept() -> Vec<Field> {
    vec![
        Field::bool(
            "versions",
            false,
            "Keep each sync's tree as a version (its changed files linked into the repository's store): earlier syncs are served at @<number>/, @<label>/ and @<time>/, and are labelled, compared and kept as a hosted repository's versions are. The current files are served from the tree as before; a path's first segment that starts with @ is a version's address.",
        ),
        Field::bool(
            "versions_copy",
            false,
            "With versions: copy into the store the files that cannot be hard-linked there (the tree and the store on other filesystems, or a union filesystem's branches that refuse the link), taking their space twice, while the disk takes new bytes. Otherwise such a file fails the sync's version, with why.",
        ),
        Field::int(
            "keep_versions",
            0,
            "With versions: the newest versions kept whatever their age, besides labelled ones and the current one (0: none; keep_days alone decides).",
        ),
        Field::int(
            "keep_days",
            30,
            "With versions: versions younger than this many days are kept.",
        )
        .at_most(DAYS),
        Field::int(
            "lag_alert_hours",
            24,
            "How far behind its upstream, in hours, a scheduled mirror may fall before it is told as late (0: never).",
        )
        .at_most(DAYS * 24),
    ]
}

/// Settings every repository of a kind has, whatever its format.
pub fn common(kind: crate::Kind) -> Vec<Field> {
    let mut v = vec![
        Field::text("description", "", "What the repository is for."),
        Field::addresses(
            "urls",
            Use::Served,
            "Addresses the repository is served at (https://host/path/). Without one it is served at /<name>/ on every serving listener.",
        ),
        Field::choice(
            "visibility",
            vec!["public", "internal", "private"],
            "private",
            "Who may read it without a grant: public, anyone without logging in; internal, every user who logged in (a token only if it names the repository or none); private, only those granted read.",
        ),
        Field::int(
            "keep_versions",
            50,
            "Versions kept besides labelled ones and the current one.",
        ),
        Field::int(
            "keep_days",
            30,
            "Versions younger than this many days are kept too.",
        )
        .at_most(DAYS),
        Field::labels(
            "label_path",
            "Labels a version goes through, in order (dev,staging,prod): each after the first names only the version of the one before it, and only the first may be rolling. Empty: labels go anywhere.",
        ),
        Field::bool(
            "label_note_required",
            false,
            "A label is set only with a note (why it moves).",
        ),
    ];
    if kind.versioned() {
        // Checks before publishing (the publish gate): shown to the
        // repository's admins alone.
        v.push(Field::bool(
            "scan_secrets",
            true,
            "Before an upload is published, look through its files (and the archives in them) for credentials: tokens, private keys, .npmrc and .env files with a secret.",
        ));
        v.push(Field::choice(
            "scan_verdict",
            vec!["warn", "quarantine", "reject"],
            "quarantine",
            "What a credential found does to the upload: warn (published, with a warning kept with the version), quarantine (held for an admin's review) or reject.",
        ));
        v.push(Field::list(
            "hooks_before",
            "Server hooks (pkgpod hooks list) that check each upload before it is published, all at once; the heaviest verdict holds.",
        ));
        v.push(Field::choice(
            "hooks_on_failure",
            vec!["pass", "reject"],
            "reject",
            "What a hook that fails (times out, crashes, answers nothing) counts as: pass or reject.",
        ));
        v.push(Field {
            min: Some(1),
            ..Field::int(
                "held_days",
                14,
                "Days an upload held for review waits for an admin to release or reject it; then it goes.",
            )
            .at_most(365)
        });
    }
    if !kind.versioned() {
        // Mirrors and groups have no versions to keep or label.
        v.retain(|f| {
            !matches!(
                f.name,
                "keep_versions" | "keep_days" | "label_path" | "label_note_required"
            )
        });
    }
    if kind == crate::Kind::Proxy {
        // What it is a proxy of comes first.
        // Read for the proxy's format, which the engine's fields name.
        v.insert(
            0,
            Field::address(
                "upstream",
                Use::ProxyUpstream { format: "" },
                "The registry it fetches from (its base URL, as clients would use it).",
            ),
        );
        v.insert(
            1,
            Field::addresses(
                "fallbacks",
                Use::ProxyUpstream { format: "" },
                "Registries a file whose digest is known comes from, in order, where the upstream fails (not reached, not in time, a 5xx or 429, a wrong digest; not where it has no such file). Its documents come from the upstream alone.",
            ),
        );
        v.push(
            Field::int(
                "metadata_minutes",
                30,
                "How long a document that changes upstream (a package's version list) is used before it is asked for again; when the upstream is not there, the last one is used.",
            )
            .at_most(DAYS * 24 * 60),
        );
        v.push(
            Field::int(
                "max_mib",
                0,
                "Files kept at most, in MiB (0: no limit): the least recently used unpinned ones go first.",
            )
            .at_most(1 << 40),
        );
        v.push(Field::patterns(
            "include",
            "Names only asked for upstream, where there are any (a * at the end matches the rest): a vendor's registry asked only for its own scope (@vendor/*). Empty: every name not excluded.",
        ));
        v.push(Field::patterns(
            "exclude",
            "Names never asked for upstream (a * at the end matches the rest): your own packages' names, so they are not looked up in a public registry.",
        ));
        v.push(Field::bool(
            "offline",
            false,
            "Do not ask the upstream at all; serve only what is kept.",
        ));
        // Lane s (P9b): a cooldown of new versions.
        v.push(
            Field::int(
                "cooldown_days",
                0,
                "Versions published upstream fewer than this many days ago are left out of what clients read and their files refused, until then (0: none): time to catch a malicious release before it is installed. Counted from the upstream's publish time where its metadata gives one, else from when the proxy first saw the version.",
            )
            .at_most(365),
        );
        v.push(Field::patterns(
            "cooldown_exempt",
            "Names no cooldown holds back (a * at the end matches the rest): your own packages, published upstream.",
        ));
    }
    if kind == crate::Kind::Hosted {
        // Lane s (P9b): who may publish what.
        v.push(Field::bool(
            "protect_names",
            true,
            "Names published here are not fetched by proxies of the same format (unless a proxy's include names one exactly), and a first upload of a name a proxy of the same format already saw upstream is refused until it is claimed (pkgpod names claim).",
        ));
        v.push(Field::json(
            "publish_rules",
            serde_json::json!([]),
            "Names whose first publish needs an admin of the repository: a list of {\"pattern\": \"acme-*\", \"role\": \"admin\"} (a * at the end matches the rest).",
        ));
    }
    if matches!(kind, crate::Kind::Proxy | crate::Kind::Mirror) {
        v.push(Field::bool(
            "show_upstream",
            false,
            "Those who may only read it, logged in, are shown its upstream's address too, not only those who may write it.",
        ));
    }
    if kind == crate::Kind::Group {
        v.insert(0, Field::list(
            "members",
            "Repositories of the same format it reads, in this order, hosted and mirror ones before proxies: for each package, the first that has it answers alone. A hosted one, or a mirror that keeps its syncs as versions, given as name@label is read as of the version its label names, and follows the label where it is moved (not in oci groups).",
        ));
        v.insert(1, Field::text(
            "deploy",
            "",
            "Its first member, a hosted one, that publishes through the group go to (npm, pypi, cargo, maven, files and go groups): one address to install from and publish to. Whoever sets it needs write on it; a publish through the group then needs write on it too, and takes no name the group has from another member unless it reserves or releases it. Empty: the group is read only.",
        ));
        v.insert(2, Field::patterns(
            "reserve",
            "Names that never come from a proxy member (a * at the end matches the rest), published here yet or not: your own scope (@example/*, com.example:*).",
        ));
        v.insert(3, Field::patterns(
            "block",
            "Names no member answers (a * at the end matches the rest), and listings and searches leave out.",
        ));
        v.insert(4, Field::names(
            "release",
            "Exact names that come from a proxy member again where no hosted or mirror member has them, though the group holds or reserves them.",
        ));
    }
    if kind == crate::Kind::Hosted {
        v.push(Field::list(
            "hooks_after",
            "Hooks of the server's (pkgpod hooks list) told of each new version once it is published, tried again when they fail; what each notes is kept with the version.",
        ));
    }
    // Lane d (P10b): a quota, which server admins set.
    if kind == crate::Kind::Hosted {
        v.push(
            Field::int(
                "quota_mib",
                0,
                "The most it holds, in MiB, every version it keeps counted with its held uploads and files' versions (0: no quota). Set by server admins.",
            )
            .at_most(1 << 40),
        );
        v.push(Field::bool(
            "quota_refuse",
            false,
            "Uploads that would take it past its quota are refused (507); otherwise they pass, with a warning from 90%. Set by server admins.",
        ));
    }
    v
}

/// A hosted repository's `replace` setting (lane s, P9b), for the
/// formats whose uploads may replace a package version's file: who may
/// (never, admin, write), `default` unless set. A replacement is still
/// asked for where the format has a parameter for it.
pub fn replace_field(default: &str) -> Field {
    Field::choice(
        "replace",
        vec!["never", "admin", "write"],
        default,
        "Who may replace a package version's file with other content: never; an admin of the repository; or whoever may write to it. Where uploads ask for it (replace), they still do.",
    )
}

/// Cleanup rules, for formats that have them (hosted repositories).
pub fn cleanup_fields() -> Vec<Field> {
    vec![
        Field::int(
            "cleanup_keep_last",
            0,
            "Cleanup: keep this many newest versions of each package (0: all).",
        ),
        Field::int(
            "cleanup_prerelease_days",
            0,
            "Cleanup: remove pre-releases added more than this many days ago (0: never).",
        )
        .at_most(DAYS),
        Field::int(
            "cleanup_unused_days",
            0,
            "Cleanup: remove versions added, and last downloaded if ever, more than this many days ago (0: never; needs download counts kept at least as long).",
        )
        .at_most(DAYS),
        Field::int(
            "cleanup_max",
            50,
            "Cleanup: when the daily run would remove more versions than this, it removes none; preview and apply such a cleanup by hand.",
        ),
    ]
}

/// Checks `v` against `fields`, coercing strings where a CLI gives them
/// (`"true"`, `"5"`, `"a,b"`), and fills in defaults. Unknown names are
/// refused. An address is kept in its normal form ([`read`]).
pub fn check(fields: &[Field], v: &Value) -> Result<Value> {
    read(fields, v).map(|(v, _)| v)
}

/// [`check`], and the addresses among the settings, parsed: what the
/// rules across settings read ([`crate::Format::check_settings`]).
pub fn read(fields: &[Field], v: &Value) -> Result<(Value, Addresses)> {
    let empty = Map::new();
    let given = match v {
        Value::Object(m) => m,
        Value::Null => &empty,
        _ => return Err(Error::Invalid("settings must be an object".into())),
    };
    for k in given.keys() {
        if !fields.iter().any(|f| f.name == k) {
            let names: Vec<&str> = fields.iter().map(|f| f.name).collect();
            return Err(Error::Invalid(format!(
                "unknown setting {k:?}; the settings here: {}",
                names.join(", ")
            )));
        }
    }
    let mut out = Map::new();
    let mut addrs = Addresses::default();
    for f in fields {
        let mut val = match given.get(f.name) {
            None | Some(Value::Null) => f.default.clone(),
            Some(x) => coerce(f, x)?,
        };
        if let Some(u) = f.addr {
            val = addresses(f, u, &val, &mut addrs)?;
        }
        if let Some(p) = f.pattern {
            check_patterns(f, p, &val)?;
        }
        out.insert(f.name.to_string(), val);
    }
    Ok((Value::Object(out), addrs))
}

/// Checks the items of list field `f`'s value `v`, package names, as
/// `p` says they may be.
fn check_patterns(f: &Field, p: Pattern, v: &Value) -> Result<()> {
    let items: Vec<&str> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    for (i, &item) in items.iter().enumerate() {
        let bad = |why: &str| {
            Err(Error::Invalid(format!(
                "setting {}: {item:?}: {why}",
                f.name
            )))
        };
        if p == Pattern::Label {
            if let Err(e) = crate::check_label(item) {
                return Err(Error::Invalid(format!("setting {}: {e}", f.name)));
            }
            if items[..i].contains(&item) {
                return bad("a label is named once");
            }
            continue;
        }
        if item.is_empty() || item.contains(char::is_whitespace) {
            return bad("a name has no blanks");
        }
        match (p, item.find('*')) {
            (_, None) => {}
            (Pattern::Prefix, Some(i)) if i + 1 == item.len() => {}
            (Pattern::Prefix, Some(_)) => return bad("a * only at the end, after a prefix"),
            (Pattern::Exact, Some(_)) => return bad("exact names only, no *"),
            (Pattern::Label, _) => unreachable!("checked above"),
        }
    }
    Ok(())
}

/// An address field's value (a text, or a list's items) parsed for
/// `u` into `addrs`, and given back in its normal form: what is stored
/// is what is fetched from or served at. Blank is none.
fn addresses(f: &Field, u: Use<'static>, v: &Value, addrs: &mut Addresses) -> Result<Value> {
    let mut one = |text: &str| -> Result<Option<String>> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        // The parser's words quote the text only when it holds no
        // secret.
        let a = Address::parse(text, u)
            .map_err(|e| Error::Invalid(format!("setting {}: {e}", f.name)))?;
        let normal = a.to_string();
        addrs.0.push((f.name, a));
        Ok(Some(normal))
    };
    Ok(match v {
        Value::String(s) => json!(one(s)?.unwrap_or_default()),
        Value::Array(items) => {
            let mut out = Vec::new();
            for x in items {
                out.extend(one(x.as_str().unwrap_or(""))?);
            }
            json!(out)
        }
        v => v.clone(),
    })
}

/// The addresses among a repository's settings, parsed ([`read`]): by
/// setting, in the order of a list's items.
#[derive(Debug, Clone, Default)]
pub struct Addresses(Vec<(&'static str, Address)>);

impl Addresses {
    /// The address setting `name` holds (a list's first), if any.
    pub fn get(&self, name: &str) -> Option<&Address> {
        self.0.iter().find(|(n, _)| *n == name).map(|(_, a)| a)
    }

    /// Every address setting `name` holds.
    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Address> + 'a {
        self.0
            .iter()
            .filter(move |(n, _)| *n == name)
            .map(|(_, a)| a)
    }
}

/// Checks the parameters of an operation or an upload (`what`) against
/// its fields and the `extra` names it also takes: a name it does not
/// take is refused, not ignored (a misspelt one would widen what is
/// done), and a yes/no or a number must read as one. The values are
/// left as given.
pub fn check_params(what: &str, fields: &[Field], extra: &[&str], v: &Value) -> Result<()> {
    let empty = Map::new();
    let given = match v {
        Value::Object(m) => m,
        Value::Null => &empty,
        _ => return Err(Error::Invalid(format!("{what}: parameters are an object"))),
    };
    for (k, x) in given {
        let Some(f) = fields.iter().find(|f| f.name == k) else {
            if extra.contains(&k.as_str()) {
                continue;
            }
            let names: Vec<&str> = fields
                .iter()
                .map(|f| f.name)
                .chain(extra.iter().copied())
                .collect();
            return Err(Error::Invalid(format!(
                "{what} takes no parameter {k:?}; {}",
                if names.is_empty() {
                    "it takes none".to_string()
                } else {
                    format!("it takes {}", names.join(", "))
                }
            )));
        };
        if matches!(f.kind, FieldKind::Bool | FieldKind::Integer) && !x.is_null() {
            coerce(f, x)?;
        }
    }
    Ok(())
}

/// The items of a list setting given as text, as a list is stored: a
/// CLI's `a,b` or `a b`, a form's one per line. Split at commas, line
/// ends and spaces; empty items are left out.
pub fn list_items(s: &str) -> Vec<&str> {
    s.split([',', '\n', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

fn coerce(f: &Field, x: &Value) -> Result<Value> {
    let bad = |want: &str| Error::Invalid(format!("setting {}: expected {want}, got {x}", f.name));
    Ok(match (&f.kind, x) {
        (FieldKind::Text | FieldKind::Long, Value::String(_)) => x.clone(),
        (FieldKind::Bool, Value::Bool(_)) => x.clone(),
        (FieldKind::Bool, Value::String(s)) => match s.as_str() {
            "true" | "yes" | "on" | "1" => json!(true),
            "false" | "no" | "off" | "0" => json!(false),
            _ => return Err(bad("true or false")),
        },
        (FieldKind::Integer, Value::Number(n)) if n.is_i64() => {
            in_range(f, n.as_i64().expect("an i64"))?
        }
        (FieldKind::Integer, Value::String(s)) => {
            in_range(f, s.trim().parse::<i64>().map_err(|_| bad("an integer"))?)?
        }
        (FieldKind::List, Value::Array(a)) => {
            if a.iter().all(Value::is_string) {
                x.clone()
            } else {
                return Err(bad("a list of strings"));
            }
        }
        (FieldKind::List, Value::String(s)) => json!(list_items(s)),
        (FieldKind::Multi { .. }, Value::Array(_) | Value::String(_)) => {
            let list = coerce(
                &Field {
                    kind: FieldKind::List,
                    ..f.clone()
                },
                x,
            )?;
            if let FieldKind::Multi { choices } = &f.kind
                && let Some(bad) = list
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .find(|v| !choices.iter().any(|c| c == v))
            {
                return Err(bad_choice(f, bad, choices));
            }
            list
        }
        (FieldKind::Choice { choices }, Value::String(s)) => {
            if choices.iter().any(|c| c == s) {
                x.clone()
            } else {
                return Err(bad(&format!("one of {}", choices.join(", "))));
            }
        }
        (FieldKind::Json, _) => x.clone(),
        (FieldKind::Text | FieldKind::Long, _) => return Err(bad("text")),
        (FieldKind::Bool, _) => return Err(bad("true or false")),
        (FieldKind::Integer, _) => return Err(bad("an integer")),
        (FieldKind::List, _) => return Err(bad("a list of strings")),
        (FieldKind::Choice { .. }, _) => return Err(bad("text")),
        (FieldKind::Multi { .. }, _) => return Err(bad("a list of strings")),
    })
}

fn in_range(f: &Field, n: i64) -> Result<Value> {
    if let Some(min) = f.min.filter(|m| n < *m) {
        return Err(Error::Invalid(format!(
            "setting {}: at least {min}, got {n}",
            f.name
        )));
    }
    if let Some(max) = f.max.filter(|m| n > *m) {
        return Err(Error::Invalid(format!(
            "setting {}: at most {max}, got {n}",
            f.name
        )));
    }
    Ok(json!(n))
}

fn bad_choice(f: &Field, v: &str, choices: &[String]) -> Error {
    Error::Invalid(format!(
        "setting {}: {v:?} is not one of {}",
        f.name,
        choices.join(", ")
    ))
}

/// `base` with the fields of `patch` replaced (a `null` resets one to
/// its default).
pub fn merge(base: &Value, patch: &Value) -> Value {
    let mut out = base.as_object().cloned().unwrap_or_default();
    if let Some(p) = patch.as_object() {
        for (k, v) in p {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_coercion_and_unknown_names() {
        let f = common(crate::Kind::Hosted);
        let v = check(
            &f,
            &json!({"visibility": "internal", "keep_versions": "7", "urls": "http://a.test, http://b.test/x"}),
        )
        .unwrap();
        assert_eq!(v["visibility"], json!("internal"));
        assert_eq!(v["keep_versions"], json!(7));
        assert_eq!(v["urls"], json!(["http://a.test/", "http://b.test/x/"]));
        assert_eq!(v["keep_days"], json!(30));
        assert_eq!(check(&f, &json!({})).unwrap()["visibility"], "private");
        assert!(check(&f, &json!({"nope": 1})).is_err());
        assert!(check(&f, &json!({"visibility": "open"})).is_err());
        // A yes or no given as text.
        let b = [Field::bool("on", false, "")];
        assert_eq!(check(&b, &json!({"on": "yes"})).unwrap()["on"], json!(true));
        assert!(check(&b, &json!({"on": "maybe"})).is_err());
    }

    /// A list given as text, however it is separated, is the items a
    /// check stores.
    #[test]
    fn lists_given_as_text() {
        assert_eq!(list_items("a, b\nc d\r\n,,e "), ["a", "b", "c", "d", "e"]);
        assert!(list_items(" ,\r\n").is_empty());
        let f = common(crate::Kind::Group);
        let v = check(&f, &json!({"members": "a b\r\nc,d"})).unwrap();
        assert_eq!(v["members"], json!(list_items("a b\r\nc,d")));
        assert_eq!(v["members"], json!(["a", "b", "c", "d"]));
    }

    #[test]
    fn numbers_out_of_range_are_refused() {
        let f = common(crate::Kind::Hosted);
        for bad in [
            json!({"keep_versions": -1}),
            json!({"keep_days": "-5"}),
            json!({"keep_days": 1_000_000_000_000_000i64}),
        ] {
            let e = check(&f, &bad).unwrap_err().to_string();
            assert!(e.contains("at least") || e.contains("at most"), "{e}");
        }
        assert_eq!(
            check(&f, &json!({"keep_days": 36500})).unwrap()["keep_days"],
            json!(36500)
        );
        let p = common(crate::Kind::Proxy);
        assert!(check(&p, &json!({"metadata_minutes": -1})).is_err());
        assert!(check(&cleanup_fields(), &json!({"cleanup_unused_days": -1})).is_err());
        assert!(check(&mirror_common(), &json!({"bwlimit": -1})).is_err());
        assert!(check(&mirror_common(), &json!({"keep_days": 36501})).is_err());
    }

    /// A mirror keeps no versions unless told; when told, by their age
    /// alone (30 days). It is late a day behind its upstream.
    #[test]
    fn mirror_versions_are_off_and_kept_by_age() {
        let v = check(&mirror_common(), &json!({})).unwrap();
        assert_eq!(v["versions"], false);
        assert_eq!(v["versions_copy"], false);
        assert_eq!(v["keep_versions"], 0);
        assert_eq!(v["keep_days"], 30);
        assert_eq!(v["lag_alert_hours"], 24);
        let on = check(&mirror_common(), &json!({"versions": "true"})).unwrap();
        assert_eq!(on["versions"], true);
    }

    /// A mirror's source and a proxy's upstream as the engine's fields
    /// have them: what their format's `Use` takes, in its normal form.
    fn addr_fields() -> Vec<Field> {
        vec![
            Field::address("source", Use::MirrorSource { format: "deb" }, ""),
            Field::address("upstream", Use::ProxyUpstream { format: "oci" }, ""),
            Field::addresses("urls", Use::Served, ""),
        ]
    }

    /// What is stored is the normal form, which reads back as itself;
    /// blank is none; the parsed addresses come with it.
    #[test]
    fn addr_setting_keeps_the_normal_form() {
        let f = addr_fields();
        let (v, a) = read(
            &f,
            &json!({
                "source": " HTTPS://Deb.Debian.org:443/debian ",
                "upstream": "docker.io",
                "urls": "https://H.example.org/a, http://h.example.org:8080/b/",
            }),
        )
        .unwrap();
        assert_eq!(v["source"], "https://deb.debian.org/debian/");
        assert_eq!(v["upstream"], "https://registry-1.docker.io");
        assert_eq!(
            v["urls"],
            json!(["https://h.example.org/a/", "http://h.example.org:8080/b/"])
        );
        assert_eq!(check(&f, &v).unwrap(), v, "read back as itself");
        let parsed = |k: &str, u| Address::parse(v[k].as_str().unwrap(), u).unwrap();
        let deb = Use::MirrorSource { format: "deb" };
        assert_eq!(a.get("source"), Some(&parsed("source", deb)));
        assert!(matches!(a.get("upstream"), Some(Address::Registry(r)) if r.hub()));
        let urls: Vec<String> = a.all("urls").map(|u| u.to_string()).collect();
        assert_eq!(json!(urls), v["urls"]);
        // A directory on the server, for deb: its path.
        let v = check(&f, &json!({"source": "file:///srv/apt%20x"})).unwrap();
        assert_eq!(v["source"], "/srv/apt x/");
        // Blank is none, and so is an empty list item.
        let (v, a) = read(&f, &json!({"source": " ", "urls": ["", " "]})).unwrap();
        assert_eq!(
            (v["source"].clone(), v["urls"].clone()),
            (json!(""), json!([]))
        );
        assert!(a.get("source").is_none() && a.get("upstream").is_none());
        // A field that is no address is kept as given.
        let t = [Field::text("source", "", "")];
        assert_eq!(
            check(&t, &json!({"source": " x "})).unwrap()["source"],
            " x "
        );
    }

    /// An address with a user or a password however it is written is
    /// refused, and the refusal does not quote it.
    #[test]
    fn addr_setting_refuses_a_password_without_quoting_it() {
        let f = addr_fields();
        for (k, a) in [
            ("source", "http:///u:secret@h.example.org/"),
            ("source", "https://u:a/secret@h.example.org/"),
            ("source", "HTTPS://u:secret@h.example.org/"),
            ("source", "https://u:12#secret@h.example.org/"),
            ("source", "rsync://u:secret@h.example.org/m/"),
            ("source", "u:secret@h.example.org::m"),
            ("source", "ftp://u:secret@h.example.org/"),
            ("source", "//u:secret@h.example.org/x/"),
            ("upstream", "u:a/secret@ghcr.io"),
            ("upstream", "u:secret@ghcr.io/x://y"),
            ("urls", "https://u:secret@h.example.org/"),
        ] {
            let e = check(&f, &json!({ k: a })).unwrap_err().to_string();
            assert!(
                e.starts_with(&format!("setting {k}: ")) && !e.contains("secret"),
                "{a}: {e}"
            );
        }
        // Without an '@', what is refused is quoted.
        let e = check(&f, &json!({"source": "ftp://h.example.org/"}))
            .unwrap_err()
            .to_string();
        assert!(e.contains("\"ftp://h.example.org/\""), "{e}");
    }

    /// Each setting takes the forms its `Use` takes.
    #[test]
    fn addr_setting_takes_what_its_use_takes() {
        let one = |u: Use<'static>, a: &str| {
            check(&[Field::address("a", u, "")], &json!({ "a": a })).map(|v| v["a"].clone())
        };
        let deb = Use::MirrorSource { format: "deb" };
        let rpm = Use::MirrorSource { format: "rpm" };
        let npm = Use::ProxyUpstream { format: "npm" };
        let files = Use::ProxyUpstream { format: "files" };
        assert_eq!(one(deb, "/srv/apt").unwrap(), "/srv/apt/");
        assert!(
            one(rpm, "file:///srv/rpm/").is_err(),
            "a directory only for deb"
        );
        assert_eq!(
            one(rpm, "mirror.example.org::rocky/9").unwrap(),
            "rsync://mirror.example.org/rocky/9/"
        );
        assert!(one(npm, "ghcr.io/team").is_err(), "a registry only for oci");
        assert!(one(npm, "https://h.example.org/?q").is_err());
        assert_eq!(
            one(files, "https://h.example.org/@scope/x").unwrap(),
            "https://h.example.org/@scope/x/"
        );
        assert!(one(Use::Served, "https://h.example.org/@x/").is_err());
        assert!(one(Use::Served, "h.example.org/x/").is_err());
    }
}
