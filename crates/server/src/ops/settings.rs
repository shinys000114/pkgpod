// SPDX-License-Identifier: AGPL-3.0-only

//! The server's settings (table `settings`, a server admin's), in one
//! list ([`LIST`]): each one's name, kind and default, its check,
//! whether a dump carries it and why it is going away. The settings
//! API shows and sets those it lists as [`Setting::api`] (its body is
//! a [`Change`]), `pkgpod settings set` has a flag for each of them and a
//! dump's import takes in those it carries, each read again by its
//! check; a row no setting here names is no setting of this build.

use std::sync::LazyLock;

use pkgpod_base::db::Db;
use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde_json::{Value, json};

use crate::{Error, Result};

/// What a setting holds: how it is checked, stored and shown.
pub enum Kind {
    /// A whole number from 0 to `max`, `default` when not set; 0 means
    /// what `zero` says.
    Count {
        default: i64,
        max: i64,
        zero: &'static str,
    },
    /// On or off (off when not set): stored as "1", off as no row.
    Flag,
    /// A text, read into its normal form by its check; "" clears it
    /// (the API shows null).
    Text(fn(&str) -> Result<String>),
    /// Items, read into their normal form by their check (None: no
    /// item) and stored separated by ", "; no item clears it.
    Items(fn(&[&str]) -> Result<Option<String>>),
}

/// A server setting, as this build has it.
pub struct Setting {
    pub name: &'static str,
    pub kind: Kind,
    /// Shown and set by the settings API and `pkgpod settings show|set`; one
    /// that is not is set by calls of its own (the default signing
    /// key's, by the keys').
    pub api: bool,
    /// Carried by a dump: an import takes it in, read again by its
    /// check.
    pub dump: bool,
    /// Why it is going away; None for one that stays.
    pub deprecated: Option<&'static str>,
    /// What it is: the API's description, the CLI's help (each says
    /// how a text or items are cleared).
    pub about: &'static str,
}

pub static DOWNLOADS_DAYS: Setting = Setting {
    name: "downloads_days",
    kind: Kind::Count {
        default: 365,
        max: 3650,
        zero: "not counted",
    },
    api: true,
    dump: true,
    deprecated: None,
    about: "Days download counts are kept (default 365); fewer removes the older ones, 0 counts nothing and removes them all.",
};

pub static SYNCS_PER_STORAGE: Setting = Setting {
    name: "syncs_per_storage",
    kind: Kind::Count {
        default: 2,
        max: 64,
        zero: "no limit",
    },
    api: true,
    dump: true,
    deprecated: None,
    about: "Mirror syncs that run at once on one storage (default 2; 0: no limit); others wait, queued.",
};

pub static JOBS_DAYS: Setting = Setting {
    name: "jobs_days",
    kind: Kind::Count {
        default: 90,
        max: 3650,
        zero: "keep all",
    },
    api: true,
    dump: true,
    deprecated: None,
    about: "Days ended jobs and their logs are kept (default 90; 0: all kept); each repository's newest ten stay whatever their age. Pruned daily.",
};

pub static AUDIT_DAYS: Setting = Setting {
    name: "audit_days",
    kind: Kind::Count {
        default: 0,
        max: 3650,
        zero: "keep all",
    },
    api: true,
    dump: true,
    deprecated: None,
    about: "Days audit rows are kept (default 0: all kept). Pruned daily, once the daily check finds their hash chain whole; the newest row always stays, and the last one pruned is where the chain starts.",
};

pub static SCHEDULES_PAUSED: Setting = Setting {
    name: "schedules_paused",
    kind: Kind::Flag,
    api: true,
    dump: true,
    deprecated: None,
    about: "No scheduled sync starts (default false; the mirrors keep their schedules, syncs asked for still run).",
};

pub static CONSOLE_URL: Setting = Setting {
    name: "console_url",
    kind: Kind::Text(crate::ops::cli_dl::check_console_url),
    api: true,
    dump: true,
    deprecated: None,
    about: "The console's and API's public address (https://pkg.example.org): named in the CLI's install script and download and in CI examples instead of the address a request names; when not set, as each request names it.",
};

pub static PUBLIC_PAGES: Setting = Setting {
    name: "public_pages",
    kind: Kind::Text(check_public_pages),
    api: true,
    dump: true,
    deprecated: None,
    about: "Where a public repository's address sends a browser: its own page here (own, the default), or the console's page for it (console; the console must be reachable at console_url, and is only where console_url is set).",
};

/// A value of `public_pages`: `own` or `console`.
fn check_public_pages(v: &str) -> Result<String> {
    match v.trim().to_ascii_lowercase().as_str() {
        p @ ("own" | "console") => Ok(p.to_string()),
        _ => Err(Error::Invalid(format!(
            "public_pages {:?}: own (its own page) or console (the console's)",
            v.trim()
        ))),
    }
}

/// Whether a public repository's address sends a browser to the
/// console's page for it ([`PUBLIC_PAGES`]): where it is set so and
/// the console's address is set too.
pub fn public_pages_console(db: &Db) -> Option<String> {
    match PUBLIC_PAGES.text(db).as_deref() {
        Some("console") => CONSOLE_URL.text(db),
        _ => None,
    }
}

pub static TWO_FACTOR: Setting = Setting {
    name: "two_factor",
    kind: Kind::Text(check_two_factor),
    api: true,
    dump: true,
    deprecated: None,
    about: "Who must turn two-step sign-in on before signing in with a password: nobody (off, the default), server admins (admins) or everyone (everyone); until they do, their password signs in to turning it on alone, and is refused by the API and package clients.",
};

/// A value of `two_factor`: `off`, `admins` or `everyone`.
fn check_two_factor(v: &str) -> Result<String> {
    match v.trim().to_ascii_lowercase().as_str() {
        p @ ("off" | "admins" | "everyone") => Ok(p.to_string()),
        _ => Err(Error::Invalid(format!(
            "two_factor {:?}: off, admins (server admins) or everyone",
            v.trim()
        ))),
    }
}

pub static CI_ACTION: Setting = Setting {
    name: "ci_action",
    kind: Kind::Text(crate::ops::cli_dl::check_ci_action),
    api: true,
    dump: true,
    deprecated: None,
    about: "Where the pkgpod GitHub action is (owner/repository@ref), for the CI examples.",
};

pub static UPSTREAM_ALLOW: Setting = Setting {
    name: "upstream_allow",
    kind: Kind::Items(|items| crate::ops::egress::check_allow(items.iter().copied())),
    api: true,
    dump: true,
    deprecated: None,
    about: "Host names (mirror.lan), every name under one (*.corp.example), networks (10.20.0.0/16) and addresses (10.20.0.5) every fetch from elsewhere may reach, whoever set the address; a cloud metadata service's address only when it is listed itself.",
};

pub static EGRESS_PROXY: Setting = Setting {
    name: "egress_proxy",
    kind: Kind::Text(crate::ops::egress::check_proxy),
    api: true,
    dump: true,
    deprecated: None,
    about: "The http(s) proxy every HTTP fetch from elsewhere goes through (http://proxy.lan:3128/): proxies', mirrors', imports', webhooks' and the OIDC issuers'; rsync does not. HTTP_PROXY, HTTPS_PROXY and ALL_PROXY in the server's environment are never used. The proxy resolves names, so the reach of a fetch is then checked by its host name only (a host written as an address by the address), which is weaker.",
};

pub static TRUSTED_PROXIES: Setting = Setting {
    name: "trusted_proxies",
    kind: Kind::Items(|items| crate::auth::lockout::check_trusted(items.iter().copied())),
    api: true,
    dump: true,
    deprecated: None,
    about: "The reverse proxies (networks such as 10.0.0.0/8, addresses such as 127.0.0.1) whose X-Forwarded-For says who a client is: failed password logins are counted, and locked after ten, by user and client address. None: by user alone, so that one client's failures lock the user for every client.",
};

pub static DISK_WARN_PERCENT: Setting = Setting {
    name: "disk_warn_percent",
    kind: Kind::Count {
        default: 85,
        max: 100,
        zero: "off",
    },
    api: true,
    dump: true,
    deprecated: None,
    about: "A filesystem that holds a storage or the data directory, used past this percent, is warned of (default 85; 0: off).",
};

pub static DISK_REFUSE_PERCENT: Setting = Setting {
    name: "disk_refuse_percent",
    kind: Kind::Count {
        default: 95,
        max: 100,
        zero: "off",
    },
    api: true,
    dump: true,
    deprecated: None,
    about: "A filesystem that holds a storage, used past this percent, takes no new bytes: uploads to it are refused with 507 before their body is read, and imports and syncs onto it do not start; reads, deletes and garbage collection go on. Past it on the data directory's, every upload is refused (default 95; 0: off).",
};

pub static MAX_REQUESTS: Setting = Setting {
    name: "max_requests",
    kind: Kind::Count {
        default: 256,
        max: 65536,
        zero: "no limit",
    },
    api: true,
    dump: true,
    deprecated: None,
    about: "Requests the serving listeners take at once, from their arrival until the answer's headers go out (default 256; 0: no limit); one past it is answered 503 with Retry-After: 1 at once. The management listener has its own limit.",
};

pub static SCRUB_DAYS: Setting = Setting {
    name: "scrub_days",
    kind: Kind::Count {
        default: 30,
        max: 365,
        zero: "off",
    },
    api: true,
    dump: true,
    deprecated: None,
    about: "Days the daily scrub takes to read every blob through, a slice of them each day, checking its sha256 (default 30; 0: off). Every blob's presence and size are checked each day.",
};

pub static BACKUP_DIR: Setting = Setting {
    name: "backup_dir",
    kind: Kind::Text(crate::jobs::backup::check_dir),
    api: true,
    dump: true,
    deprecated: None,
    about: "The directory on the server a backup asked for in the console or the API (POST /api/v1/backup) is written into, each in a new directory of its own named by its time (/srv/backups); outside the data directory and the storages. Not set: none is made there (pkgpod admin backup DIR still is).",
};

pub static STORAGE_CACHE: Setting = Setting {
    name: "storage_cache",
    kind: Kind::Items(crate::ops::cache::check),
    api: true,
    dump: true,
    deprecated: None,
    about: "A read cache of a storage on a faster disk, one item per storage: <storage>=<directory>:<GiB> (hdd=/var/cache/pkgpod:500). The directory is to be there, the server's to write, on another filesystem than the storage's; the cache stays under its GiB and leaves 5% of that filesystem free. None: no cache.",
};

pub static DEFAULT_KEY: Setting = Setting {
    name: "default_key",
    kind: Kind::Text(as_is),
    api: false,
    dump: true,
    deprecated: None,
    about: "The signing key a repository signs with unless its settings name one (pkgpod key default).",
};

pub static KEY_ROTATIONS: Setting = Setting {
    name: "key_rotations",
    kind: Kind::Items(crate::auth::keys::check_rotations),
    api: false,
    dump: true,
    deprecated: None,
    about: "Signing keys being rotated, one item each: <key>:<next key>:<end, unix seconds> (pkgpod key rotate).",
};

// Lane c (P10b): device logins.
pub static DEVICE_LOGIN: Setting = Setting {
    name: "device_login",
    kind: Kind::Flag,
    api: true,
    dump: true,
    deprecated: None,
    about: "Devices log in by a code someone signed in to the console approves at <console_url>/device (pkgpod login --device; default false). Needs console_url.",
};

// Lane c (P10b): tokens revoked unused.
pub static TOKEN_IDLE_DAYS: Setting = Setting {
    name: "token_idle_days",
    kind: Kind::Count {
        default: 0,
        max: 3650,
        zero: "off",
    },
    api: true,
    dump: true,
    deprecated: None,
    about: "Days a token of a user (token create, pkgpod login, a master and its hosts) may go unused before the daily cleanup revokes it, audited (default 0: off). One never used counts from when it was made. Trust rules' and repositories' tokens are left alone. GET /api/v1/settings/token-idle-preview?days=N lists what it would revoke.",
};

// Lane d (P10b): the quota new hosted repositories get.
pub static QUOTA_DEFAULT_MIB: Setting = Setting {
    name: "quota_default_mib",
    kind: Kind::Count {
        default: 0,
        max: 1 << 40,
        zero: "no quota",
    },
    api: true,
    dump: true,
    deprecated: None,
    about: "The quota, in MiB, each new hosted repository gets as its quota_mib (default 0: none); repositories made before keep theirs.",
};

/// Every setting of this build, in the order they are shown.
pub static LIST: &[&Setting] = &[
    &DOWNLOADS_DAYS,
    &SYNCS_PER_STORAGE,
    &JOBS_DAYS,
    &AUDIT_DAYS,
    &SCHEDULES_PAUSED,
    &CONSOLE_URL,
    &PUBLIC_PAGES,
    &CI_ACTION,
    &UPSTREAM_ALLOW,
    &EGRESS_PROXY,
    &TRUSTED_PROXIES,
    &TWO_FACTOR,
    &DISK_WARN_PERCENT,
    &DISK_REFUSE_PERCENT,
    &MAX_REQUESTS,
    &SCRUB_DAYS,
    &BACKUP_DIR,
    &STORAGE_CACHE,
    &DEFAULT_KEY,
    &KEY_ROTATIONS,
    // Lane c (P10b).
    &DEVICE_LOGIN,
    &TOKEN_IDLE_DAYS,
    // Lane d (P10b).
    &QUOTA_DEFAULT_MIB,
    // Lane k (P12a): Server › Branding.
    &crate::ops::brand::BRAND_NAME,
    &crate::ops::brand::BRAND_ACCENT,
    &crate::ops::brand::BRAND_LOGO,
];

fn as_is(v: &str) -> Result<String> {
    Ok(v.to_string())
}

/// The setting named `name`, if this build has one.
pub fn find(name: &str) -> Option<&'static Setting> {
    LIST.iter().copied().find(|s| s.name == name)
}

/// Why a settings row no setting of this build names is told of.
pub const UNKNOWN: &str = "unknown_setting";

/// The settings rows stored that are going away, or that no setting of
/// this build names (another build's): each one's name and why, the
/// setting's [`Setting::deprecated`] or [`UNKNOWN`], by name. What
/// doctor warns of, and the metric of deprecated settings counts.
pub fn deprecated(db: &Db) -> Result<Vec<(String, &'static str)>> {
    let names: Vec<String> = db.read(|c| {
        let mut st = c.prepare("SELECT name FROM settings ORDER BY name")?;
        st.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()
    })?;
    Ok(names
        .into_iter()
        .filter_map(|n| match find(&n) {
            Some(s) => s.deprecated.map(|why| (n, why)),
            None => Some((n, UNKNOWN)),
        })
        .collect())
}

/// The settings the API shows and sets.
pub fn api() -> impl Iterator<Item = &'static Setting> {
    LIST.iter().copied().filter(|s| s.api)
}

/// The names of [`api`], as serde names the fields there are.
fn api_names() -> &'static [&'static str] {
    static NAMES: LazyLock<Vec<&'static str>> = LazyLock::new(|| api().map(|s| s.name).collect());
    &NAMES
}

/// A value of a setting as the API takes it.
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Count(i64),
    Flag(bool),
    Text(String),
    Items(Vec<String>),
}

impl Setting {
    /// The text stored for it, as it is.
    fn stored(&self, db: &Db) -> Option<String> {
        crate::auth::keys::get_setting(db, self.name).ok().flatten()
    }

    /// A count's value: as stored when this build reads it so, else its
    /// default (0 for a setting of another kind).
    pub fn count(&self, db: &Db) -> i64 {
        self.count_of(self.stored(db))
    }

    /// [`Setting::count`] as read in `c` (a transaction's, say).
    pub fn count_read_in(&self, c: &rusqlite::Connection) -> i64 {
        use rusqlite::OptionalExtension;
        let stored = c
            .query_row(
                "SELECT value FROM settings WHERE name = ?1",
                [self.name],
                |r| r.get(0),
            )
            .optional();
        self.count_of(stored.ok().flatten())
    }

    /// A count's value, `stored` as it is.
    /// Lane d (P10b): the count a value as [`Setting::input`] gives it
    /// stands for (none: the default).
    pub fn count_given(&self, v: Option<&str>) -> i64 {
        self.count_of(v.map(String::from))
    }

    fn count_of(&self, stored: Option<String>) -> i64 {
        match self.kind {
            Kind::Count { default, max, .. } => stored
                .and_then(|v| v.parse().ok())
                .filter(|n| (0..=max).contains(n))
                .unwrap_or(default),
            _ => 0,
        }
    }

    /// A flag's value: whether it is on.
    pub fn flag(&self, db: &Db) -> bool {
        self.stored(db).is_some_and(|v| v == "1")
    }

    /// A text's value as stored, None when not set or empty.
    pub fn text(&self, db: &Db) -> Option<String> {
        self.stored(db).filter(|v| !v.is_empty())
    }

    fn count_in(&self, n: i64) -> Result<String> {
        match self.kind {
            Kind::Count { max, zero, .. } if !(0..=max).contains(&n) => Err(Error::Invalid(
                format!("{}: 0 ({zero}) to {max}", self.name),
            )),
            _ => Ok(n.to_string()),
        }
    }

    /// `v` as this build stores it: its normal form, None to clear it.
    pub fn input(&self, v: &Val) -> Result<Option<String>> {
        match (&self.kind, v) {
            (Kind::Count { .. }, Val::Count(n)) => self.count_in(*n).map(Some),
            (Kind::Flag, Val::Flag(on)) => Ok(on.then(|| "1".to_string())),
            (Kind::Text(_), Val::Text(t)) if t.trim().is_empty() => Ok(None),
            (Kind::Text(check), Val::Text(t)) => check(t).map(Some),
            (Kind::Items(check), Val::Items(items)) => {
                let items: Vec<&str> = items.iter().map(String::as_str).collect();
                check(&items)
            }
            _ => Err(Error::Invalid(format!("{}: not a value of it", self.name))),
        }
    }

    /// A value stored (by another build, in a dump) read again as this
    /// build reads it: its normal form, None for none.
    pub fn read(&self, v: &str) -> Result<Option<String>> {
        match self.kind {
            Kind::Count { .. } => {
                let n = v.trim().parse::<i64>().map_err(|_| {
                    Error::Invalid(format!("{}: {v:?} is not a whole number", self.name))
                })?;
                self.count_in(n).map(Some)
            }
            Kind::Flag => Ok((v == "1").then(|| "1".to_string())),
            Kind::Text(_) if v.trim().is_empty() => Ok(None),
            Kind::Text(check) => check(v).map(Some),
            Kind::Items(check) => check(&v.split(',').collect::<Vec<_>>()),
        }
    }

    /// Its value as the API shows it: a value stored that this build
    /// does not read is shown as none, as it is taken.
    pub fn shown(&self, db: &Db) -> Value {
        match self.kind {
            Kind::Count { .. } => json!(self.count(db)),
            Kind::Flag => json!(self.flag(db)),
            Kind::Text(_) => json!(self.stored(db).and_then(|v| self.read(&v).ok().flatten())),
            Kind::Items(_) => json!(self.items_of(self.stored(db))),
        }
    }

    /// Items stored as `stored`, as the API shows them: none when it
    /// does not read.
    fn items_of(&self, stored: Option<String>) -> Vec<String> {
        let v = stored.and_then(|v| self.read(&v).ok().flatten());
        v.as_deref()
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|i| !i.is_empty())
            .map(String::from)
            .collect()
    }

    /// Lane s (P12b): its items as shown ([`Setting::shown`]), read in
    /// `c` (a write transaction's, which a change of them is made in).
    pub fn items_read_in(&self, c: &rusqlite::Connection) -> rusqlite::Result<Vec<String>> {
        use rusqlite::OptionalExtension;
        let stored = c
            .query_row(
                "SELECT value FROM settings WHERE name = ?1",
                [self.name],
                |r| r.get(0),
            )
            .optional()?;
        Ok(self.items_of(stored))
    }

    /// Lane s (P11a): the values a text setting takes, where they are a
    /// few words (none: any its check takes).
    pub fn choices(&self) -> &'static [&'static str] {
        match self.name {
            "public_pages" => &["own", "console"],
            "two_factor" => &["off", "admins", "everyone"],
            // Lane k (P12a).
            "brand_accent" => &crate::ops::brand::ACCENTS,
            _ => &[],
        }
    }

    /// Lane s (P11a): what a client builds its option of it from
    /// (`GET /api/v1/settings/schema`): its name, kind (`count`, `flag`,
    /// `text` or `items`), what it is, its default, a count's most and
    /// what its 0 means, a text's choices, and why it is going away.
    pub fn schema(&self) -> Value {
        let mut v = json!({
            "name": self.name,
            "help": self.about,
            "deprecated": self.deprecated,
        });
        let more = match self.kind {
            Kind::Count { default, max, zero } => {
                json!({"kind": "count", "default": default, "max": max, "zero": zero})
            }
            Kind::Flag => json!({"kind": "flag", "default": false}),
            Kind::Text(_) => json!({"kind": "text", "default": null, "choices": self.choices()}),
            Kind::Items(_) => json!({"kind": "items", "default": []}),
        };
        if let (Some(o), Value::Object(m)) = (v.as_object_mut(), more) {
            o.extend(m);
        }
        v
    }

    /// The audit row's detail of it set to `stored` (None: cleared).
    pub fn detail(&self, stored: Option<&str>) -> String {
        match self.kind {
            Kind::Flag => format!("{}={}", self.name, stored.is_some()),
            _ => format!("{}={}", self.name, stored.unwrap_or("")),
        }
    }
}

/// A change of the server's settings, as the API takes it: settings
/// the API sets, by name, each with a value of its kind (null: left as
/// it is). Read as a struct of them is: a name it does not set, or one
/// given twice, is refused.
#[derive(Default)]
pub struct Change(pub Vec<(&'static Setting, Val)>);

impl std::fmt::Debug for Change {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_map()
            .entries(self.0.iter().map(|(s, v)| (s.name, v)))
            .finish()
    }
}

impl Change {
    /// The change `v` says, as a body would.
    pub fn of(v: Value) -> Result<Change> {
        serde_json::from_value(v).map_err(|e| Error::Invalid(e.to_string()))
    }

    /// Whether it sets `s`.
    pub fn sets(&self, s: &Setting) -> bool {
        self.0.iter().any(|(x, _)| x.name == s.name)
    }
}

/// A field's name: one of [`api`].
struct Field(&'static Setting);

impl<'de> Deserialize<'de> for Field {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Field;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a setting's name")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Field, E> {
                api()
                    .find(|s| s.name == v)
                    .map(Field)
                    .ok_or_else(|| E::unknown_field(v, api_names()))
            }
        }
        d.deserialize_identifier(V)
    }
}

impl<'de> Deserialize<'de> for Change {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Change;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("the server's settings")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut m: A,
            ) -> std::result::Result<Change, A::Error> {
                let mut out: Vec<(&'static Setting, Val)> = Vec::new();
                let mut seen: Vec<&'static str> = Vec::new();
                while let Some(Field(s)) = m.next_key()? {
                    if seen.contains(&s.name) {
                        return Err(de::Error::duplicate_field(s.name));
                    }
                    seen.push(s.name);
                    let v = match s.kind {
                        Kind::Count { .. } => m.next_value::<Option<i64>>()?.map(Val::Count),
                        Kind::Flag => m.next_value::<Option<bool>>()?.map(Val::Flag),
                        Kind::Text(_) => m.next_value::<Option<String>>()?.map(Val::Text),
                        Kind::Items(_) => m.next_value::<Option<Vec<String>>>()?.map(Val::Items),
                    };
                    if let Some(v) = v {
                        out.push((s, v));
                    }
                }
                Ok(Change(out))
            }
        }
        d.deserialize_struct("Settings", api_names(), V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One entry per name; a count's description says its default and
    /// its bounds hold it; none is going away yet; the API's names are
    /// those of the list it sets.
    #[test]
    fn settings_list_is_whole() {
        let mut names: Vec<&str> = LIST.iter().map(|s| s.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), LIST.len());
        for s in LIST.iter().copied() {
            assert!(s.about.ends_with('.'), "{}", s.name);
            assert_eq!(s.deprecated, None, "{}", s.name);
            assert!(find(s.name).is_some_and(|f| std::ptr::eq(f, s)));
            if let Kind::Count { default, max, .. } = s.kind {
                assert!((0..=max).contains(&default), "{}", s.name);
                let said = format!("default {default}");
                assert!(s.about.contains(&said), "{}: {}", s.name, s.about);
            }
        }
        assert_eq!(api_names(), api().map(|s| s.name).collect::<Vec<_>>());
        assert!(!DEFAULT_KEY.api && DEFAULT_KEY.dump);
        assert!(find("console_logged_in").is_none());
    }

    /// Where a public repository's address sends a browser: its own
    /// page by default; the console's only where both settings say so.
    #[test]
    fn public_pages_go_to_the_console_only_where_it_is_set() {
        let d = tempfile::tempdir().unwrap();
        let db = Db::open(&d.path().join("pkgpod.db")).unwrap();
        crate::schema::migrate(&db).unwrap();
        let input = |v: &str| PUBLIC_PAGES.input(&Val::Text(v.into()));
        assert_eq!(input(" Console ").unwrap().as_deref(), Some("console"));
        assert_eq!(input("own").unwrap().as_deref(), Some("own"));
        assert_eq!(input("").unwrap(), None);
        assert!(input("https://pkg.example.org").is_err());
        assert_eq!(public_pages_console(&db), None);
        let set = |s: &Setting, v: &str| {
            crate::auth::keys::set_setting(&db, s.name, Some(v)).unwrap();
        };
        set(&PUBLIC_PAGES, "console");
        assert_eq!(public_pages_console(&db), None, "no console_url");
        set(&CONSOLE_URL, "https://pkg.example.org");
        assert_eq!(
            public_pages_console(&db).as_deref(),
            Some("https://pkg.example.org")
        );
        set(&PUBLIC_PAGES, "own");
        assert_eq!(public_pages_console(&db), None);
    }

    /// A row no setting of this build names is told of, by name; the
    /// settings it has are not.
    #[test]
    fn settings_deprecated_names_the_unknown() {
        let d = tempfile::tempdir().unwrap();
        let db = Db::open(&d.path().join("pkgpod.db")).unwrap();
        crate::schema::migrate(&db).unwrap();
        crate::auth::keys::set_setting(&db, JOBS_DAYS.name, Some("5")).unwrap();
        assert_eq!(deprecated(&db).unwrap(), []);
        crate::auth::keys::set_setting(&db, "hello", Some("1")).unwrap();
        assert_eq!(deprecated(&db).unwrap(), [("hello".to_string(), UNKNOWN)]);
    }

    /// The new operations settings, with their defaults: 0 turns each
    /// off.
    #[test]
    fn settings_of_operations_have_their_defaults() {
        let d = tempfile::tempdir().unwrap();
        let db = Db::open(&d.path().join("pkgpod.db")).unwrap();
        crate::schema::migrate(&db).unwrap();
        for (s, want) in [
            (&DISK_WARN_PERCENT, 85),
            (&DISK_REFUSE_PERCENT, 95),
            (&MAX_REQUESTS, 256),
            (&SCRUB_DAYS, 30),
        ] {
            assert!(s.api && s.dump, "{}", s.name);
            assert_eq!(s.count(&db), want, "{}", s.name);
            crate::auth::keys::set_setting(&db, s.name, Some("0")).unwrap();
            assert_eq!(s.count(&db), 0, "{}", s.name);
            // One this build does not read: the default.
            crate::auth::keys::set_setting(&db, s.name, Some("-1")).unwrap();
            assert_eq!(s.count(&db), want, "{}", s.name);
        }
    }

    /// A value from the API, and one stored (a dump's), each read into
    /// what is stored, or refused in the setting's words.
    #[test]
    fn settings_values_are_checked_by_kind() {
        let input = |s: &Setting, v: Val| s.input(&v).map_err(|e| e.to_string());
        assert_eq!(
            input(&JOBS_DAYS, Val::Count(5000)).unwrap_err(),
            "jobs_days: 0 (keep all) to 3650"
        );
        assert_eq!(
            input(&SYNCS_PER_STORAGE, Val::Count(-1)).unwrap_err(),
            "syncs_per_storage: 0 (no limit) to 64"
        );
        assert_eq!(
            input(&DISK_REFUSE_PERCENT, Val::Count(101)).unwrap_err(),
            "disk_refuse_percent: 0 (off) to 100"
        );
        assert_eq!(
            input(&MAX_REQUESTS, Val::Count(0)).unwrap(),
            Some("0".into())
        );
        assert_eq!(
            input(&SCHEDULES_PAUSED, Val::Flag(true)).unwrap(),
            Some("1".into())
        );
        assert_eq!(input(&SCHEDULES_PAUSED, Val::Flag(false)).unwrap(), None);
        assert_eq!(input(&CI_ACTION, Val::Text(" ".into())).unwrap(), None);
        assert!(input(&CI_ACTION, Val::Text("no-ref".into())).is_err());
        // An item is checked as it is: a comma in one is not two.
        let items = Val::Items(vec!["mirror.lan,10.0.0.1/8".into()]);
        assert!(input(&UPSTREAM_ALLOW, items).is_err());
        assert!(input(&JOBS_DAYS, Val::Text("5".into())).is_err());

        let read = |s: &Setting, v: &str| s.read(v).map_err(|e| e.to_string());
        assert_eq!(read(&AUDIT_DAYS, "400").unwrap(), Some("400".into()));
        assert_eq!(
            read(&AUDIT_DAYS, "forever").unwrap_err(),
            "audit_days: \"forever\" is not a whole number"
        );
        assert!(read(&AUDIT_DAYS, "4000").is_err());
        assert_eq!(read(&SCHEDULES_PAUSED, "1").unwrap(), Some("1".into()));
        assert_eq!(read(&SCHEDULES_PAUSED, "").unwrap(), None);
        assert_eq!(read(&DEFAULT_KEY, "main").unwrap(), Some("main".into()));
        assert_eq!(
            read(&TRUSTED_PROXIES, " 192.0.2.7/32,, ::ffff:192.0.2.8 ").unwrap(),
            Some("192.0.2.7, 192.0.2.8".into())
        );
    }

    /// A body's names are the API's settings, each once and of its
    /// kind; null leaves one as it is.
    #[test]
    fn settings_change_is_read_as_a_struct() {
        let of = |v: Value| Change::of(v).map_err(|e| e.to_string());
        let c = of(json!({"jobs_days": 5, "upstream_allow": ["mirror.lan"], "console_url": null}))
            .unwrap();
        let got: Vec<(&str, &Val)> = c.0.iter().map(|(s, v)| (s.name, v)).collect();
        assert_eq!(
            got,
            [
                ("jobs_days", &Val::Count(5)),
                ("upstream_allow", &Val::Items(vec!["mirror.lan".into()]))
            ]
        );
        assert!(c.sets(&JOBS_DAYS) && !c.sets(&CONSOLE_URL));
        let e = of(json!({"default_key": "main"})).unwrap_err();
        assert!(
            e.starts_with("unknown field `default_key`, expected one of `downloads_days`"),
            "{e}"
        );
        let e = of(json!({"jobs_days": "5"})).unwrap_err();
        assert!(e.starts_with("invalid type: string \"5\""), "{e}");
        assert!(of(json!([])).is_err());
    }

    /// Lane s (P11a): each setting the API sets is described, of its
    /// kind; a text's choices are each taken by its check, and only
    /// they.
    #[test]
    fn settings_schema_says_each_kind_and_choice() {
        let all: Vec<Value> = api().map(Setting::schema).collect();
        assert_eq!(all.len(), api().count());
        for (s, v) in api().zip(&all) {
            assert_eq!(v["name"], s.name);
            assert_eq!(v["help"], s.about);
            let kind = v["kind"].as_str().unwrap();
            assert!(["count", "flag", "text", "items"].contains(&kind), "{v}");
            for c in s.choices() {
                assert_eq!(s.read(c).unwrap().as_deref(), Some(*c), "{}", s.name);
            }
            if !s.choices().is_empty() {
                assert!(s.read("something-else").is_err(), "{}", s.name);
            }
        }
        let audit = &all[api().position(|s| s.name == "audit_days").unwrap()];
        assert_eq!(
            (&audit["kind"], &audit["max"]),
            (&json!("count"), &json!(3650))
        );
        let two = &all[api().position(|s| s.name == "two_factor").unwrap()];
        assert_eq!(two["choices"], json!(["off", "admins", "everyone"]));
    }
}
