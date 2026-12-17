// SPDX-License-Identifier: AGPL-3.0-only
//! Pace application payloads. All streams sharing a rule queue on the
//! same clock. Independent rules never hold each other's locks.
use super::{App, auth, m};
use axum::{
    body::{Body, Bytes},
    extract::{MatchedPath, Request, State},
    http::{Method, header},
    middleware::Next,
    response::Response,
};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    future::Future,
    io::Read,
    path::Path,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::Mutex,
    time::{Instant, sleep_until},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(default)]
    rule: Vec<Spec>,
    adaptive: Option<bool>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    name: String,
    kind: String,
    bytes_per_second: u64,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    team: Option<String>,
    #[serde(default)]
    start: Option<String>,
    #[serde(default)]
    end: Option<String>,
    #[serde(default)]
    days: Vec<u8>,
    #[serde(default)]
    offset_minutes: i32,
}

pub(super) fn minute(value: &str) -> Option<i64> {
    let (hour, min) = value.split_once(':')?;
    if hour.len() != 2
        || min.len() != 2
        || !hour.bytes().chain(min.bytes()).all(|x| x.is_ascii_digit())
    {
        return None;
    }
    let h = hour.parse::<u8>().ok()?;
    let m = min.parse::<u8>().ok()?;
    (h < 24 && m < 60).then_some(60 * i64::from(h) + i64::from(m))
}

struct Rule {
    spec: Spec,
    from: i64,
    until: i64,
    clock: Mutex<Instant>,
    bytes: AtomicU64,
    delay: AtomicU64,
}

impl Rule {
    fn new(spec: Spec) -> Result<Self, String> {
        let invalid = || format!("Invalid bandwidth rule {}", spec.name);
        if !m::valid_repo(&spec.name)
            || !matches!(
                spec.kind.as_str(),
                "all" | "download" | "upload" | "mirror" | "proxy" | "copy"
            )
            || (spec.kind == "copy"
                && (spec.repo.is_some() || spec.team.is_some() || spec.user.is_some()))
            || !(1..=1 << 40).contains(&spec.bytes_per_second)
            || !(-840..=840).contains(&spec.offset_minutes)
            || !spec.days.iter().all(|d| (1..=7).contains(d))
            || [&spec.repo, &spec.team, &spec.user]
                .into_iter()
                .flatten()
                .any(|name| !m::valid_repo(name))
        {
            return Err(invalid());
        }
        let (from, until) = match (&spec.start, &spec.end) {
            (None, None) => (0, 1440),
            (Some(a), Some(b)) => (
                minute(a).ok_or_else(invalid)?,
                minute(b).ok_or_else(invalid)?,
            ),
            _ => return Err(invalid()),
        };
        if from == until {
            return Err(invalid());
        }
        Ok(Self {
            spec,
            from,
            until,
            clock: Mutex::new(Instant::now()),
            bytes: AtomicU64::new(0),
            delay: AtomicU64::new(0),
        })
    }

    fn active(&self, seconds: i64) -> bool {
        let local = seconds.div_euclid(60) + i64::from(self.spec.offset_minutes);
        let at = local.rem_euclid(1440);
        let mut day = local.div_euclid(1440);
        if self.from < self.until {
            if !(self.from..self.until).contains(&at) {
                return false;
            }
        } else if at < self.until {
            // After midnight the window belongs to its starting day.
            day -= 1;
        } else if at < self.from {
            return false;
        }
        let weekday = (day + 3).rem_euclid(7) as u8 + 1;
        self.spec.days.is_empty() || self.spec.days.contains(&weekday)
    }

    async fn charge(&self, start: Instant, size: usize) {
        let mut clock = self.clock.lock().await;
        let wait = Duration::from_nanos(
            (size as u64 * 1_000_000_000).div_ceil(self.spec.bytes_per_second),
        );
        let end = (*clock).max(start) + wait;
        let now = Instant::now();
        if end > now {
            sleep_until(end).await;
            self.delay
                .fetch_add((end - now).as_micros() as u64, Ordering::Relaxed);
        }
        *clock = end.max(now);
        self.bytes.fetch_add(size as u64, Ordering::Relaxed);
    }
}

#[derive(Clone, Default)]
pub(crate) struct Policy {
    rules: Arc<Vec<Rule>>,
    pub(crate) load: Arc<crate::load::Load>,
}

#[derive(Serialize)]
pub(super) struct Status {
    #[serde(flatten)]
    rule: Spec,
    active: bool,
    bytes: u64,
    wait_ms: u64,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

impl Policy {
    pub(crate) fn load(path: Option<&Path>) -> Result<Self, String> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let mut text = String::new();
        std::fs::File::open(path)
            .and_then(|f| f.take(262145).read_to_string(&mut text))
            .map_err(|e| format!("Cannot read bandwidth settings {}: {e}", path.display()))?;
        if text.len() > 262144 {
            return Err("Bandwidth settings exceed 256 KiB".into());
        }
        Self::parse(&text)
    }
    fn parse(text: &str) -> Result<Self, String> {
        let input: Settings = toml::from_str(text)
            .map_err(|_| "Invalid bandwidth TOML. Expected [[rule]] entries")?;
        let mut names = HashSet::new();
        if (input.rule.is_empty() && input.adaptive.is_none())
            || input.rule.len() > 128
            || !input.rule.iter().all(|r| names.insert(&r.name))
        {
            return Err("Expected 1 to 128 uniquely named bandwidth rules".into());
        }
        let mut rules = input
            .rule
            .into_iter()
            .map(Rule::new)
            .collect::<Result<Vec<_>, _>>()?;
        rules.sort_by_key(|r| r.spec.bytes_per_second);
        Ok(Self {
            rules: Arc::new(rules),
            load: Arc::new(crate::load::Load::with_adaptive(
                input.adaptive.unwrap_or(true),
            )),
        })
    }
    pub(super) fn enabled(&self) -> bool {
        !self.rules.is_empty()
    }
    pub(super) fn snapshot(&self) -> Vec<Status> {
        let time = now();
        self.rules
            .iter()
            .filter(|r| r.spec.kind != "copy")
            .map(|r| Status {
                rule: r.spec.clone(),
                active: r.active(time),
                bytes: r.bytes.load(Ordering::Relaxed),
                wait_ms: r.delay.load(Ordering::Relaxed) / 1000,
            })
            .collect()
    }
}

/// Placement operations have their own time windows and are serialized
/// by the catalog maintenance lock. Network rules do not charge disk I/O.
pub fn copy_pacing(path: Option<&Path>) -> std::io::Result<impl Fn(usize) -> usize + use<>> {
    let policy = Policy::load(path).map_err(std::io::Error::other)?;
    Ok(move |available: usize| {
        let time = now();
        let Some(rule) = policy
            .rules
            .iter()
            .find(|r| r.spec.kind == "copy" && r.active(time))
        else {
            return available;
        };
        let rate = rule.spec.bytes_per_second;
        let n = available.min((rate / 20).clamp(1, 65536) as usize);
        std::thread::sleep(Duration::from_nanos(
            (n as u64 * 1_000_000_000).div_ceil(rate),
        ));
        n
    })
}

#[derive(Clone, Default)]
struct Context {
    policy: Policy,
    user: String,
    teams: Vec<String>,
    repo: Arc<OnceLock<String>>,
    mirror: bool,
}

tokio::task_local! {static TRANSFER: Context;}

pub(super) fn repository(name: String) {
    let _ = TRANSFER.try_with(|ctx| ctx.repo.set(name));
}

pub(super) async fn mirror<T>(policy: &Policy, repo: &str, f: impl Future<Output = T>) -> T {
    let mut context = TRANSFER.try_with(Clone::clone).unwrap_or_default();
    context.policy = policy.clone();
    context.repo = Arc::new(OnceLock::from(repo.to_owned()));
    context.mirror = true;
    TRANSFER.scope(context, f).await
}

impl Context {
    fn rules<'a>(&'a self, kind: &'a str, time: i64) -> impl Iterator<Item = &'a Rule> {
        self.policy.rules.iter().filter(move |rule| {
            let spec = &rule.spec;
            (spec.kind == "all" || spec.kind == kind)
                && spec
                    .repo
                    .as_ref()
                    .is_none_or(|name| Some(name) == self.repo.get())
                && spec.user.as_ref().is_none_or(|name| *name == self.user)
                && spec
                    .team
                    .as_ref()
                    .is_none_or(|team| self.teams.contains(team))
                && rule.active(time)
        })
    }

    async fn pace(&self, kind: &str, available: usize) -> usize {
        let time = now();
        let mut rules = self.rules(kind, time).peekable();
        let upstream = matches!(kind, "mirror" | "proxy");
        let quantum = match rules.peek() {
            Some(first) => (first.spec.bytes_per_second / 20).clamp(1, 65536) as usize,
            None if upstream => 65536,
            None => return available,
        };
        let size = available.min(quantum);
        let start = Instant::now();
        // All caps account for the same interval, including any wait on a
        // slower configured rule.
        let deadline = if upstream {
            self.policy
                .load
                .deadline(self.mirror, size, start.into_std())
        } else {
            None
        };
        for rule in rules {
            rule.charge(start, size).await
        }
        if let Some(end) = deadline
            && end > std::time::Instant::now()
        {
            sleep_until(end.into()).await;
        }
        size
    }

    fn wrap(&self, transfer: crate::load::Transfer, kind: &'static str, body: Body) -> Body {
        let state = (
            body.into_data_stream(),
            Bytes::new(),
            self.clone(),
            transfer,
        );
        Body::from_stream(stream::try_unfold(
            state,
            move |(mut stream, mut bytes, ctx, transfer)| async move {
                while bytes.is_empty() {
                    let Some(data) = stream.next().await else {
                        return Ok::<_, axum::Error>(None);
                    };
                    bytes = data?;
                }
                let n = ctx.pace(kind, bytes.len()).await;
                transfer.count(n);
                Ok(Some((bytes.split_to(n), (stream, bytes, ctx, transfer))))
            },
        ))
    }
}

pub(super) async fn receive(mut bytes: usize) {
    let Ok(ctx) = TRANSFER.try_with(Clone::clone) else {
        return;
    };
    let kind = if ctx.mirror { "mirror" } else { "proxy" };
    while bytes > 0 {
        bytes -= ctx.pace(kind, bytes).await;
    }
}

pub(super) async fn received(chunk: Bytes) -> Result<Bytes, reqwest::Error> {
    receive(chunk.len()).await;
    Ok(chunk)
}

fn route(req: &Request) -> (Option<String>, bool, bool) {
    let uri = req
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or_else(|| req.uri(), |v| &v.0);
    let path = uri.path();
    let method = req.method();
    let api = path.strip_prefix("/api/v1/");
    let (repo, upload, download) = if let Some(resource) = api {
        if resource == "blobs" {
            let query = req.uri().query().unwrap_or_default();
            let repo = reqwest::Url::parse(&format!("http://localhost/?{query}"))
                .ok()
                .and_then(|url| {
                    url.query_pairs()
                        .find(|(k, _)| k == "repo")
                        .map(|(_, v)| v.into_owned())
                });
            return (repo, method == Method::PUT, false);
        }
        let mut parts = resource.split('/');
        let family = parts.next().unwrap_or_default();
        let name = parts.next();
        let operation = parts.next().unwrap_or_default();
        (
            name,
            (*method == Method::PUT && operation == "uploads")
                || (family == "groups" && operation == "upload"),
            matches!(operation, "download" | "download-tar" | "file-preview"),
        )
    } else if let Some(rest) = path
        .strip_prefix("/dav/")
        .or_else(|| path.strip_prefix("/v2/"))
        .or_else(|| path.strip_prefix("/_packages/"))
    {
        (
            rest.split('/').next(),
            matches!(*method, Method::POST | Method::PUT | Method::PATCH),
            *method == Method::GET,
        )
    } else {
        let public = req
            .extensions()
            .get::<MatchedPath>()
            .is_some_and(|p| matches!(p.as_str(), "/{*path}" | "/s/{secret}"));
        (None, false, public && method == Method::GET)
    };
    (
        repo.and_then(|v| {
            percent_encoding::percent_decode_str(v)
                .decode_utf8()
                .ok()
                .map(|v| v.into_owned())
        }),
        upload,
        download,
    )
}

pub(super) async fn govern(State(app): State<App>, mut req: Request, next: Next) -> Response {
    let policy = &app.remote.traffic;
    let request = app.remote.load.request();
    let (repo, upload, download) = route(&req);
    let ctx = Context {
        policy: policy.clone(),
        ..Context::default()
    };
    if let Some(repo) = repo {
        let _ = ctx.repo.set(repo);
    }
    let mut actor = auth::incoming_actor(&app, &req).ok();
    let mut result_log = None;
    if let Some(m::Actor::Delegated(digest)) = actor {
        let op = req
            .extensions()
            .get::<axum::extract::MatchedPath>()
            .and_then(|route| super::delegation::operation(req.method().as_str(), route.as_str()))
            .map(|(channel, action)| format!("{channel} {action}"))
            .unwrap_or_else(|| "unavailable".into());
        let db = app.database.clone();
        let key = digest.clone();
        let record = move |status| {
            tokio::task::spawn_blocking(move || db.record_response(&key, &op, status))
        };
        use axum::response::IntoResponse;
        actor = match super::delegation::authorize(&app, &mut req, digest).await {
            Ok(a) => {
                result_log = Some(record);
                Some(a)
            }
            Err(e) => {
                if e.0 == axum::http::StatusCode::FORBIDDEN {
                    let _ = record(e.0.as_u16()).await;
                }
                return e.into_response();
            }
        };
    }
    if actor.is_none()
        && let Some(raw) = auth::credential(req.headers())
    {
        actor = Some(m::Actor::Session(auth::digest(raw)));
    }
    let mut ctx = ctx;
    if let Some(actor) = actor
        && policy
            .rules
            .iter()
            .any(|r| r.spec.user.is_some() || r.spec.team.is_some())
    {
        let db = app.database.scoped(actor);
        match tokio::task::spawn_blocking(move || db.transfer_identity()).await {
            Ok(Ok((name, teams))) => {
                ctx.user = name;
                ctx.teams = teams;
            }
            Ok(Err(m::Error::Unauthenticated)) => (),
            _ => return Response::builder().status(500).body(Body::empty()).unwrap(),
        }
    }
    if upload {
        let body = std::mem::take(req.body_mut());
        *req.body_mut() = ctx.wrap(app.remote.load.transfer(), "upload", body);
    }
    let mut response = TRANSFER.scope(ctx.clone(), next.run(req)).await;
    if let Some(record) = result_log {
        let _ = record(response.status().as_u16()).await;
    }
    // Upload handlers wait for the entire incoming stream. Do not count
    // time spent waiting on a slow sender as handler latency.
    if !upload {
        request.headers();
    }
    if download && response.status().is_success() {
        use axum::body::HttpBody;
        let body = std::mem::take(response.body_mut());
        if let Some(len) = body.size_hint().exact() {
            response
                .headers_mut()
                .entry(header::CONTENT_LENGTH)
                .or_insert(len.into());
        }
        *response.body_mut() = ctx.wrap(app.remote.load.transfer(), "download", body);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    const BASE: &str = "[[rule]]\nname='business'\nkind='mirror'\nbytes_per_second=1024\n";

    #[test]
    fn overnight_belongs_to_starting_day() {
        let policy = Policy::parse(&format!(
            "{BASE}start='22:00'\nend='06:00'\ndays=[4]\noffset_minutes=540"
        ))
        .unwrap();
        let rule = &policy.rules[0];
        assert!(!rule.active(13 * 3600 - 1));
        assert!(rule.active(13 * 3600));
        assert!(rule.active(21 * 3600 - 1));
        assert!(!rule.active(21 * 3600));
        assert!(!rule.active(37 * 3600));
        assert!(rule.active((7 * 24 + 13) * 3600));
    }

    #[test]
    fn invalid_policy_is_rejected() {
        for bad in [
            "start='23:00'",
            "start='25:01'\nend='11:59'",
            "days=[0,1]",
            "offset_minutes=1000",
            "unknown=123",
            BASE,
        ] {
            assert!(Policy::parse(&format!("{BASE}{bad}")).is_err())
        }
        assert!(Policy::parse(&BASE.replace("=1024", "=0")).is_err());
    }

    #[test]
    fn adaptive_defaults_and_opt_out() {
        let policy = Policy::default();
        assert_eq!(policy.load.status().mirror_bps, 64 << 20);
        let fixed = Policy::parse("adaptive=false").unwrap();
        let _download = fixed.load.transfer();
        assert_eq!(fixed.load.status().mirror_bps, 0);
        assert_eq!(fixed.load.status().proxy_bps, 0);
        assert_eq!(fixed.load.status().limit, 4);
    }

    #[test]
    fn apply_all_intersecting_limits() {
        let policy=Policy::parse(&format!("{BASE}repo='one'\nteam='ops'\nuser='alice'\n[[rule]]\nname='global'\nkind='all'\nbytes_per_second=3000")).unwrap();
        let mut ctx = Context {
            policy,
            user: "alice".into(),
            teams: vec!["ops".into()],
            repo: Arc::new(OnceLock::from("one".to_owned())),
            ..Context::default()
        };
        assert_eq!(ctx.rules("mirror", 0).count(), 2);
        assert_eq!(ctx.rules("proxy", 0).count(), 1);
        ctx.teams.clear();
        assert_eq!(ctx.rules("mirror", 0).count(), 1);
    }
}
