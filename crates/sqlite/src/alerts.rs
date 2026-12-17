// SPDX-License-Identifier: AGPL-3.0-only
//! Durable observations are inserted by the publishing transaction. Another
//! transaction advances the state machine and writes its receipts and outbox.
use crate::{Database, Head, access, storage};
use pkgpod_model::{
    AlertControl, AlertNotice, AlertReport, AlertRule, AlertStatus, AlertTrial, Alerts, Error,
    Result, valid_repo,
};
use rusqlite::{Connection, OptionalExtension, params};

fn bad(s: &str) -> Error {
    Error::Invalid(s.into())
}

fn now(db: &Connection) -> Result<i64> {
    db.query_row("SELECT unixepoch()", [], |r| r.get(0))
        .map_err(storage)
}

fn pulse(event: &str) -> bool {
    matches!(
        event,
        "repository.version" | "channel.changed" | "file.submitted" | "gate.passed"
    )
}

fn initial(db: &Connection, rule: &AlertRule) -> Result<AlertStatus> {
    if !valid_repo(&rule.id)
        || !valid_repo(&rule.target)
        || rule.revision >= i64::MAX as u64
        || rule.threshold > i64::MAX as u64
        || rule.threshold == 0
        || rule.recover >= rule.threshold
        || rule.delay > 604800
        || rule.repeat > 2592000
        || !matches!(rule.action.as_str(), "inbox" | "review" | "webhook")
        || !matches!(rule.severity.as_str(), "info" | "warning" | "critical")
        || (rule.severity == "critical" && rule.delay != 0)
        || (pulse(&rule.event) && (rule.delay + rule.repeat + rule.recover != 0))
        || (rule.event == "sync.failed" && rule.recover != 0)
        || rule.owner.len() > 128
        || rule.owner.chars().any(char::is_control)
    {
        return Err(bad(
            "Check rule ID, action, owner, severity and thresholds. Event-only rules must have zero delay, repeat and recovery. Critical rules fire immediately.",
        ));
    }
    let target_id = match rule.event.as_str() {
        "gate.passed" => {
            if !db
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM gate_policies WHERE channel=?1)",
                    [&rule.target],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(storage)?
            {
                return Err(bad("Choose a channel with a configured check policy"));
            }
            0
        }
        "channel.changed" => {
            crate::releases::channel(db, &rule.target, None)?;
            0
        }
        "file.submitted" | "repository.version" | "repository.bytes" | "sync.failed"
        | "sync.overdue" => {
            let head = Head::lookup(db, &rule.target)?;
            if rule.event.starts_with("sync.") {
                crate::sources::load(db, head.id)?;
            }
            head.id as u64
        }
        _ => return Err(bad("Unsupported event")),
    };
    Ok(AlertStatus {
        rule: rule.clone(),
        target_id,
        state: if rule.enabled { "watching" } else { "disabled" }.into(),
        metric: 0,
        incident: 0,
        count: 0,
        first: 0,
        last: 0,
        sent: 0,
        muted_until: 0,
        reason: String::new(),
        note: String::new(),
        owner: rule.owner.clone(),
        signal: 0,
        reference: String::new(),
    })
}

// A timer tick has no signal and must never increment the occurrence count.
// Recovery requires a real sample, not acknowledgement or expiry of a mute.
fn step(s: &mut AlertStatus, sample: Option<(u64, u64, String)>, at: i64) -> Option<&'static str> {
    if !s.rule.enabled {
        return None;
    }
    let r = &s.rule;
    if let Some((seq, value, reference)) = sample {
        s.signal = seq;
        s.reference = reference;
        s.metric = if r.event == "sync.failed" && value > 0 {
            s.metric.saturating_add(1)
        } else {
            value
        };
        if pulse(&r.event) {
            if value < r.threshold {
                return None;
            }
            s.incident += 1;
            s.first = at;
            s.last = at;
            s.count = 1;
            s.state = "completed".into();
            if at < s.muted_until {
                return None;
            }
            s.sent = at;
            return Some("matched");
        }
        if s.metric <= r.recover {
            let was_open = matches!(s.state.as_str(), "open" | "acknowledged");
            if was_open || s.state == "pending" {
                s.state = if was_open { "resolved" } else { "watching" }.into();
                s.last = at;
                return was_open.then_some("resolved");
            }
            return None;
        }
        if s.metric >= r.threshold {
            if matches!(s.state.as_str(), "watching" | "resolved") {
                s.first = at;
                s.incident += 1;
                s.count = 0;
                s.sent = 0;
                s.note.clear();
                s.state = "pending".into();
            }
            s.last = at;
            s.count += 1;
        } else if s.state == "pending" {
            s.state = "watching".into();
            return None;
        }
    }
    if s.state == "pending" && at - s.first >= r.delay as i64 {
        s.state = "open".into();
    }
    if s.state != "open" || at < s.muted_until {
        return None;
    }
    let action = if s.sent == 0 {
        "opened"
    } else if r.repeat > 0 && at - s.sent >= r.repeat as i64 {
        "reminder"
    } else {
        return None;
    };
    s.sent = at;
    Some(action)
}

fn load(db: &Connection, id: &str) -> Result<AlertStatus> {
    let json: String = db
        .query_row(
            "SELECT snapshot FROM alert_rules WHERE id=?1 ORDER BY revision DESC LIMIT 1",
            [id],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)?;
    serde_json::from_str(&json).map_err(storage)
}

fn store(db: &Connection, s: &AlertStatus) -> Result<()> {
    db.execute(
        "UPDATE alert_rules SET snapshot=?3 WHERE id=?1 AND revision=?2",
        params![
            s.rule.id,
            s.rule.revision,
            serde_json::to_string(s).map_err(storage)?
        ],
    )
    .map_err(storage)?;
    Ok(())
}

fn report(db: &Connection) -> Result<AlertReport> {
    let ids = db
        .prepare("SELECT DISTINCT id FROM alert_rules ORDER BY id")
        .map_err(storage)?
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(storage)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(storage)?;
    let rules = ids
        .into_iter()
        .map(|id| load(db, &id))
        .collect::<Result<_>>()?;
    let history = notices(
        db,
        "SELECT seq,created,actor,action,delivery_id,snapshot
         FROM alert_history ORDER BY seq DESC LIMIT 100",
    )?;
    let reviews = notices(
        db,
        "SELECT seq,created,actor,action,delivery_id,snapshot
         FROM alert_history JOIN alert_reviews ON notice=seq ORDER BY seq LIMIT 100",
    )?;
    Ok(AlertReport {
        rules,
        history,
        reviews,
    })
}

fn notices(db: &Connection, sql: &str) -> Result<Vec<AlertNotice>> {
    let mut query = db.prepare(sql).map_err(storage)?;
    let mut rows = query.query([]).map_err(storage)?;
    let mut history = Vec::new();
    while let Some(row) = rows.next().map_err(storage)? {
        history.push(AlertNotice {
            seq: row.get(0).map_err(storage)?,
            created_at: row.get(1).map_err(storage)?,
            actor: row.get(2).map_err(storage)?,
            action: row.get(3).map_err(storage)?,
            delivery_id: row.get(4).map_err(storage)?,
            status: serde_json::from_str(&row.get::<_, String>(5).map_err(storage)?)
                .map_err(storage)?,
        });
    }
    Ok(history)
}

fn record(
    db: &Connection,
    at: i64,
    actor: &str,
    action: &str,
    s: &AlertStatus,
    notify: bool,
) -> Result<()> {
    let mut delivery = String::new();
    if notify && s.rule.action == "webhook" && at >= s.muted_until && s.sent > 0 {
        // Pin the destination digest captured when this revision was enabled.
        // A replacement subscription must never receive a queued observation.
        delivery = db.query_row(
            "INSERT INTO webhook_deliveries(target,payload)
             SELECT destination,json_object('event','alert.changed','delivery_id',lower(hex(randomblob(16))),
             'created_at',?3,'rule',id,'revision',revision,'target',target,'target_id',target_id,
             'signal',?4,'incident',?5,'severity',?6,'action',?7,'metric',?8)
             FROM alert_rules WHERE id=?1 AND revision=?2 RETURNING delivery_id",
            params![s.rule.id,s.rule.revision,at,s.signal,s.incident,s.rule.severity,action,s.metric],
            |r|r.get(0)).map_err(storage)?;
    }
    db.execute(
        "INSERT INTO alert_history(created,actor,action,delivery_id,snapshot)
                VALUES(?1,?2,?3,?4,?5)",
        params![
            at,
            actor,
            action,
            delivery,
            serde_json::to_string(s).map_err(storage)?
        ],
    )
    .map_err(storage)?;
    if notify && s.rule.action == "review" && matches!(action, "opened" | "matched") {
        db.execute(
            "INSERT INTO alert_reviews(rule,revision,incident,notice) VALUES(?1,?2,?3,?4)",
            params![
                s.rule.id,
                s.rule.revision,
                s.incident,
                db.last_insert_rowid()
            ],
        )
        .map_err(storage)?;
    }
    Ok(())
}

fn process(db: &Connection) -> Result<()> {
    let at = now(db)?;
    let ids = db
        .prepare("SELECT id FROM alert_rules WHERE active ORDER BY id")
        .map_err(storage)?
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(storage)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(storage)?;
    for id in ids {
        let mut s = load(db, &id)?;
        let old = s.clone();
        if s.rule.event == "sync.overdue" {
            let checked: i64 = db
                .query_row(
                    "SELECT checked_at FROM sources WHERE repo=?1",
                    [s.target_id],
                    |r| r.get(0),
                )
                .map_err(storage)?;
            let age = at.saturating_sub(checked).max(0) as u64;
            if (age >= s.rule.threshold && s.metric < s.rule.threshold)
                || (age <= s.rule.recover && s.metric > s.rule.recover)
            {
                db.execute(
                    "INSERT INTO alert_signals(rule,revision,value,reference)
                     SELECT ?1,?2,?3,?4 WHERE NOT EXISTS (
                         SELECT 1 FROM alert_signals WHERE rule=?1 AND revision=?2 AND NOT consumed
                     )",
                    params![id, s.rule.revision, age, format!("sync/{checked}")],
                )
                .map_err(storage)?;
            }
        }
        let events = db
            .prepare(
                "SELECT seq,observed,value,reference FROM alert_signals
            WHERE rule=?1 AND revision=?2 AND NOT consumed ORDER BY seq LIMIT 101",
            )
            .map_err(storage)?
            .query_map(params![id, s.rule.revision], |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, u64>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(storage)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(storage)?;
        for (seq, observed, value, reference) in events.iter().take(100) {
            if let Some(action) = step(&mut s, Some((*seq, *value, reference.clone())), *observed) {
                record(db, *observed, "scheduler", action, &s, true)?;
            }
            db.execute("UPDATE alert_signals SET consumed=1 WHERE seq=?1", [seq])
                .map_err(storage)?;
        }
        if events.len() <= 100
            && let Some(action) = step(&mut s, None, at)
        {
            record(db, at, "scheduler", action, &s, true)?;
        }
        if s != old {
            store(db, &s)?;
        }
    }
    Ok(())
}

impl Database {
    pub fn alert_tick(&self) -> Result<()> {
        if self.read(|db| {
            db.query_row(
                "SELECT EXISTS(SELECT 1 FROM alert_rules WHERE active)",
                [],
                |r| r.get::<_, bool>(0),
            )
            .map_err(storage)
        })? {
            self.write(process)?;
        }
        Ok(())
    }
}

fn save_rule(
    db: &Connection,
    actor: &pkgpod_model::Actor,
    input: &AlertRule,
) -> Result<AlertStatus> {
    access::require_admin(db, actor)?;
    let actor = access::identify(db, actor)?;
    let current = match load(db, &input.id) {
        Ok(saved) => saved.rule.revision,
        Err(Error::NotFound) => 0,
        Err(e) => return Err(e),
    };
    if current != input.revision {
        return Err(Error::Conflict(current));
    }
    let mut status = initial(db, input)?;
    status.rule.revision += 1;
    let destination: Option<Vec<u8>> = if input.enabled && input.action == "webhook" {
        Some(
            db.query_row("SELECT target FROM webhook_subscription", [], |r| r.get(0))
                .optional()
                .map_err(storage)?
                .ok_or_else(|| bad("Configure the server webhook before enabling this action"))?,
        )
    } else {
        None
    };
    db.execute(
        "UPDATE alert_rules SET active=0 WHERE id=?1 AND active",
        [&input.id],
    )
    .map_err(storage)?;
    db.execute(
        "INSERT INTO alert_rules(id,revision,active,event,target,target_id,destination,snapshot)
                        VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            input.id,
            status.rule.revision,
            input.enabled,
            input.event,
            input.target,
            status.target_id,
            destination,
            serde_json::to_string(&status).map_err(storage)?
        ],
    )
    .map_err(storage)?;
    if input.enabled && input.event == "repository.bytes" {
        db.execute("INSERT INTO alert_signals(rule,revision,value,reference)
                    SELECT ?1,?2,coalesce(sum(size),0),'initial' FROM working_entries WHERE repo=?3",
                    params![input.id,status.rule.revision,status.target_id]).map_err(storage)?;
    }
    record(
        db,
        now(db)?,
        &actor,
        if input.enabled { "enabled" } else { "disabled" },
        &status,
        false,
    )?;
    Ok(status)
}

fn simulate(
    db: &Connection,
    actor: &pkgpod_model::Actor,
    input: &AlertTrial,
) -> Result<AlertReport> {
    access::require_admin(db, actor)?;
    if !(1..=100).contains(&input.samples.len())
        || input.elapsed > 2592000
        || input
            .samples
            .iter()
            .any(|v| *v > i64::MAX as u64 || (input.rule.event == "sync.failed" && *v > 1))
    {
        return Err(bad(
            "Use 1–100 samples and up to 30 days of elapsed seconds. Sync failure samples are 0 or 1.",
        ));
    }
    let mut status = initial(db, &input.rule)?;
    let start = now(db)?;
    let mut history = Vec::new();
    let samples = input
        .samples
        .iter()
        .enumerate()
        .map(|(i, v)| (start, Some((i as u64 + 1, *v, "simulation".to_owned()))))
        .chain(std::iter::once((start + input.elapsed as i64, None)));
    for (at, sample) in samples {
        if let Some(action) = step(&mut status, sample, at) {
            history.push(AlertNotice {
                seq: history.len() as u64 + 1,
                created_at: at,
                actor: "simulation".into(),
                action: action.into(),
                delivery_id: String::new(),
                status: status.clone(),
            });
        }
    }
    let reviews = history
        .iter()
        .filter(|n| {
            n.status.rule.action == "review" && matches!(n.action.as_str(), "matched" | "opened")
        })
        .cloned()
        .collect();
    Ok(AlertReport {
        rules: vec![status],
        history,
        reviews,
    })
}

fn control(
    db: &Connection,
    actor: &pkgpod_model::Actor,
    input: &AlertControl,
) -> Result<AlertStatus> {
    access::require_admin(db, actor)?;
    let actor = access::identify(db, actor)?;
    let at = now(db)?;
    if input.action == "reviewed" {
        if input.note.trim().is_empty()
            || input.note.len() > 1024
            || input.note.chars().any(char::is_control)
        {
            return Err(bad("Record a short single-line review result"));
        }
        let json: String = db
            .query_row(
                "SELECT snapshot FROM alert_reviews JOIN alert_history ON seq=notice
                     WHERE rule=?1 AND revision=?2 AND incident=?3",
                params![input.id, input.revision, input.incident],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?
            .ok_or(Error::NotFound)?;
        let mut reviewed: AlertStatus = serde_json::from_str(&json).map_err(storage)?;
        reviewed.note.clone_from(&input.note);
        db.execute(
            "DELETE FROM alert_reviews WHERE rule=?1 AND revision=?2 AND incident=?3",
            params![input.id, input.revision, input.incident],
        )
        .map_err(storage)?;
        record(db, at, &actor, "reviewed", &reviewed, false)?;
        return Ok(reviewed);
    }
    let mut s = load(db, &input.id)?;
    if s.rule.revision != input.revision || s.incident != input.incident {
        return Err(Error::Conflict(s.rule.revision));
    }
    if !s.rule.enabled
        || input.owner.len() > 128
        || input.note.len() > 1024
        || input
            .owner
            .chars()
            .chain(input.note.chars())
            .any(char::is_control)
    {
        return Err(bad(
            "Select an enabled rule and use a short, single-line owner and note",
        ));
    }
    match input.action.as_str() {
        "ack" if s.state == "open" => s.state = "acknowledged".into(),
        "assign" if !input.owner.trim().is_empty() => s.owner.clone_from(&input.owner),
        "mute"
            if input.until > at && input.until <= at + 2592000 && !input.note.trim().is_empty() =>
        {
            s.reason.clone_from(&input.note);
            s.muted_until = input.until;
        }
        "unmute" => {
            s.muted_until = 0;
            s.reason.clear();
        }
        "note" if !input.note.trim().is_empty() => (),
        _ => {
            return Err(bad(
                "Acknowledge an open incident, assign, add a note or mute with reason and expiry. Resolution requires a recovered signal.",
            ));
        }
    }
    if !input.note.is_empty() {
        s.note.clone_from(&input.note);
    }
    store(db, &s)?;
    record(db, at, &actor, &input.action, &s, false)?;
    Ok(s)
}

impl Alerts for Database {
    fn alerts(&self) -> Result<AlertReport> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            report(db)
        })
    }

    fn alert_rule(&self, input: &AlertRule) -> Result<AlertStatus> {
        self.write(|db| save_rule(db, &self.actor, input))
    }

    fn alert_trial(&self, input: &AlertTrial) -> Result<AlertReport> {
        self.read(|db| simulate(db, &self.actor, input))
    }

    fn alert_control(&self, input: &AlertControl) -> Result<AlertStatus> {
        self.write(|db| control(db, &self.actor, input))
    }

    fn alert_process(&self) -> Result<AlertReport> {
        self.write(|db| {
            access::require_admin(db, &self.actor)?;
            process(db)?;
            report(db)
        })
    }
}
