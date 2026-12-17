// SPDX-License-Identifier: AGPL-3.0-only
//! Check results follow a frozen bundle and one revision of the channel's
//! policy. A late worker cannot replace a result it never reviewed.
use crate::{Database, access, releases, storage};
use pkgpod_model::{
    Bundle, CheckRecord, CheckStatus, CheckTool, Error, GatePolicy, GateReport, GateTarget, Gates,
    Result, valid_repo, valid_request_id,
};
use rusqlite::{Connection, OptionalExtension, params};

fn policy(db: &Connection, name: &str) -> Result<GatePolicy> {
    if !valid_repo(name) {
        return Err(Error::Invalid("Expected a channel name".into()));
    }
    let (revision,json):(u64,String)=db.query_row(
        "SELECT revision,tools FROM gate_policies WHERE channel=?1 ORDER BY revision DESC LIMIT 1",
        [name],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(storage)?.unwrap_or((0,"[]".into()));
    Ok(GatePolicy {
        channel: name.into(),
        revision,
        tools: serde_json::from_str(&json).map_err(storage)?,
    })
}

fn check_read(error: rusqlite::Error) -> Error {
    Error::CheckRead(error.to_string())
}

fn valid_record(e: &CheckRecord) -> bool {
    valid_request_id(&e.request_id)
        && e.detail.len() <= 4096
        && matches!(
            e.outcome.as_str(),
            "pass" | "warn" | "hold" | "reject" | "error"
        )
}

// Historical records must match the policy in force when they were
// submitted, even if the channel has since changed tools.
fn evidence(db: &Connection, sequence: u64) -> Result<CheckRecord> {
    let id = i64::try_from(sequence).map_err(|_| Error::NotFound)?;
    let (json, request, channel, policy, bundle, tool, digest, tools) = db
        .query_row(
            "SELECT g.evidence,g.request_id,g.channel,g.policy,g.bundle,g.tool,b.digest,p.tools
             FROM gate_results g LEFT JOIN bundles b ON b.name=g.bundle
             LEFT JOIN gate_policies p ON p.channel=g.channel AND p.revision=g.policy
             WHERE g.seq=?1",
            [id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, u64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                ))
            },
        )
        .optional()
        .map_err(check_read)?
        .ok_or(Error::NotFound)?;
    let policy = GatePolicy {
        channel,
        revision: policy,
        tools: serde_json::from_str(&tools).map_err(|_| Error::CheckEvidence {
            sequence,
            reason: "incompatible policy document",
        })?,
    };
    decode(sequence, &json, &request, &policy, &bundle, &digest, &tool)
}

fn decode(
    sequence: u64,
    json: &str,
    request: &str,
    policy: &GatePolicy,
    bundle: &str,
    digest: &str,
    tool: &str,
) -> Result<CheckRecord> {
    let invalid = |reason: &'static str| Error::CheckEvidence { sequence, reason };
    let e: CheckRecord =
        serde_json::from_str(json).map_err(|_| invalid("incompatible check document"))?;
    if !valid_record(&e) {
        return Err(invalid("invalid request ID, outcome or detail"));
    }
    if e.request_id != request
        || e.channel != policy.channel
        || e.policy != policy.revision
        || e.bundle != bundle
        || e.tool != tool
        || e.digest != digest
        || !policy
            .tools
            .iter()
            .any(|t| t.name == e.tool && t.revision == e.revision)
    {
        return Err(invalid("result does not match pinned inputs"));
    }
    Ok(e)
}

fn status(
    db: &Connection,
    p: &GatePolicy,
    b: &Bundle,
    tool: &CheckTool,
    request: Option<&str>,
) -> Result<CheckStatus> {
    let row = db
        .query_row(
            "SELECT seq,actor,created_at,expires_at,expires_at<=unixepoch(),request_id,evidence
             FROM gate_results WHERE channel=?1 AND policy=?2 AND bundle=?3 AND tool=?4
             AND (?5 IS NULL OR request_id=?5) ORDER BY seq DESC LIMIT 1",
            params![p.channel, p.revision, b.name, tool.name, request],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get::<_, bool>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            },
        )
        .optional()
        .map_err(check_read)?;
    let Some((sequence, actor, created_at, expires_at, expired, id, json)) = row else {
        return Ok(CheckStatus {
            tool: tool.clone(),
            sequence: 0,
            outcome: "missing".into(),
            detail: String::new(),
            actor: String::new(),
            created_at: 0,
            expires_at: 0,
            request_id: String::new(),
        });
    };
    let e = decode(sequence, &json, &id, p, &b.name, &b.digest, &tool.name)?;
    Ok(CheckStatus {
        tool: tool.clone(),
        sequence,
        outcome: if expired { "expired".into() } else { e.outcome },
        detail: e.detail,
        actor,
        created_at,
        expires_at,
        request_id: e.request_id,
    })
}

pub(super) fn evaluate(db: &Connection, name: &str, b: &Bundle) -> Result<GateReport> {
    let p = policy(db, name)?;
    let checks = p
        .tools
        .iter()
        .map(|t| status(db, &p, b, t, None))
        .collect::<Result<Vec<_>>>()?;
    let decision = checks
        .iter()
        .map(|c| match c.outcome.as_str() {
            "pass" => 0,
            "warn" => 1,
            "reject" => 3,
            _ => 2,
        })
        .max()
        .unwrap_or(0);
    Ok(GateReport {
        channel: name.into(),
        bundle: b.name.clone(),
        digest: b.digest.clone(),
        policy: p.revision,
        decision: ["pass", "warn", "hold", "reject"][decision].into(),
        checks,
    })
}

pub(super) fn require(db: &Connection, channel: &str, b: &Bundle) -> Result<GateReport> {
    let result = evaluate(db, channel, b)?;
    if matches!(result.decision.as_str(), "hold" | "reject") {
        return Err(Error::Policy(format!(
            "Channel checks returned {}. Review gate status for {} on {}",
            result.decision, b.name, channel
        )));
    }
    Ok(result)
}

impl Gates for Database {
    fn gate_policy(&self, name: &str) -> Result<GatePolicy> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            policy(db, name)
        })
    }
    fn set_gate(&self, input: &GatePolicy) -> Result<GatePolicy> {
        self.write(|db|{
            access::require_admin(db,&self.actor)?;
            let old=policy(db,&input.channel)?;
            if old.revision!=input.revision{return Err(Error::Conflict(old.revision))}
            let mut names=std::collections::HashSet::new();
            if input.tools.len()>32||input.tools.iter().any(|t|!valid_repo(&t.name)||!names.insert(&t.name)||t.revision==0||!(60..=31536000).contains(&t.ttl)||!matches!(t.kind.as_str(),"ci"|"local"|"http")){
                return Err(Error::Invalid("Expected up to 32 distinct versioned ci, local or http checks with TTLs in 60..31536000 seconds".into()))
            }
            let actor=access::session(db,&self.actor)?.name;
            db.execute("INSERT INTO gate_policies(channel,revision,tools,actor) VALUES(?1,?2,?3,?4)",
                params![input.channel,input.revision+1,serde_json::to_string(&input.tools).map_err(storage)?,actor]).map_err(storage)?;
            policy(db,&input.channel)
        })
    }
    fn check_result(&self, sequence: u64) -> Result<CheckRecord> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            evidence(db, sequence)
        })
    }
    fn gate_report(&self, input: &GateTarget) -> Result<GateReport> {
        self.read(|db| {
            access::require_admin(db, &self.actor)?;
            evaluate(db, &input.channel, &releases::bundle(db, &input.bundle)?)
        })
    }
    fn record_check(&self, e: &CheckRecord) -> Result<CheckStatus> {
        self.write(|db|{
            access::require_admin(db,&self.actor)?;
            if !valid_record(e){
                return Err(Error::Invalid("Expected a request ID, a check outcome and at most 4096 detail bytes".into()))
            }
            let actor=access::session(db,&self.actor)?.name;
            let p=policy(db,&e.channel)?;
            let b=releases::bundle(db,&e.bundle)?;
            if p.revision!=e.policy||b.digest!=e.digest{return Err(Error::Policy("Recheck the selected bundle and policy revision".into()))}
            let tool=p.tools.iter().find(|t|t.name==e.tool&&t.revision==e.revision).ok_or_else(||Error::Policy("Unknown check or stale revision".into()))?;
            let json=serde_json::to_string(e).map_err(storage)?;
            if let Some((previous,owner))=db.query_row("SELECT evidence,actor FROM gate_results WHERE request_id=?1",
                [&e.request_id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).optional().map_err(check_read)?{
                if previous!=json||actor!=owner{return Err(Error::Reused)}
                return status(db,&p,&b,tool,Some(&e.request_id))
            }
            let prior=status(db,&p,&b,tool,None)?;
            if e.previous!=prior.sequence{return Err(Error::Conflict(prior.sequence))}
            // Only a transition to a strict pass opens a review. Retrying the
            // same receipt returns above, and a later refresh of a still valid
            // pass cannot open another review.
            let watch=e.outcome=="pass" && prior.outcome!="pass" &&
                db.query_row("SELECT EXISTS (SELECT 1 FROM alert_rules WHERE active AND event='gate.passed' AND target=?1)",[&e.channel],|r|r.get::<_,bool>(0)).map_err(storage)?;
            db.execute("INSERT INTO gate_results(channel,policy,bundle,tool,request_id,evidence,actor,expires_at)
                VALUES(?1,?2,?3,?4,?5,?6,?7,unixepoch()+?8)",
                params![e.channel,e.policy,e.bundle,e.tool,e.request_id,json,actor,tool.ttl]).map_err(storage)?;
            if watch && evaluate(db,&e.channel,&b)?.decision=="pass" {
                db.execute("INSERT INTO alert_signals(rule,revision,value,reference)
                    SELECT id,revision,?2,?3 FROM alert_rules
                    WHERE active AND event='gate.passed' AND target=?1",
                    params![e.channel,e.policy,format!("{}/{}",b.name,b.digest)]).map_err(storage)?;
            }
            status(db,&p,&b,tool,Some(&e.request_id))
        })
    }
}
