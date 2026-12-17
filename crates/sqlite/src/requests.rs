// SPDX-License-Identifier: AGPL-3.0-only
//! Untrusted submissions never grant a staging capability. Only the manager's
//! explicit selection can enter the publication transaction.
use super::{Database, Head, access, plans, publish, query, recycle, standards, storage};
use pkgpod_model::{
    Actor, Entry, Error, FileDecision, FileReceipt, FileRequest, FileRequestInput, FileRequests,
    Inbox, Result, ReviewFiles, Submission, SubmitFile, valid_path, valid_repo, valid_request_id,
};
use rusqlite::{Connection, OptionalExtension, params};

fn hex(input: &str, n: usize) -> bool {
    input.len() == n
        && input
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}

fn files(db: &Connection, repo: i64) -> Result<()> {
    standards::require_active(db, repo)?;
    if recycle::hidden(db, repo)?
        || super::groups::is_group(db, repo)?
        || super::sources::is_source(db, repo)?
        || db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM releases WHERE repo=?1 AND active
                  AND json_extract(config,'$.format')<>'files')",
                [repo],
                |r| r.get::<_, bool>(0),
            )
            .map_err(storage)?
    {
        return Err(Error::Policy(
            "Choose an active hosted Files repository".into(),
        ));
    }
    Ok(())
}

fn manager(db: &Connection, actor: &Actor, repo: &str) -> Result<(Head, String)> {
    let owner = access::unscoped(db, actor)?;
    let (head, access) = Head::authorized(db, actor, repo)?;
    if !access.manage || !access.publish {
        return Err(Error::Forbidden);
    }
    Ok((head, owner))
}

fn load(db: &Connection, repo: i64, id: &str) -> Result<FileRequest> {
    let (input, owner, expires_at, closed_at, active, retained): (
        String,
        String,
        i64,
        Option<i64>,
        bool,
        bool,
    ) = db
        .query_row(
            "SELECT input,owner,expires_at,closed_at,closed_at IS NULL AND expires_at>unixepoch(),
         min(expires_at,coalesce(closed_at,expires_at))
         +json_extract(input,'$.retain_seconds')>unixepoch()
         FROM file_requests WHERE repo=?1 AND id=?2",
            params![repo, id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)?;
    let input: FileRequestInput = serde_json::from_str(&input).map_err(storage)?;
    let (reserved, reserved_bytes, pending, pending_bytes) = db
        .query_row(
            "SELECT count(*),coalesce(sum(size),0),count(*) FILTER(WHERE state='pending' AND ?2),
         coalesce(sum(size) FILTER(WHERE state='pending' AND ?2),0)
         FROM submissions WHERE request=?1",
            params![id, retained],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map_err(storage)?;
    Ok(FileRequest {
        id: id.into(),
        owner,
        input,
        expires_at,
        closed_at,
        accepting: active,
        reserved,
        reserved_bytes,
        pending,
        pending_bytes,
    })
}

fn invitation(db: &Connection, actor: &Actor, digest: &str) -> Result<FileRequest> {
    let (repo, id): (i64, String) = db
        .query_row(
            "SELECT repo,id FROM file_requests WHERE digest=?1",
            [digest],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(storage)?
        .ok_or(Error::NotFound)?;
    let request = load(db, repo, &id)?;
    if !request.accepting {
        return Err(Error::NotFound);
    }
    files(db, repo)?;
    let rights = if request.owner.is_empty() {
        access::effective(db, &Actor::Development, repo)?
    } else {
        access::for_user(db, &request.owner, repo)?
    };
    if !rights.manage || !rights.publish {
        return Err(Error::NotFound);
    }
    if let Some(name) = &request.input.recipient
        && access::unscoped(db, actor)? != *name
    {
        return Err(Error::Forbidden);
    }
    Ok(request)
}

fn receipt(db: &Connection, request: &str, id: &str) -> Result<Option<FileReceipt>> {
    db.query_row(
        "SELECT state,size,sha256 FROM submissions WHERE request=?1 AND id=?2",
        params![request, id],
        |r| {
            let state: String = r.get(0)?;
            let size = r.get(1)?;
            Ok(FileReceipt {
                id: id.into(),
                offset: if state == "uploading" { 0 } else { size },
                state,
                size,
                sha256: r.get(2)?,
            })
        },
    )
    .optional()
    .map_err(storage)
}

fn inbox(db: &Connection, repo: i64, head: u64, id: &str) -> Result<Inbox> {
    let request = load(db, repo, id)?;
    let limit = standards::settings(db, repo)?.rules.max_file_bytes;
    let submissions = db
        .prepare(
            "SELECT s.id,s.path,s.size,s.sha256,s.received_at,s.version,
           CASE WHEN s.state IN ('pending','uploading') AND
                min(q.expires_at,coalesce(q.closed_at,q.expires_at))
                +json_extract(q.input,'$.retain_seconds')<=unixepoch()
                THEN 'expired' ELSE s.state END,
           s.state IN ('uploading','pending') AND EXISTS(
                SELECT 1 FROM working_entries e WHERE e.repo=q.repo
                  AND e.path=s.path AND e.sha256 IS NOT NULL)
         FROM submissions s JOIN file_requests q ON q.id=s.request
         WHERE s.request=?1 ORDER BY s.received_at,s.id",
        )
        .map_err(storage)?
        .query_map([id], |r| {
            let file = Entry {
                path: r.get(1)?,
                size: r.get(2)?,
                sha256: r.get(3)?,
            };
            let conflict = r.get(7)?;
            let policy = if conflict {
                "path_conflict"
            } else if limit != 0 && file.size > limit {
                "file_too_large"
            } else {
                "ok"
            };
            Ok(Submission {
                id: r.get(0)?,
                file,
                received_at: r.get(4)?,
                version: r.get(5)?,
                state: r.get(6)?,
                conflict,
                policy: policy.into(),
            })
        })
        .map_err(storage)?
        .collect::<rusqlite::Result<_>>()
        .map_err(storage)?;
    Ok(Inbox {
        head,
        request,
        submissions,
    })
}

impl Database {
    pub fn invitation(&self, digest: &str) -> Result<FileRequest> {
        self.read(|db| invitation(db, &self.actor, digest))
    }

    pub fn reserve_submission(
        &self,
        digest: &str,
        id: &str,
        input: &SubmitFile,
        free: u64,
    ) -> Result<FileReceipt> {
        if !hex(id, 64)
            || !hex(&input.key, 64)
            || !hex(&input.sha256, 64)
            || !valid_path(&input.name)
            || input.name.contains('/')
        {
            return Err(Error::Invalid(
                "Choose one filename, a random receipt key and a SHA-256 digest".into(),
            ));
        }
        self.write(|db| {
            let request = invitation(db, &self.actor, digest)?;
            let rule = &request.input;
            let path = format!("{}/{id}/{}", rule.directory, input.name);
            if !valid_path(&path) {
                return Err(Error::Invalid("Invalid destination".into()));
            }
            if let Some(previous) = receipt(db, &request.id, id)? {
                let same = db
                    .query_row(
                        "SELECT path=?1 FROM submissions WHERE id=?2",
                        params![path, id],
                        |r| r.get::<_, bool>(0),
                    )
                    .map_err(storage)?;
                if !same || previous.size != input.size || previous.sha256 != input.sha256 {
                    return Err(Error::Reused);
                }
                return Ok(previous);
            }
            if request.reserved >= rule.max_files
                || input.size > rule.max_file_bytes
                || input.size > rule.max_total_bytes.saturating_sub(request.reserved_bytes)
            {
                return Err(Error::Policy(
                    "File request count or byte limit reached".into(),
                ));
            }
            let outstanding: u64 = db
                .query_row(
                    "SELECT coalesce(sum(s.size),0) FROM submissions s
                JOIN file_requests q ON q.id=s.request
                WHERE s.state='uploading' AND q.closed_at IS NULL
                AND q.expires_at>unixepoch()",
                    [],
                    |r| r.get(0),
                )
                .map_err(storage)?;
            if outstanding.saturating_add(input.size).saturating_mul(2) > free {
                return Err(Error::Policy(
                    "Insufficient space for outstanding files".into(),
                ));
            }
            db.execute(
                "INSERT INTO submissions(id,request,path,size,sha256,state)
                VALUES(?1,?2,?3,?4,?5,'uploading')",
                params![id, request.id, path, input.size, input.sha256],
            )
            .map_err(storage)?;
            receipt(db, &request.id, id)?.ok_or(Error::NotFound)
        })
    }

    pub fn submission(&self, digest: &str, id: &str) -> Result<FileReceipt> {
        self.read(|db| {
            let request = invitation(db, &self.actor, digest)?;
            receipt(db, &request.id, id)?.ok_or(Error::NotFound)
        })
    }

    pub fn receive_submission(&self, digest: &str, id: &str) -> Result<FileReceipt> {
        self.write(|db| {
            let request = invitation(db, &self.actor, digest)?;
            let received = db
                .execute(
                    "UPDATE submissions SET state='pending',received_at=unixepoch()
                WHERE request=?1 AND id=?2 AND state='uploading'",
                    params![request.id, id],
                )
                .map_err(storage)?;
            if received == 1 {
                db.execute(
                    "INSERT INTO alert_signals(rule,revision,value,reference)
                    SELECT a.id,a.revision,1,s.request||'/'||s.id
                    FROM submissions s JOIN file_requests f ON f.id=s.request
                    JOIN alert_rules a ON a.target_id=f.repo
                    WHERE a.active AND a.event='file.submitted' AND s.id=?1",
                    [id],
                )
                .map_err(storage)?;
            }
            receipt(db, &request.id, id)?.ok_or(Error::NotFound)
        })
    }
}

impl FileRequests for Database {
    fn issue_request(
        &self,
        repo: &str,
        id: &str,
        digest: &str,
        input: &FileRequestInput,
    ) -> Result<FileRequest> {
        if !hex(id, 32)
            || !hex(digest, 64)
            || !valid_path(&input.directory)
            || input.directory.len() > 3700
            || input.title.trim().is_empty()
            || input.title.len() > 128
            || input.title.chars().any(char::is_control)
            || input.description.len() > 2048
            || !(60..=2592000).contains(&input.ttl)
            || !(1..=1000).contains(&input.max_files)
            || !(1..=268435456).contains(&input.max_file_bytes)
            || !(input.max_file_bytes..=268435456000).contains(&input.max_total_bytes)
            || !(86400..=2592000).contains(&input.retain_seconds)
        {
            return Err(Error::Invalid(
                "Invalid file request fields or limits".into(),
            ));
        }
        self.write(|db| {
            let (head, owner) = manager(db, &self.actor, repo)?;
            files(db, head.id)?;
            if let Some(user) = &input.recipient
                && (!valid_repo(user)
                    || !db
                        .query_row(
                            "SELECT EXISTS (SELECT 1 FROM users WHERE name=?1 AND enabled)",
                            [user],
                            |r| r.get::<_, bool>(0),
                        )
                        .map_err(storage)?)
            {
                return Err(Error::Invalid("Choose an enabled recipient".into()));
            }
            db.execute(
                "INSERT INTO file_requests(id,repo,digest,input,owner,expires_at)
                VALUES(?1,?2,?3,?4,?5,unixepoch()+?6)",
                params![
                    id,
                    head.id,
                    digest,
                    serde_json::to_string(input).map_err(storage)?,
                    owner,
                    input.ttl
                ],
            )
            .map_err(storage)?;
            load(db, head.id, id)
        })
    }
    fn file_requests(&self, repo: &str) -> Result<Vec<FileRequest>> {
        self.read(|db| {
            let (head, _) = manager(db, &self.actor, repo)?;
            db.prepare("SELECT id FROM file_requests WHERE repo=?1 ORDER BY expires_at DESC,id")
                .map_err(storage)?
                .query_map([head.id], |r| r.get::<_, String>(0))
                .map_err(storage)?
                .map(|id| load(db, head.id, &id.map_err(storage)?))
                .collect()
        })
    }
    fn close_request(&self, repo: &str, id: &str) -> Result<FileRequest> {
        self.write(|db| {
            let (head, _) = manager(db, &self.actor, repo)?;
            db.execute(
                "UPDATE file_requests SET closed_at=unixepoch()
                WHERE repo=?1 AND id=?2 AND closed_at IS NULL",
                params![head.id, id],
            )
            .map_err(storage)?;
            load(db, head.id, id)
        })
    }
    fn inbox(&self, repo: &str, id: &str) -> Result<Inbox> {
        self.read(|db| {
            let (head, _) = manager(db, &self.actor, repo)?;
            inbox(db, head.id, head.number, id)
        })
    }
    fn review_files(&self, repo: &str, id: &str, review: &ReviewFiles) -> Result<FileDecision> {
        let mut selected = review.ids.iter().collect::<std::collections::HashSet<_>>();
        if selected.is_empty()
            || selected.len() != review.ids.len()
            || selected.len() > 1000
            || !valid_request_id(&review.request_id)
        {
            return Err(Error::Invalid(
                "Choose distinct submissions and a request ID".into(),
            ));
        }
        let fingerprint = publish::fingerprint(serde_json::to_vec(&("review", id, review)))?;
        self.write(|db| {
            let (head, actor) = manager(db, &self.actor, repo)?;
            load(db, head.id, id)?;
            let previous: Option<String> = db
                .query_row(
                    "SELECT CASE WHEN actor=?3 AND fingerprint=?4 THEN result ELSE '' END
                FROM file_decisions WHERE request=?1 AND operation=?2",
                    params![id, review.request_id, actor, fingerprint],
                    |r| r.get(0),
                )
                .optional()
                .map_err(storage)?;
            if let Some(result) = previous {
                if result.is_empty() {
                    return Err(Error::Reused);
                }
                return serde_json::from_str(&result).map_err(storage);
            }
            if review.base != head.number {
                return Err(Error::Conflict(head.number));
            }
            if query::job(db, head.id, &review.request_id)?.is_some()
                || plans::reserved(db, head.id, &review.request_id)?.is_some()
            {
                return Err(Error::Reused);
            }
            let folder = inbox(db, head.id, head.number, id)?;
            if review.approve {
                files(db, head.id)?;
            }
            for item in folder.submissions {
                if !selected.remove(&item.id) {
                    continue;
                }
                if item.state != "pending" {
                    return Err(Error::Policy("Select pending receipts only".into()));
                }
                if review.approve {
                    if item.conflict {
                        return Err(Error::Policy("A destination already exists".into()));
                    }
                    db.execute(
                        "INSERT INTO pending(path,sha256,size) VALUES(?1,?2,?3)",
                        params![item.file.path, item.file.sha256, item.file.size],
                    )
                    .map_err(storage)?;
                }
            }
            if !selected.is_empty() {
                return Err(Error::NotFound);
            }
            let version = if review.approve {
                Some(publish::record(
                    db,
                    head,
                    &review.request_id,
                    &fingerprint,
                    None,
                    true,
                    &actor,
                )?)
            } else {
                None
            };
            for submission in &review.ids {
                db.execute(
                    "UPDATE submissions SET state=?1,version=?2 WHERE request=?3 AND id=?4",
                    params![
                        if review.approve {
                            "approved"
                        } else {
                            "rejected"
                        },
                        version.as_ref().map(|v| v.version),
                        id,
                        submission
                    ],
                )
                .map_err(storage)?;
            }
            let result = FileDecision {
                count: review.ids.len() as u64,
                version,
            };
            db.execute(
                "INSERT INTO file_decisions(request,operation,actor,fingerprint,result)
                VALUES(?1,?2,?3,?4,?5)",
                params![
                    id,
                    review.request_id,
                    actor,
                    fingerprint,
                    serde_json::to_string(&result).map_err(storage)?
                ],
            )
            .map_err(storage)?;
            Ok(result)
        })
    }
}
