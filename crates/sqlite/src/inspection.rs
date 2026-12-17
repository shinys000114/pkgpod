// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only administrator reports. Query the live catalog in one read transaction.
use crate::{access, storage};
use pkgpod_model::{Error, Result};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

#[derive(serde::Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Inspection {
    pub view: String,
    pub repo: Option<String>,
    pub user: Option<String>,
    pub team: Option<String>,
    pub path: Option<String>,
    pub remove_team: Option<String>,
    pub version: Option<u64>,
    pub before: Option<i64>,
}

fn query(db: &Connection, sql: &str, params: impl rusqlite::Params) -> Result<Vec<Value>> {
    let mut stmt = db.prepare_cached(sql).map_err(storage)?;
    let mut rows = stmt.query(params).map_err(storage)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(storage)? {
        let data: String = row.get(0).map_err(storage)?;
        out.push(serde_json::from_str(&data).map_err(storage)?);
    }
    Ok(out)
}

fn permissions(db: &Connection, q: &Inspection) -> Result<Value> {
    if q.user.is_some() && q.team.is_some()
        || q.remove_team.is_some() && q.user.is_none()
        || q.path
            .as_ref()
            .is_some_and(|p| !pkgpod_model::valid_path(p))
    {
        return Err(Error::Invalid(
            "Select a user or team and a relative file path".into(),
        ));
    }
    let mut rows=query(db,"SELECT json_object('repo',r.name,'id',r.id,'group',r.is_group,
 'source',s.repo IS NOT NULL,'published',l.id IS NOT NULL,'approval',r.approval_required)
 FROM repositories r LEFT JOIN sources s ON s.repo=r.id LEFT JOIN releases l ON l.repo=r.id AND l.active
 WHERE (?1 IS NULL OR r.name=?1) AND NOT EXISTS(SELECT 1 FROM trash t WHERE t.repo=r.id AND t.restored_at IS NULL)
 ORDER BY r.name", [&q.repo])?;
    let mut enabled = true;
    let mut admin = false;
    let mut tokens = vec![];
    if let Some(user) = &q.user {
        let info=query(db,"SELECT json_object('enabled',u.enabled AND coalesce(s.state='active',1),'admin',u.admin)
 FROM users u LEFT JOIN service_status s ON s.name=u.name WHERE u.name=?",[user])?;
        let info = info.first().ok_or(Error::NotFound)?;
        enabled = info["enabled"] == 1;
        admin = info["admin"] == 1;
        tokens=query(db,"SELECT json_object('id',token_id,'role',role,'team',json_extract(policy,'$.team'),
 'repos',coalesce(json_extract(policy,'$.repos'),json_array(r.name)))
 FROM sessions s LEFT JOIN delegations d ON d.digest=s.digest LEFT JOIN repositories r ON r.id=s.repo
 WHERE owner=? AND token_id IS NOT NULL AND expires_at>unixepoch() ORDER BY token_id",[user])?;
    }
    for team in q.team.iter().chain(&q.remove_team) {
        let exists:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM teams WHERE name=?1 AND (?2 IS NULL OR EXISTS(SELECT 1 FROM all_members WHERE member=?2 AND team=?1)))",params![team,q.user],|r|r.get(0)).map_err(storage)?;
        if !exists {
            return Err(Error::NotFound);
        }
    }
    for row in &mut rows {
        let id = row["id"].as_i64().unwrap();
        let roles=query(db,"WITH grants(kind,subject,role,prefix) AS (
 SELECT CASE WHEN user_name IS NULL THEN 'team' ELSE 'user' END,coalesce(user_name,team_name),role,NULL FROM repo_grants WHERE repo=?1
 UNION ALL SELECT subject,name,role,prefix FROM path_grants WHERE repo=?1
 UNION ALL SELECT 'service',name,role,NULL FROM service_status WHERE repo=?1 AND state='active')
 SELECT json_object('kind',kind,'name',subject,'role',role,'prefix',prefix) FROM grants WHERE
 (kind IN ('user','service') AND subject=?2) OR (kind='team' AND
 (subject=?3 OR subject IN (SELECT team FROM all_members WHERE member=?2))) ORDER BY kind,subject,prefix,role",
 params![id,q.user,q.team])?;
        let calculate = |remove: Option<&String>| -> Result<Value> {
            let mut rights = access::none();
            let mut dirs = access::none();
            if enabled {
                if admin {
                    if row["source"] == 1 || row["group"] == 1 {
                        rights.read = true;
                    } else {
                        access::add_role(&mut rights, "repository_admin")?;
                        rights.unprotect = true;
                    }
                }
                for g in &roles {
                    if g["kind"] == "team" && remove.is_some_and(|name| g["name"] == *name) {
                        continue;
                    }
                    let role = g["role"].as_str().unwrap();
                    if let Some(dir) = g["prefix"].as_str() {
                        if q.path.as_deref().is_some_and(|p| {
                            p.strip_prefix(dir)
                                .is_some_and(|tail| tail.starts_with('/'))
                        }) {
                            access::add_role(&mut dirs, role)?;
                        }
                    } else if row["group"] != 1 {
                        access::add_role(&mut rights, role)?;
                    }
                }
            }
            rights.approval_required = rights.read && row["approval"] == 1;
            // Resolve current users through the same engine as the actual request.
            if remove.is_none()
                && enabled
                && let Some(user) = q.user.as_deref()
            {
                rights = access::for_user(db, user, id)?;
            }
            Ok(
                json!({"read":rights.read||dirs.read,"publish":rights.publish||dirs.publish,"delete":rights.maintain||dirs.maintain,"repository":rights}),
            )
        };
        let now = calculate(None)?;
        let after = calculate(q.remove_team.as_ref())?;
        row["current"] = now;
        row["after"] = after;
        row["grants"] = json!(roles);
    }
    Ok(
        json!({"repositories":rows,"enabled":enabled,"administrator":admin,"tokens":tokens,"remove_team":q.remove_team,"path":q.path}),
    )
}

pub(crate) fn inspect(db: &Connection, q: Inspection) -> Result<Value> {
    match q.view.as_str() {
        "configuration" => export(db),
        "provenance" => {
            let Some((name, path)) = q
                .repo
                .as_deref()
                .zip(q.path.as_deref())
                .filter(|(_, p)| pkgpod_model::valid_path(p))
            else {
                return Err(Error::Invalid("Expected repository and file path".into()));
            };
            let repo = crate::Head::lookup(db, name)?;
            let number = repo.resolve(db, q.version)?;
            let mut rows=query(db,"SELECT json_object('repository',r.name,'path',e.path,'version',?3,'introduced',e.version,
 'sha256',e.sha256,'size',e.size,'request_id',v.request_id,'requester',j.requester,'at',j.created_at,'rollback_from',j.rollback_from,
 'mode',CASE WHEN r.is_group THEN 'group' WHEN f.repo IS NOT NULL THEN 'fork' ELSE coalesce(s.mode,'hosted') END,
 'fork_parent',o.name,'fork_base',f.source_version,
 'public_snapshot',l.source_version,'snapshot_key_fingerprint',l.fingerprint,
 'build_record',EXISTS(SELECT 1 FROM entries b WHERE b.repo=e.repo AND b.path='.pkgpod/builds/'||v.request_id||'.json'
      AND b.version=e.version AND b.size<=98304))
 FROM entries e JOIN repositories r ON r.id=e.repo JOIN versions v USING(repo,version) JOIN jobs j USING(repo,request_id)
 LEFT JOIN sources s ON s.repo=e.repo LEFT JOIN fork_origins f ON f.repo=e.repo LEFT JOIN repositories o ON f.source=o.id
 LEFT JOIN releases l ON l.repo=e.repo AND l.active AND l.source_version=?3
 WHERE e.repo=?1 AND e.path=?2 AND e.version<=?3 AND (e.until IS NULL OR e.until>?3) AND e.sha256 IS NOT NULL LIMIT 1",
                params![repo.id,path,number])?;
            rows.pop().ok_or(Error::NotFound)
        }
        "access" => permissions(db, &q),
        "events" => Ok(
            json!({"events":query(db,"SELECT json_object('at',at,'kind',kind,'actor',actor,'repo',repo,'event',event,'detail',detail) FROM (
 SELECT j.created_at at,'publication' kind,coalesce(j.requester,'') actor,r.name repo,CASE WHEN j.rollback_from IS NULL THEN 'publish' ELSE 'rollback' END event,j.request_id detail FROM jobs j JOIN repositories r ON r.id=j.repo
 UNION ALL SELECT coalesce(j.ended_at,j.queued_at),'sync',j.owner,r.name,j.state,cast(j.id as text) FROM sync_jobs j JOIN repositories r ON r.id=j.repo
 UNION ALL SELECT at,'token',owner,NULL,event,operation FROM delegation_events
 UNION ALL SELECT coalesce(t.restored_at,t.deleted_at),'trash',coalesce(t.restored_by,t.actor),r.name,CASE WHEN t.restored_at IS NULL THEN 'discard' ELSE 'restore' END,'' FROM trash t JOIN repositories r ON r.id=t.repo)
 WHERE (?1 IS NULL OR at<?1) AND (?2 IS NULL OR repo=?2) AND (?3 IS NULL OR actor=?3)
 ORDER BY at DESC,kind,actor,detail LIMIT 200",params![q.before,q.repo,q.user])?}),
        ),
        "usage" => usage(db, &q),
        "" | "health" => {
            let repos=query(db,"SELECT json_object('name',r.name,'head',r.head,'version',CASE WHEN l.active THEN coalesce(l.source_version,0) END,
 'format',coalesce(json_extract(l.config,'$.format'),json_extract(s.declaration,'$.config.format'),p.format,'files'),'mode',coalesce(s.mode,CASE WHEN r.is_group THEN 'group' WHEN EXISTS(SELECT 1 FROM fork_origins WHERE repo=r.id) THEN 'fork' ELSE 'hosted' END),
 'listing',coalesce(p.browse,0),'host',coalesce(a.host,l.host),'prefix',coalesce(a.prefix,l.prefix),
 'generation',l.generation,'fingerprint',l.fingerprint,'sync_error',coalesce(s.last_error<>'',0),
 'last_sync',s.checked_at,'files',s.files,'bytes',s.bytes,
 'index_path',coalesce(
   (SELECT 'dists/'||json_extract(l.config,'$.suite')||'/InRelease' FROM release_files
    WHERE release=l.id AND path=(CASE WHEN l.prefix='' THEN '' ELSE l.prefix||'/' END)||'dists/'||json_extract(l.config,'$.suite')||'/InRelease'),
   (SELECT substr(path,CASE WHEN l.prefix='' THEN 1 ELSE length(l.prefix)+2 END)
    FROM release_files WHERE release=l.id AND path<>'' AND NOT shared_key AND key_host IS NULL
    AND (l.prefix='' OR instr(path,l.prefix||'/')=1) ORDER BY path LIMIT 1)),
 'inrelease',(SELECT count(*) FROM release_files WHERE release=l.id
   AND path>=(CASE WHEN l.prefix='' THEN '' ELSE l.prefix||'/' END)||'dists/'
   AND path<(CASE WHEN l.prefix='' THEN '' ELSE l.prefix||'/' END)||'dists0'
   AND path GLOB '*/InRelease'))
 FROM repositories r LEFT JOIN sources s ON s.repo=r.id LEFT JOIN releases l ON l.repo=r.id AND l.active
 LEFT JOIN repository_profiles p ON p.repo=r.id LEFT JOIN distribution_addresses a ON a.repo=r.id AND a.state='primary'
 WHERE (?1 IS NULL OR r.name=?1) AND NOT EXISTS(SELECT 1 FROM trash t WHERE t.repo=r.id AND t.restored_at IS NULL)
 ORDER BY r.name",[q.repo])?;
            let security=query(db,"SELECT json_object('authentication',EXISTS(SELECT 1 FROM users),
 'expiring_tokens',(SELECT count(*) FROM sessions WHERE token_id IS NOT NULL AND expires_at BETWEEN unixepoch() AND unixepoch()+604800),
 'failed_jobs',(SELECT count(*) FROM sync_jobs WHERE state='failed' AND ended_at>=unixepoch()-86400),
 'schema',(SELECT user_version FROM pragma_user_version))",[])?;
            Ok(json!({"repositories":repos,"security":security[0]}))
        }
        _ => Err(Error::Invalid("Unknown report".into())),
    }
}

fn usage(db: &Connection, q: &Inspection) -> Result<Value> {
    let totals=query(db,"WITH selected AS (
 SELECT e.sha256,max(e.size) size,count(*) refs,count(*) FILTER (WHERE e.until IS NULL) live
 FROM entries e JOIN repositories r ON e.repo=r.id WHERE e.sha256 IS NOT NULL AND (?1 IS NULL OR r.name=?1) GROUP BY e.sha256)
 SELECT json_object('logical_bytes',coalesce(sum(size*live),0),'unique_bytes',coalesce(sum(size) FILTER(WHERE live>0),0),
 'history_only_bytes',coalesce(sum(size) FILTER(WHERE live=0),0),
 'staged_bytes',(SELECT coalesce(sum(size),0) FROM staged_objects s JOIN repositories r ON r.id=s.repo WHERE expires_at>unixepoch() AND (?1 IS NULL OR r.name=?1)),
 'new_unique_bytes_7d',(SELECT coalesce(sum(size),0) FROM (SELECT max(e.size) size FROM entries e JOIN versions v USING(repo,version) JOIN jobs j USING(repo,request_id) JOIN repositories r ON r.id=e.repo WHERE e.sha256 IS NOT NULL AND (?1 IS NULL OR r.name=?1) GROUP BY e.sha256 HAVING min(j.created_at)>=unixepoch()-604800)))
 FROM selected",[&q.repo])?;
    Ok(totals[0].clone())
}

// Export an allowlist. Never serialize sessions, key material, upstream URLs or
// service configuration files. External bindings are review instructions.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    format: String,
    repositories: Vec<Definition>,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    name: String,
    mode: String,
    format: String,
    browse: bool,
    archived: bool,
    approval_required: bool,
    rules: pkgpod_model::PublishRules,
    grants: Vec<pkgpod_model::Grant>,
    paths: Vec<pkgpod_model::PathGrant>,
    review: Value,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Import {
    manifest: Manifest,
    #[serde(default)]
    pub apply: bool,
    #[serde(default)]
    include_grants: bool,
}
const FORMAT: &str = "pkgpod-configuration-v1";
fn export(db: &Connection) -> Result<Value> {
    let mut repositories = Vec::new();
    for p in crate::query::profiles(db, None)? {
        let id = crate::Head::lookup(db, &p.name)?.id;
        let settings = crate::standards::settings(db, id)?;
        let approval_required = db
            .query_row(
                "SELECT approval_required FROM repositories WHERE id=?",
                [id],
                |r| r.get(0),
            )
            .map_err(storage)?;
        let review = json!({
 "addresses":query(db,"SELECT json_object('host',host,'prefix',prefix,'state',state) FROM distribution_addresses WHERE repo=? ORDER BY host,prefix",[id])?,
 "distribution":query(db,"SELECT json_object('host',host,'prefix',prefix,'key',json_extract(config,'$.key'),'fingerprint',fingerprint,'suite',json_extract(config,'$.suite'),'components',json_extract(config,'$.components'),'architectures',json_extract(config,'$.architectures')) FROM releases WHERE repo=? AND active",[id])?,
 "upstream":query(db,"SELECT json_object('mode',mode,'interval',interval,'url_required',1) FROM sources WHERE repo=?",[id])?,
 "group":query(db,"SELECT json_object('members',json_extract(manifest,'$.preview.input.members')) FROM group_versions WHERE repo=? ORDER BY version DESC LIMIT 1",[id])?,
 "retention":query(db,"SELECT json_object('branch',branch,'path',path,'keep_last',keep_last,'keep_days',keep_days) FROM history_rules WHERE repo=? ORDER BY branch,path",[id])?});
        repositories.push(Definition {
            name: p.name,
            mode: p.mode,
            format: p.format,
            browse: p.browse,
            archived: settings.archived,
            rules: settings.rules,
            approval_required,
            grants: crate::identity::accounts::grants(db, id)?,
            paths: crate::paths::rules(db, id)?.grants,
            review,
        });
    }
    Ok(json!(Manifest {
        format: FORMAT.into(),
        repositories
    }))
}

pub(crate) fn import(db: &Connection, actor: &pkgpod_model::Actor, input: Import) -> Result<Value> {
    access::require_admin(db, actor)?;
    if input.manifest.format != FORMAT || input.manifest.repositories.len() > 1000 {
        return Err(Error::Invalid(
            "Expected pkgpod-configuration-v1 with at most 1000 repositories".into(),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut create = vec![];
    let mut conflicts = vec![];
    let mut review = vec![];
    let mut unchanged = vec![];
    // Preview and apply execute the same constraints in the same transaction.
    db.execute_batch("SAVEPOINT config_plan").map_err(storage)?;
    for item in input.manifest.repositories {
        let name = &item.name;
        if !pkgpod_model::valid_repo(name)
            || !seen.insert(name.clone())
            || !pkgpod_model::REPOSITORY_FORMATS.contains(&item.format.as_str())
        {
            return Err(Error::Invalid(
                "Duplicate or invalid repository definition".into(),
            ));
        }
        if item.mode != "hosted" {
            review.push(name.clone());
            continue;
        }
        let rules = crate::standards::validate(&item.rules)?;
        if !input.include_grants && (!item.grants.is_empty() || !item.paths.is_empty())
            || item.review.as_object().is_some_and(|v| {
                v.values()
                    .any(|a| a.as_array().is_some_and(|x| !x.is_empty()))
            })
        {
            review.push(name.clone());
        }
        let inserted=db.execute("INSERT INTO repositories(name,approval_required) VALUES(?,?) ON CONFLICT(name) DO NOTHING",params![name,item.approval_required]).map_err(storage)?;
        if inserted == 0 {
            let Some(p) = crate::query::profiles(db, Some(name))?.pop() else {
                conflicts.push(name.clone());
                continue;
            };
            let id = crate::Head::lookup(db, name)?.id;
            let old = crate::standards::settings(db, id)?;
            let approval: bool = db
                .query_row(
                    "SELECT approval_required FROM repositories WHERE id=?",
                    [id],
                    |r| r.get(0),
                )
                .map_err(storage)?;
            if p.mode == "hosted"
                && p.format == item.format
                && p.browse == item.browse
                && old.archived == item.archived
                && old.rules == item.rules
                && approval == item.approval_required
                && (!input.include_grants
                    || (crate::identity::accounts::grants(db, id)? == item.grants
                        && crate::paths::rules(db, id)?.grants == item.paths))
            {
                unchanged.push(name.clone())
            } else {
                conflicts.push(name.clone())
            }
            continue;
        }
        let id = crate::Head::lookup(db, name)?.id;
        db.execute(
            "INSERT INTO repository_profiles(repo,format,browse,revision) VALUES(?,?,?,1)",
            params![id, item.format, item.browse],
        )
        .map_err(storage)?;
        db.execute(
            "INSERT INTO repository_settings(repo,revision,archived,rules) VALUES(?,1,?,?)",
            params![id, item.archived, rules],
        )
        .map_err(storage)?;
        if input.include_grants {
            crate::identity::accounts::set_grants(db, id, &item.grants)?;
            if !item.paths.is_empty() {
                crate::paths::replace(
                    db,
                    actor,
                    name,
                    pkgpod_model::PathRules {
                        revision: 0,
                        grants: item.paths,
                    },
                )?;
            }
        }
        create.push(item.name);
    }
    if input.apply && !conflicts.is_empty() {
        return Err(Error::Invalid(
            "Conflicts found. Preview again before applying.".into(),
        ));
    }
    if !input.apply {
        db.execute_batch("ROLLBACK TO config_plan")
            .map_err(storage)?;
    }
    db.execute_batch("RELEASE config_plan").map_err(storage)?;
    Ok(
        json!({"applied":input.apply,"create":create,"conflicts":conflicts,"unchanged":unchanged,"review":review,"include_grants":input.include_grants}),
    )
}
