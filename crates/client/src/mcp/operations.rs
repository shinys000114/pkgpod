// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

fn summary(s: &m::Source) -> Value {
    json!({"repo":s.input.name,"mode":s.input.mode,"format":s.input.config.format,
       "version":s.version,"checked_at":s.checked_at,"files":s.files,"bytes":s.bytes,
       "interval":s.input.interval,"failed":!s.last_error.is_empty()})
}

impl Session<'_> {
    pub(super) async fn operational(
        &self,
        tool: &str,
        args: &Value,
        offset: usize,
    ) -> Result<Value> {
        let api = self.api;
        let client = &api.client;
        let repo = args["repo"].as_str().unwrap_or_default();
        let endpoint = |path: &str| api.root.join(path).expect("constant API path");
        match tool {
            "source_list" => {
                let list: Vec<m::Source> = api.read(client.get(endpoint("sources"))).await?;
                Ok(page(
                    &list.iter().map(summary).collect::<Vec<_>>(),
                    offset,
                    "sources",
                ))
            }
            "source_get" => Ok(summary(
                &api.read(client.get(api.item("sources", repo)?)).await?,
            )),
            "sync_list" => {
                let mut jobs: Vec<m::SyncJob> = api
                    .read(
                        client
                            .get(endpoint("queue"))
                            .query(&[("after", offset), ("limit", PAGE + 1)]),
                    )
                    .await?;
                let more = jobs.len() > PAGE;
                jobs.truncate(PAGE);
                let mut result = json!({"jobs":jobs});
                if more {
                    result["nextCursor"] = json!(jobs[PAGE - 1].id.to_string());
                }
                Ok(result)
            }
            "sync_get" | "sync_cancel" => {
                let id = args["job"].as_u64().unwrap();
                let path = format!("queue/{id}");
                let job: m::SyncJob = api.read(client.get(endpoint(&path))).await?;
                if job.input.repo != repo {
                    return Err(Error::input("Job belongs to a different source"));
                }
                if tool == "sync_get" || job.state == "cancelled" {
                    return Ok(json!(job));
                }
                api.read(client.post(endpoint(&format!("{path}/decision"))).json(
                    &m::QueueDecision {
                        action: "cancel".into(),
                    },
                ))
                .await
            }
            "sync_request" => {
                let input = m::QueueInput {
                    repo: repo.into(),
                    version: args["version"].as_u64().unwrap(),
                    request_id: args["request_id"].as_str().unwrap().into(),
                    priority: 2,
                    approval_required: true,
                    after: vec![],
                };
                api.read(client.post(endpoint("queue")).json(&input)).await
            }
            "job_list" => {
                let mut request = client
                    .get(api.repo(repo, "jobs")?)
                    .query(&[("kind", args["kind"].as_str().unwrap())])
                    .query(&[("limit", PAGE + 1)]);
                if offset > 0 {
                    request = request.query(&[("before", offset)]);
                }
                let mut jobs: m::JobPage = api.read(request).await?;
                let more = jobs.jobs.len() > PAGE;
                jobs.jobs.truncate(PAGE);
                let mut result = json!(jobs);
                if more {
                    result["nextCursor"] = json!(jobs.jobs[PAGE - 1].sequence.to_string());
                }
                Ok(result)
            }
            "audit_list" => {
                let mut audit: m::AuditPage = api
                    .read(
                        client
                            .get(endpoint("audit"))
                            .query(&[("after", offset), ("limit", PAGE + 1)]),
                    )
                    .await?;
                let more = audit.entries.len() > PAGE;
                audit.entries.truncate(PAGE);
                let mut result = json!(audit);
                if more {
                    result["nextCursor"] = json!(audit.entries[PAGE - 1].seq.to_string());
                }
                Ok(result)
            }
            "alert_list" => api.read(client.get(endpoint("alerts"))).await,
            _ => Err(Error::input("Unknown operations tool")),
        }
    }
}
