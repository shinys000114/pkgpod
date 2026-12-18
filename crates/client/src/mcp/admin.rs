// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed administrative queries and operation-specific targets. Never accept
//! a REST path, upstream URL or repository contents from a tool invocation.
use super::{Api, Error, PROTOCOL, Result, Session, page, repo_name};
use pkgpod_model as m;
use serde_json::{Value, json};

pub(crate) async fn operation(api: &Api, id: &str, apply: bool) -> Result<m::OperationPlan> {
    let mut url = api.item("operations/plans", id)?;
    if apply {
        url.path_segments_mut().expect("HTTP URL").push("apply");
        api.read(api.client.post(url)).await
    } else {
        api.read(api.client.get(url)).await
    }
}

impl Session<'_> {
    pub(super) async fn account(&self) -> Result<m::Session> {
        self.api
            .read(self.api.client.get(self.api.root.join("auth/me").unwrap()))
            .await
    }

    pub(super) async fn capabilities(&self) -> Result<Value> {
        let account = self.account().await?;
        let mut scopes = json!({});
        let mut names = vec![];
        for tool in self.tools().await {
            let name = tool["name"].as_str().unwrap();
            names.push(name.to_owned());
            for field in ["repo", "channel"] {
                if let Some(scope) = tool["inputSchema"]["properties"][field].get("enum") {
                    scopes[name] = scope.clone();
                }
            }
        }
        Ok(
            json!({"protocol":PROTOCOL,"api":"v1","transport":if self.scope.stdio {"stdio"}else{"streamable-http"},"account":account,
            "tools":names,"writeScopes":scopes,"approval":"external","pageSize":super::PAGE}),
        )
    }

    pub(super) async fn templates(&self) -> Value {
        let mut templates = vec![
            ("Policy", "repositories/{repo}/policy"),
            (
                "Pinned files",
                "repositories/{repo}/versions/{version}/files{?cursor}",
            ),
        ];
        if self.account().await.is_ok_and(|a| a.admin) {
            templates.extend([
                ("Installation guide", "repositories/{repo}/install"),
                ("Immutable bundle", "bundles/{bundle}"),
                ("Channel generation", "channels/{channel}/{generation}"),
                ("Operation plan", "plans/{plan_id}"),
            ]);
        }
        let resources:Vec<_>=templates.into_iter().map(|(name,path)|json!({
            "name":name,"uriTemplate":format!("pkgpod://{path}"),"mimeType":"application/json"
        })).collect();
        json!({"resourceTemplates":resources})
    }

    pub(super) async fn read_resource(&self, uri: &str) -> Result<Value> {
        let invalid = || Error::input("invalid resource");
        let path = uri.strip_prefix("pkgpod://").ok_or_else(invalid)?;
        let segments = path.split('/').collect::<Vec<_>>();
        match segments.as_slice() {
            ["repositories", name] => {
                repo_name(name)?;
                Ok(
                    json!({"repository":self.repository(name).await?,"access":self.access(name).await?}),
                )
            }
            ["repositories", name, "policy"] => Ok(json!(self.access(name).await?)),
            ["repositories", name, "install"] => self.installation(name).await,
            ["repositories", name, "versions", version, files] => {
                let version = version.parse::<u64>().map_err(|_| invalid())?;
                let mut args = json!({"repo":name,"version":version,"query":""});
                if *files != "files" {
                    args["cursor"] =
                        json!(files.strip_prefix("files?cursor=").ok_or_else(invalid)?);
                }
                let mut result = self.invoke("artifact_search", &args).await?;
                if let Some(next) = result["nextCursor"].as_str() {
                    result["nextUri"] = json!(format!(
                        "pkgpod://repositories/{name}/versions/{version}/files?cursor={next}"
                    ));
                }
                Ok(result)
            }
            ["bundles", name] => {
                repo_name(name)?;
                self.admin_tool("bundle_get", &json!({"bundle":name}), 0)
                    .await
            }
            ["channels", name, num] => {
                repo_name(name)?;
                let generation = num.parse::<u64>().map_err(|_| invalid())?;
                self.admin_tool(
                    "channel_get",
                    &json!({"channel":name,"generation":generation}),
                    0,
                )
                .await
            }
            ["plans", id] if id.starts_with("op-") && m::valid_request_id(id) => {
                Ok(json!(operation(self.api, id, false).await?))
            }
            _ => Err(invalid()),
        }
    }

    async fn installation(&self, repo: &str) -> Result<Value> {
        let url = self.api.repo(repo, "install")?;
        let guide: m::InstallGuide = self.api.read(self.api.client.get(url)).await?;
        Ok(json!(guide))
    }

    async fn volumes(&self, offset: usize) -> Result<Value> {
        let response = self
            .api
            .checked(
                self.api
                    .client
                    .get(self.api.root.join("../../metrics").unwrap()),
            )
            .await?;
        let mut volumes = std::collections::BTreeMap::<usize, Value>::new();
        for line in response.text().await?.lines() {
            let Some(metric) = line.strip_prefix("pkgpod_volume_") else {
                continue;
            };
            let Some((key, suffix)) = metric.split_once("{index=\"") else {
                continue;
            };
            let Some((index, val)) = suffix.split_once("\"} ") else {
                continue;
            };
            if let (Ok(i), Ok(value)) = (index.parse(), val.parse::<u64>()) {
                volumes.entry(i).or_insert_with(|| json!({"index":i}))[key] = json!(value);
            }
        }
        Ok(page(
            &volumes.into_values().collect::<Vec<_>>(),
            offset,
            "volumes",
        ))
    }

    pub(super) async fn admin_tool(
        &self,
        tool: &str,
        args: &Value,
        offset: usize,
    ) -> Result<Value> {
        let api = self.api;
        let client = &api.client;
        let string = |field: &str| args[field].as_str().unwrap_or_default();
        let repo = string("repo");
        let channel = string("channel");
        match tool {
            "template_list" | "template_get" => {
                let list: Vec<m::Template> = api
                    .read(client.get(api.root.join("templates").unwrap()))
                    .await?;
                if tool == "template_get" {
                    let template = list
                        .iter()
                        .find(|t| {
                            t.name == string("template")
                                && Some(t.version) == args["version"].as_u64()
                        })
                        .ok_or_else(|| Error::input("unknown template version"))?;
                    return Ok(json!(template));
                }
                let summaries: Vec<_> = list
                    .iter()
                    .map(|t| {
                        json!({
                            "name":t.name,"version":t.version,"retired":t.retired,
                            "uses":t.uses,"description":t.description
                        })
                    })
                    .collect();
                Ok(page(&summaries, offset, "templates"))
            }
            "bundle_list" => {
                let list: Vec<m::Bundle> = api
                    .read(client.get(api.root.join("bundles").unwrap()))
                    .await?;
                let summaries: Vec<_> = list
                    .iter()
                    .map(|b| json!({"name":b.name,"digest":b.digest,"pins":b.pins.len()}))
                    .collect();
                Ok(page(&summaries, offset, "bundles"))
            }
            "channel_list" => {
                let list: Vec<m::Channel> = api
                    .read(client.get(api.root.join("channels").unwrap()))
                    .await?;
                let summaries: Vec<_> = list
                    .iter()
                    .map(|c| {
                        json!({
                            "name":c.name,"generation":c.generation,
                            "bundle":c.bundle.name,"digest":c.bundle.digest
                        })
                    })
                    .collect();
                Ok(page(&summaries, offset, "channels"))
            }
            "bundle_get" => Ok(json!(
                api.read::<m::Bundle>(client.get(api.item("bundles", string("bundle"))?))
                    .await?
            )),
            "channel_get" => {
                let mut request = client.get(api.item("channels", channel)?);
                if let Some(generation) = args["generation"].as_u64() {
                    request = request.query(&[("generation", generation)]);
                }
                Ok(json!(api.read::<m::Channel>(request).await?))
            }
            "mirror_get" => {
                let source: m::Source = api.read(client.get(api.item("sources", repo)?)).await?;
                if source.input.mode != "mirror" {
                    return Err(Error::input("expected a mirror"));
                }
                Ok(json!({"repo":repo,"format":source.input.config.format,
                    "version":source.version,"checked_at":source.checked_at,
                    "files":source.files,"bytes":source.bytes,"interval":source.input.interval,
                    "failed":!source.last_error.is_empty()}))
            }
            "installation_get" => self.installation(repo).await,
            "storage_status" => self.volumes(offset).await,
            _ => {
                let (kind, verb) = tool
                    .split_once('_')
                    .ok_or_else(|| Error::input("unknown operation"))?;
                let pin;
                let (target, action, subject, base) = match kind {
                    "group" => {
                        pin = format!("{}@{}", string("member"), args["version"]);
                        (repo, "group.pin", pin.as_str(), "base")
                    }
                    "content" => (repo, string("action"), string("subject"), "base"),
                    "lifecycle" => (repo, string("action"), string("source"), "base"),
                    "template" => (repo, "template.create", string("template"), "version"),
                    "mirror" => (repo, "mirror.sync", "", "base"),
                    "channel" => (channel, string("action"), string("bundle"), "base"),
                    _ => return Err(Error::input("unknown operation")),
                };
                if verb == "plan_apply" {
                    let id = string("plan_id");
                    let plan = operation(api, id, false).await?;
                    let input = &plan.preview.input;
                    if plan.plan_id != id
                        || input.target != target
                        || input.action.split_once('.').map(|(k, _)| k) != Some(kind)
                    {
                        return Err(Error::input(
                            "operation does not match selected action and target",
                        ));
                    }
                    return Ok(json!(operation(api, id, true).await?));
                }
                let input = m::OperationInput {
                    action: action.into(),
                    target: target.into(),
                    subject: subject.into(),
                    base: args[base].as_u64().unwrap(),
                    request_id: string("request_id").into(),
                };
                if verb == "preview" {
                    let request = client
                        .post(api.root.join("operations/preview").unwrap())
                        .json(&input);
                    Ok(json!(api.read::<m::OperationPreview>(request).await?))
                } else if verb == "plan_create" {
                    let request = client
                        .post(api.root.join("operations/plans").unwrap())
                        .json(&input);
                    Ok(json!(api.read::<m::OperationPlan>(request).await?))
                } else {
                    Err(Error::input("unknown operation"))
                }
            }
        }
    }
}
