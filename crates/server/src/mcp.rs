// SPDX-License-Identifier: AGPL-3.0-only
//! Stateless Streamable HTTP. The OAuth resource is the MCP URL, never the
//! management API. A request-scoped actor crosses the in-process boundary.
use super::{App, m};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use pkgpod_client::mcp::{MAX_FRAME, ManagementRoute, Mcp, PROTOCOL};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::HashSet, path::Path, sync::Arc, time::Duration};
use tower::ServiceExt;

pub(super) mod device;
const METADATA: &str = "/.well-known/oauth-protected-resource/mcp";
const MAX_INTROSPECTION: usize = 64 * 1024;

#[derive(Clone)]
pub(super) struct Subject(pub(super) m::Actor);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    resource: Option<String>,
    issuer: String,
    introspection_endpoint: String,
    client_id: String,
    accounts: Vec<Binding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    subject: String,
    user: String,
    #[serde(default)]
    tools: Mcp,
}

struct Remote {
    local: Router,
    app: App,
    settings: Settings,
    secret: String,
    client: reqwest::Client,
    resource: Url,
    challenge: String,
    slots: tokio::sync::Semaphore,
}

fn endpoint(value: &str) -> Result<Url, String> {
    let url = Url::parse(value).map_err(|_| "Invalid MCP endpoint")?;
    let local = matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
    if !(url.scheme() == "https" || local && url.scheme() == "http")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.query().is_some()
        || url.host().is_none()
    {
        return Err("Expected an HTTPS URL or HTTP on numeric loopback".into());
    }
    Ok(url)
}

pub(super) fn configure(
    management: Router<App>,
    app: &App,
    path: Option<&Path>,
    address: &str,
) -> Result<Router<App>, String> {
    let management = if app.dev {
        management
    } else {
        let state = Local {
            slots: Default::default(),
            database: app.database.clone(),
            api: management.clone().with_state(app.clone()),
            root: Url::parse(address)
                .map_err(|_| "Invalid management address")?
                .join("/api/v1/")
                .expect("constant route"),
            client: pkgpod_http::builder(false)
                .no_proxy()
                .build()
                .map_err(|_| "Cannot prepare local MCP")?,
        };
        management.merge(device::routes()).merge(
            Router::new()
                .route("/mcp/local", post(local_rpc))
                .layer(DefaultBodyLimit::max(MAX_FRAME as usize))
                .with_state(state),
        )
    };
    let management = management.layer(axum::Extension(device::Pending::default()));
    let Some(path) = path else {
        return Ok(management);
    };
    if app.dev {
        return Err("MCP OAuth requires an initialized catalog".into());
    }
    let input = std::fs::read_to_string(path).map_err(|_| "Cannot read MCP configuration")?;
    let settings: Settings = toml::from_str(&input).map_err(|_| "Invalid MCP configuration")?;
    let resource = endpoint(
        &settings
            .resource
            .clone()
            .unwrap_or_else(|| format!("{address}/mcp")),
    )?;
    if resource.path() != "/mcp" || resource.scheme() != app.scheme {
        return Err("Expected MCP resource at the management origin followed by /mcp".into());
    }
    let issuer = endpoint(&settings.issuer)?;
    if issuer.origin() != endpoint(&settings.introspection_endpoint)?.origin() {
        return Err(
            "Configure the OAuth issuer and introspection endpoint on the same origin".into(),
        );
    }
    if resource.scheme() == "https" && issuer.scheme() != "https" {
        return Err("An HTTPS MCP resource requires an HTTPS authorization server".into());
    }
    let mut subjects = HashSet::new();
    if settings.accounts.is_empty()
        || settings.accounts.iter().any(|item| {
            item.subject.trim().is_empty()
                || !subjects.insert(&item.subject)
                || !m::valid_repo(&item.user)
                || !item.tools.valid()
        })
        || !m::valid_repo(&settings.client_id)
    {
        return Err(
            "Configure a client ID, unique OAuth subjects, users and valid MCP targets".into(),
        );
    }
    let secret = std::env::var("PKGPOD_MCP_INTROSPECTION_SECRET")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or("Set PKGPOD_MCP_INTROSPECTION_SECRET")?;
    let client = pkgpod_http::builder(issuer.scheme() == "https")
        .timeout(Duration::from_secs(10))
        .no_proxy()
        .build()
        .map_err(|_| "Cannot initialize MCP introspection")?;
    let challenge = format!(
        "Bearer resource_metadata=\"{}{METADATA}\", scope=\"mcp:read\"",
        resource.origin().ascii_serialization()
    );
    let remote = Arc::new(Remote {
        local: management.clone().with_state(app.clone()),
        app: app.clone(),
        client,
        resource,
        settings,
        secret,
        challenge,
        slots: tokio::sync::Semaphore::new(8),
    });
    let routes = Router::new()
        .route(METADATA, get(metadata))
        .route("/.well-known/oauth-protected-resource", get(metadata))
        .route("/mcp", post(rpc))
        .layer(DefaultBodyLimit::max(MAX_FRAME as usize))
        .with_state(remote);
    Ok(management.merge(routes))
}

async fn metadata(State(remote): State<Arc<Remote>>) -> Json<Value> {
    Json(
        json!({"resource":remote.resource.as_str(),"authorization_servers":[remote.settings.issuer],
        "bearer_methods_supported":["header"],"scopes_supported":["mcp:read","mcp:plan","mcp:apply"]}),
    )
}

#[derive(Deserialize)]
struct Claims {
    active: bool,
    iss: String,
    sub: String,
    aud: Value,
    scope: String,
    exp: i64,
    nbf: Option<i64>,
    token_type: Option<String>,
}

impl Remote {
    async fn claims(&self, token: &str) -> Result<Claims, StatusCode> {
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        let mut response = self
            .client
            .post(&self.settings.introspection_endpoint)
            .basic_auth(&self.settings.client_id, Some(&self.secret))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!(
                "token={}&token_type_hint=access_token",
                utf8_percent_encode(token, NON_ALPHANUMERIC)
            ))
            .send()
            .await
            .map_err(|_| unavailable)?;
        if response.status() != StatusCode::OK {
            return Err(unavailable);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| unavailable)? {
            if bytes.len() + chunk.len() > MAX_INTROSPECTION {
                return Err(unavailable);
            }
            bytes.extend_from_slice(&chunk);
        }
        let claims: Claims =
            serde_json::from_slice(&bytes).map_err(|_| StatusCode::UNAUTHORIZED)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| unavailable)?
            .as_secs() as i64;
        let audience = self.resource.as_str();
        let matches = claims.aud == audience
            || claims
                .aud
                .as_array()
                .is_some_and(|a| a.iter().any(|item| item == audience));
        if !claims.active
            || claims.iss != self.settings.issuer
            || !matches
            || claims.exp <= now
            || claims.nbf.is_some_and(|start| start > now)
            || claims
                .token_type
                .as_deref()
                .is_some_and(|kind| !kind.eq_ignore_ascii_case("Bearer"))
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if !claims
            .scope
            .split_ascii_whitespace()
            .any(|s| s == "mcp:read")
        {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(claims)
    }

    fn challenge(&self, status: StatusCode) -> Response {
        (
            status,
            [(header::WWW_AUTHENTICATE, self.challenge.as_str())],
        )
            .into_response()
    }
}
fn route(router: Router, actor: m::Actor) -> ManagementRoute {
    Arc::new(move |request| {
        let router = router.clone();
        let actor = actor.clone();
        Box::pin(async move {
            let Ok(mut request) = Request::<reqwest::Body>::try_from(request) else {
                return axum::http::Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(Vec::<u8>::new())
                    .unwrap()
                    .into();
            };
            request.extensions_mut().insert(Subject(actor));
            let response = router
                .oneshot(request.map(Body::new))
                .await
                .expect("infallible router");
            response
                .map(|body| reqwest::Body::wrap_stream(body.into_data_stream()))
                .into()
        })
    })
}
#[derive(Default)]
struct AgentSlots(
    std::sync::Mutex<std::collections::HashMap<String, std::sync::Weak<tokio::sync::Semaphore>>>,
);
impl AgentSlots {
    fn acquire(&self, actor: &m::Actor, limit: u8) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let m::Actor::Delegated(id) = actor else {
            return None;
        };
        let mut entries = self.0.lock().ok()?;
        entries.retain(|_, s| s.strong_count() > 0);
        let pool = entries
            .get(id)
            .and_then(std::sync::Weak::upgrade)
            .unwrap_or_else(|| {
                let pool = Arc::new(tokio::sync::Semaphore::new(limit.into()));
                entries.insert(id.clone(), Arc::downgrade(&pool));
                pool
            });
        pool.try_acquire_owned().ok()
    }
}
#[derive(Clone)]
struct Local {
    slots: Arc<AgentSlots>,
    database: pkgpod_sqlite::Database,
    api: Router,
    root: Url,
    client: reqwest::Client,
}
async fn local_rpc(
    State(local): State<Local>,
    auth: Option<axum::Extension<super::delegation::Authorized>>,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> Response {
    let Some(axum::Extension(super::delegation::Authorized(actor, policy))) = auth else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if policy.audience != "mcp" || headers.contains_key(header::ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let _permit;
    if input["method"] == "tools/call"
        && let Some(tool) = input["params"]["name"].as_str()
        && policy.tools.iter().any(|t| t == tool)
    {
        let Some(permit) = local
            .slots
            .acquire(&actor, policy.mcp_concurrency.unwrap_or(32))
        else {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [("retry-after", "1")],
                Json(m::Problem::new(
                    429,
                    "concurrency_limit",
                    "Wait for an active MCP call to finish".into(),
                    String::new(),
                )),
            )
                .into_response();
        };
        _permit = permit;
        let db = local.database.scoped(actor.clone());
        let tool = tool.to_owned();
        match tokio::task::spawn_blocking(move || db.record_tool(&tool)).await {
            Ok(Ok(())) => (),
            Ok(Err(e)) => return super::error::ApiError::from(e).into_response(),
            Err(e) => return super::error::internal(e).into_response(),
        }
    }
    let discover = input["method"] == "tools/list";
    let tools = Mcp::delegated(&policy);
    match tools
        .dispatch_http(
            local.root,
            local.client,
            route(local.api, actor),
            "mcp:read mcp:plan mcp:apply",
            input,
        )
        .await
    {
        Some(mut reply) if discover && reply["result"].is_object() => {
            reply["result"]["_meta"] = json!({"pkgpod/repositories":policy.repos,"pkgpod/prefixes":policy.prefixes,"pkgpod/packages":policy.packages,"pkgpod/callsPerMinute":policy.requests_per_minute,"pkgpod/idleSeconds":policy.idle_seconds,"pkgpod/utcHours":policy.mcp_utc_hours,"pkgpod/concurrency":policy.mcp_concurrency.unwrap_or(32)});
            Json(reply).into_response()
        }
        Some(reply) => Json(reply).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn rpc(State(remote): State<Arc<Remote>>, headers: HeaderMap, body: Bytes) -> Response {
    if headers
        .get(header::ORIGIN)
        .is_some_and(|value| value != remote.resource.origin().ascii_serialization().as_str())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.split_once(' '))
        .filter(|(kind, value)| kind.eq_ignore_ascii_case("Bearer") && !value.is_empty());
    let Some((_, token)) = token else {
        return remote.challenge(StatusCode::UNAUTHORIZED);
    };
    let Ok(_permit) = remote.slots.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let claims = match remote.claims(token).await {
        Ok(data) => data,
        Err(status) if status.is_client_error() => return remote.challenge(status),
        Err(status) => return status.into_response(),
    };
    let Some(binding) = remote
        .settings
        .accounts
        .iter()
        .find(|b| b.subject == claims.sub)
    else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let actor = m::Actor::Mcp {
        name: binding.user.clone(),
        expires_at: claims.exp,
    };
    if let Err(err) = remote.app.service(actor.clone()).query(|db| db.me()).await {
        return err.into_response();
    }
    if headers
        .get("mcp-protocol-version")
        .is_some_and(|v| v != PROTOCOL)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let has = |name: header::HeaderName, typ: &str| {
        headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|v| {
                v.split(';')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .eq_ignore_ascii_case(typ)
            })
    };
    if !has(header::CONTENT_TYPE, "application/json") {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    if !has(header::ACCEPT, "application/json") || !has(header::ACCEPT, "text/event-stream") {
        return StatusCode::NOT_ACCEPTABLE.into_response();
    }
    let Ok(input) = serde_json::from_slice::<Value>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}),
            ),
        )
            .into_response();
    };
    let root = remote.resource.join("/api/v1/").expect("constant API path");
    match binding
        .tools
        .dispatch_http(
            root,
            remote.client.clone(),
            route(remote.local.clone(), actor),
            &claims.scope,
            input,
        )
        .await
    {
        Some(reply) => Json(reply).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}
