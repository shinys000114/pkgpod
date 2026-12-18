// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::display::localized;

#[derive(Clone, Debug, clap::Subcommand)]
pub(super) enum Action {
    /// Print all compiled tool schemas and their delegation requirements offline.
    Catalog,
    /// Print a client configuration. No secret is stored or printed.
    Configure {
        #[arg(value_parser=["codex","claude","claude-desktop","cursor","vscode","gemini","generic"])]
        client: String,
    },
    /// Test authentication and tool discovery without executing a tool.
    Doctor,
    /// Show the current endpoint and negotiated transport.
    Status,
    /// Print the effective tool schemas.
    Tools,
    /// List enabled tools and their write targets.
    Permissions,
    /// Initialize, ping and discover tools without changing a repository.
    Test,
}

impl Session<'_> {
    pub(super) async fn diagnose(
        &mut self,
        action: Action,
        delegated: bool,
        json: bool,
    ) -> Result<()> {
        if matches!(action, Action::Catalog) {
            return crate::display::print_json(&catalog::catalog());
        }
        if let Action::Configure { client } = action {
            let url = self
                .api
                .root
                .join("../../")
                .expect("API prefix")
                .to_string();
            let args = ["--server", &url, "mcp", "--stdio"];
            let descriptor = json!({"command":"pkgpod","args":args});
            let config = match client.as_str() {
                "codex" if !json => {
                    println!(
                        "[mcp_servers.pkgpod]\ncommand = \"pkgpod\"\nargs = {}\nenv_vars = [\"PKGPOD_TOKEN\", \"HTTPS_PROXY\", \"NO_PROXY\", \"SSL_CERT_FILE\"]",
                        json!(args)
                    );
                    return Ok(());
                }
                "codex" => {
                    json!({"mcp_servers":{"pkgpod":{"command":"pkgpod","args":args,"env_vars":["PKGPOD_TOKEN","HTTPS_PROXY","NO_PROXY","SSL_CERT_FILE"]}}})
                }
                "vscode" => {
                    json!({"servers":{"pkgpod":{"type":"stdio","command":"pkgpod","args":args,"env":{"PKGPOD_TOKEN":"${env:PKGPOD_TOKEN}"}}}})
                }
                "generic" => descriptor,
                _ => json!({"mcpServers":{"pkgpod":descriptor}}),
            };
            return crate::display::print_json(&config);
        }
        let mut tools = Vec::new();
        let mut metadata = Value::Null;
        if !delegated {
            self.account().await?;
        }
        for (id, method, params) in [
            (
                1,
                "initialize",
                json!({"protocolVersion":PROTOCOL,"capabilities":{},"clientInfo":{"name":"pkgpod-doctor","version":env!("CARGO_PKG_VERSION")}}),
            ),
            (0, "notifications/initialized", json!({})),
            (2, "ping", json!({})),
            (3, "tools/list", json!({})),
        ] {
            let mut req = json!({"jsonrpc":"2.0","method":method,"params":params});
            if id != 0 {
                req["id"] = json!(id);
            }
            let reply = if delegated {
                self.forward(&req).await?
            } else {
                self.dispatch(req).await
            };
            if id == 0 {
                continue;
            }
            let r = reply
                .filter(|r| r["id"] == id && r["result"].is_object())
                .ok_or_else(|| Error::protocol(format!("MCP {method} failed")))?;
            if id == 1 && r["result"]["protocolVersion"] != PROTOCOL {
                return Err(Error::protocol("Unexpected MCP protocol version"));
            }
            if id == 3 {
                tools = r["result"]["tools"]
                    .as_array()
                    .ok_or_else(|| Error::protocol("Missing tools"))?
                    .clone();
                metadata = r["result"]["_meta"].clone();
            }
        }
        let names: Vec<_> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        let mut writes = json!({});
        for t in &tools {
            if t["annotations"]["readOnlyHint"] != true {
                let p = &t["inputSchema"]["properties"];
                writes[t["name"].as_str().unwrap_or("unknown")] =
                    p.get("repo").unwrap_or(&p["channel"])["enum"].clone();
            }
        }
        let proxy = [
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
        ]
        .iter()
        .any(|s| std::env::var_os(s).is_some_and(|v| !v.is_empty()));
        let transport = if delegated {
            "stdio → /mcp/local"
        } else {
            "stdio → /api/v1"
        };
        let endpoint = self.api.root.origin().ascii_serialization();
        let report = match action {
            Action::Tools => json!({"tools":tools}),
            Action::Permissions => {
                json!({"tools":names,"writeScopes":writes,"delegation":metadata})
            }
            _ => {
                json!({"server":endpoint,"protocol":PROTOCOL,"transport":transport,"tls":self.api.root.scheme()=="https","authentication":"ok","proxyEnvironment":proxy,"toolCount":tools.len(),"tools":names,"writeScopes":writes,"delegation":metadata})
            }
        };
        if json {
            return crate::display::print_json(&report);
        }
        println!(
            "{}",
            localized("MCP connection verified", "MCP 연결 확인 완료")
        );
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("JSON value")
        );
        Ok(())
    }
}
