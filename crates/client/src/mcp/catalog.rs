// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

/// Generated from the dispatch table rather than a separately maintained list.
pub(super) fn catalog() -> Value {
    Value::Array(
        TOOLS
            .iter()
            .map(|tool| {
                json!({
                    "name":tool.0,"description":tool.1,"readOnly":tool.read_only(),
                    "administrative":tool.admin(),"delegatedAction":m::tool_permission(tool.0),
                    "inputSchema":tool.description(&[])["inputSchema"]
                })
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tool_contracts() {
        let mut names = std::collections::HashSet::new();
        let api = Api::new("http://127.0.0.1").unwrap();
        let scope = Session {
            api: &api,
            scope: Mcp::default(),
            phase: Phase::New,
        };
        let catalog = catalog();
        for tool in TOOLS {
            assert!(names.insert(tool.0));
            assert!(!tool.1.is_empty());
            if !tool.read_only() {
                assert!(
                    scope.disabled(tool.0),
                    "write tool enabled by default: {}",
                    tool.0
                );
            }
            if tool.admin() {
                assert!(m::tool_permission(tool.0).is_none());
            }
            for key in tool.2 {
                assert!(tool.description(&[])["inputSchema"]["properties"][key].is_object());
            }
        }
        assert_eq!(catalog.as_array().unwrap().len(), names.len());
    }
}
