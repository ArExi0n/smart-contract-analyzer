use crate::context::WorkspaceContext;
use crate::detectors::common;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct StructMappingDeleteDetector;

impl Detector for StructMappingDeleteDetector {
    fn id(&self) -> &str {
        "STRUCT-01"
    }
    fn title(&self) -> &str {
        "delete on Mapping/Struct Storage"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Low
    }
    fn description(&self) -> &str {
        "`delete` clears storage but may leave stale references or break invariants relying on the deleted entry; review that deletion is intended and complete."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            for (pos, _) in func.body_source.match_indices("delete ") {
                let rest = &func.body_source[pos + "delete ".len()..];
                let ident: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if ident.is_empty() {
                    continue;
                }
                let needle = format!("delete {ident}");
                findings.push(common::finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some(&needle), "Confirm the deleted entry is fully cleared and no stale struct fields remain referenced.", Some("CWE-664"), None));
            }
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::parse_solidity;
    use std::path::Path;
    fn detect(src: &str) -> Vec<Finding> {
        let parsed = parse_solidity(src, Path::new("Test.sol")).expect("parse");
        let ctx = WorkspaceContext::from_parsed_sources(&[parsed]);
        StructMappingDeleteDetector.detect(&ctx)
    }
    #[test]
    fn flags_delete_usage() {
        let src = "contract C { mapping(address => uint) public balances; function f(address a) external { delete balances[a]; } }";
        assert_eq!(detect(src).len(), 1);
    }
    #[test]
    fn ignores_no_delete() {
        let src = "contract C { mapping(address => uint) public balances; function f(address a) external { balances[a] = 0; } }";
        assert!(detect(src).is_empty());
    }
}
