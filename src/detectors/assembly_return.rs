use crate::context::WorkspaceContext;
use crate::detectors::common;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct AssemblyReturnDetector;

impl Detector for AssemblyReturnDetector {
    fn id(&self) -> &str {
        "ASM-01"
    }
    fn title(&self) -> &str {
        "Assembly `return` Without `leave`"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "Inline assembly uses `return(...)`, which exits the call frame immediately, bypassing Solidity-level cleanup/return handling; prefer `leave` with assigned return variables inside assembly."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if func.has_assembly
                && func.body_source.contains("return(")
                && !func.body_source.contains("leave")
            {
                findings.push(common::finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some("return("), "Assign assembly results to Solidity return variables and use `leave`, or ensure the early `return` is intentional.", Some("CWE-664"), None));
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
        AssemblyReturnDetector.detect(&ctx)
    }
    #[test]
    fn flags_assembly_return() {
        let src = "contract C { function f() external pure returns (uint) { assembly { return(0, 32) } } }";
        assert_eq!(detect(src).len(), 1);
    }
    #[test]
    fn ignores_assembly_with_leave() {
        let src = "contract C { function f() external pure returns (uint r) { assembly { r := 1 leave } } }";
        assert!(detect(src).is_empty());
    }
}
