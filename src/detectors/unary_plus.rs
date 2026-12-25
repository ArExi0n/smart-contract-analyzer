use crate::context::WorkspaceContext;
use crate::detectors::common;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct UnaryPlusDetector;

impl Detector for UnaryPlusDetector {
    fn id(&self) -> &str {
        "UNARY-01"
    }
    fn title(&self) -> &str {
        "Unary Plus in Assignment"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "`=+` is parsed as assignment of unary-plus (no-op), not `+=`; this is a common typo that silently fails to accumulate."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            let body = &func.body_source;
            // Find "=+" not preceded by '=' (i.e. not "==+").
            let mut found = false;
            for (i, _) in body.match_indices("=+") {
                let prev = if i == 0 {
                    None
                } else {
                    body[..i].chars().next_back()
                };
                if prev != Some('=') {
                    found = true;
                    break;
                }
            }
            if found {
                findings.push(common::finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some("=+"), "Use `+=` if accumulation was intended, or `= +x` with spacing if unary plus was intended.", Some("CWE-480"), None));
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
        UnaryPlusDetector.detect(&ctx)
    }
    #[test]
    fn flags_equals_plus_typo() {
        let src = "contract C { uint public x; function f(uint y) external { x =+y; } }";
        assert_eq!(detect(src).len(), 1);
    }
    #[test]
    fn ignores_equality_with_unary_plus() {
        let src = "contract C { function f(uint x, uint y) external pure returns (bool) { return x == +y; } }";
        assert!(detect(src).is_empty());
    }
}
