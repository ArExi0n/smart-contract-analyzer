use crate::context::WorkspaceContext;
use crate::detectors::common;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct BooleanConstantComparisonDetector;

impl Detector for BooleanConstantComparisonDetector {
    fn id(&self) -> &str {
        "QUALITY-01"
    }
    fn title(&self) -> &str {
        "Comparison With Boolean Constant"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "Comparing a boolean to `true`/`false` is redundant and reduces readability; use the value (or its negation) directly."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        let patterns = ["== true", "== false", "!= true", "!= false"];
        for func in &ctx.functions {
            let normalized: String = func
                .body_source
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if let Some(needle) = common::first_match(&normalized, &patterns) {
                // Prefer needle as written in original body for location; fall back to func line.
                let orig = patterns
                    .iter()
                    .find(|p| func.body_source.contains(**p))
                    .copied();
                findings.push(common::finding(
                    ctx,
                    func,
                    self.id(),
                    self.title(),
                    *self.severity(),
                    *self.confidence(),
                    self.description(),
                    orig.or(Some(needle)),
                    "Use the boolean expression directly (or `!expr` for the negated case).",
                    Some("CWE-571"),
                    None,
                ));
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
        BooleanConstantComparisonDetector.detect(&ctx)
    }
    #[test]
    fn flags_equals_true() {
        let src = "contract C { function f(bool ok) external pure returns (bool) { return ok == true; } }";
        assert_eq!(detect(src).len(), 1);
    }
    #[test]
    fn ignores_direct_boolean() {
        let src = "contract C { function f(bool ok) external pure returns (bool) { return ok; } }";
        assert!(detect(src).is_empty());
    }
}
