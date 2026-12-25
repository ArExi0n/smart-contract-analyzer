use crate::context::WorkspaceContext;
use crate::detectors::common::finding;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct DivisionBeforeMultiplyDetector;

/// Return the first statement/line containing `/` followed later by `*`.
fn offending_line(body: &str) -> Option<String> {
    for segment in body.split([';', '\n']) {
        // Strip a trailing line comment for analysis.
        let code = match segment.find("//") {
            Some(idx) => &segment[..idx],
            None => segment,
        };
        if code.contains("/*") || code.contains("*/") {
            continue;
        }
        let bytes: Vec<char> = code.chars().collect();
        for i in 0..bytes.len() {
            if bytes[i] != '/' {
                continue;
            }
            // Skip /=, // already stripped, /* handled above.
            if i + 1 < bytes.len()
                && (bytes[i + 1] == '=' || bytes[i + 1] == '/' || bytes[i + 1] == '*')
            {
                continue;
            }
            if bytes[i + 1..].iter().any(|&ch| ch == '*') {
                return Some(segment.trim().to_string());
            }
        }
    }
    None
}

impl Detector for DivisionBeforeMultiplyDetector {
    fn id(&self) -> &str {
        "PRECISION-01"
    }
    fn title(&self) -> &str {
        "Division Before Multiplication"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "Integer division before multiplication truncates the result, losing precision (e.g. `a / b * c` may compute 0 where `a * c / b` would not)."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if let Some(line) = offending_line(&func.body_source) {
                findings.push(finding(
                    ctx,
                    func,
                    self.id(),
                    self.title(),
                    *self.severity(),
                    *self.confidence(),
                    "Division is performed before multiplication in the same expression. Integer truncation at the division step loses precision that is not recovered by the subsequent multiplication.",
                    Some(&line),
                    "Multiply before dividing (e.g. `a * c / b`), or use higher-precision fixed-point arithmetic.",
                    Some("CWE-682"),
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

    fn ctx(src: &str) -> WorkspaceContext {
        let parsed = parse_solidity(src, Path::new("Test.sol")).expect("parse");
        WorkspaceContext::from_parsed_sources(&[parsed])
    }

    #[test]
    fn flags_division_then_multiplication() {
        let c = ctx(
            "contract C { function f(uint256 a, uint256 b, uint256 cc) public pure returns (uint256) { return a / b * cc; } }",
        );
        let findings = DivisionBeforeMultiplyDetector.detect(&c);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector_id, "PRECISION-01");
    }

    #[test]
    fn allows_multiplication_then_division() {
        let c = ctx(
            "contract C { function f(uint256 a, uint256 b, uint256 cc) public pure returns (uint256) { return a * cc / b; } }",
        );
        assert!(DivisionBeforeMultiplyDetector.detect(&c).is_empty());
    }
}
