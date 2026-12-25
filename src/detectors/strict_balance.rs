use crate::context::WorkspaceContext;
use crate::detectors::common::finding;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct StrictBalanceDetector;

fn offending_needle(body: &str) -> Option<String> {
    for segment in body.split([';', '\n']) {
        if !segment.contains("address(this).balance") {
            continue;
        }
        // `>` alone catches both `>` and `>=`; `==` is exact-equality.
        if segment.contains("==") || segment.contains('>') {
            return Some(segment.trim().to_string());
        }
    }
    None
}

impl Detector for StrictBalanceDetector {
    fn id(&self) -> &str {
        "BALANCE-01"
    }
    fn title(&self) -> &str {
        "Strict Balance Equality Comparison"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "Comparing `address(this).balance` with `==` (or strict `>`) assumes an exact Ether balance, which breaks when Ether is force-sent via selfdestruct or coinbase payments."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if let Some(needle) = offending_needle(&func.body_source) {
                findings.push(finding(
                    ctx,
                    func,
                    self.id(),
                    self.title(),
                    *self.severity(),
                    *self.confidence(),
                    "This function compares `address(this).balance` using `==` or `>`/`>=`. The contract's balance can be increased without its consent (e.g. via selfdestruct), so exact/strict balance assumptions can permanently fail.",
                    Some(&needle),
                    "Track deposits in internal accounting variables instead of comparing against `address(this).balance`.",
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
    fn flags_strict_balance_equality() {
        let c = ctx(
            "contract C { function f() public payable { require(address(this).balance == 1 ether); } }",
        );
        let findings = StrictBalanceDetector.detect(&c);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector_id, "BALANCE-01");
    }

    #[test]
    fn allows_plain_balance_read() {
        let c = ctx(
            "contract C { function f() public view returns (uint256) { return address(this).balance; } }",
        );
        assert!(StrictBalanceDetector.detect(&c).is_empty());
    }
}
