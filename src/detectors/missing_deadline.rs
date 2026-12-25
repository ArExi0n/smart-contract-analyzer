use crate::context::WorkspaceContext;
use crate::detectors::common::{contains_any, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct MissingDeadlineDetector;

impl Detector for MissingDeadlineDetector {
    fn id(&self) -> &str {
        "DEFI-02"
    }
    fn title(&self) -> &str {
        "Swap without deadline"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "A swap is executed without a deadline bound, so a pending transaction can be executed later at a stale, manipulated price."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            let body = &func.body_source;
            let is_swap = contains_any(body, &[".swap(", "swapExact", "exactOutput", "swap("]);
            if is_swap && !body.contains("deadline") {
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some("swap"), "Pass a deadline (e.g. block.timestamp + MAX_SLIPPAGE_WINDOW) to the swap call.", Some("CWE-347"), Some("SWC-114")));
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
    fn positive() {
        let c = ctx(r###"pragma solidity ^0.8.20;
interface IRouter { function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, address[] calldata path, address to) external returns (uint256[] memory); }
contract C {
    IRouter router;
    function trade(uint256 amountIn, uint256 amountOutMin, address[] calldata path) public {
        router.swapExactTokensForTokens(amountIn, amountOutMin, path, msg.sender);
    }
}
"###);
        assert!(
            !MissingDeadlineDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
interface IRouter { function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, address[] calldata path, address to, uint256 deadline) external returns (uint256[] memory); }
contract C {
    IRouter router;
    function trade(uint256 amountIn, uint256 amountOutMin, address[] calldata path, uint256 deadline) public {
        router.swapExactTokensForTokens(amountIn, amountOutMin, path, msg.sender, deadline);
    }
}
"###);
        assert!(
            MissingDeadlineDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
