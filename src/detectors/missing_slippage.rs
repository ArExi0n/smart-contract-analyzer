use crate::context::WorkspaceContext;
use crate::detectors::common::{contains_any, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct MissingSlippageDetector;

impl Detector for MissingSlippageDetector {
    fn id(&self) -> &str {
        "DEFI-01"
    }
    fn title(&self) -> &str {
        "Swap without slippage protection"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "A swap is executed without an amountOutMin (minimum-output) bound, exposing the trade to sandwiching / MEV price manipulation."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            let body = &func.body_source;
            let is_swap = contains_any(body, &[".swap(", "swapExact", "exactOutput", "swap("]);
            if is_swap
                && !contains_any(
                    body,
                    &[
                        "amountOutMin",
                        "minAmountOut",
                        "amountOutMinimum",
                        "amountOutMin",
                    ],
                )
            {
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some("swap"), "Pass amountOutMin/minAmountOut derived from an oracle or expected price with a tolerance, and revert if unmet.", Some("CWE-347"), Some("SWC-114")));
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
interface IRouter { function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, address[] calldata path, address to, uint256 deadline) external returns (uint256[] memory); }
contract C {
    IRouter router;
    function trade(uint256 amountIn, address[] calldata path) public {
        router.swapExactTokensForTokens(amountIn, 0, path, msg.sender, block.timestamp);
    }
}
"###);
        assert!(
            !MissingSlippageDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
interface IRouter { function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, address[] calldata path, address to, uint256 deadline) external returns (uint256[] memory); }
contract C {
    IRouter router;
    function trade(uint256 amountIn, uint256 amountOutMin, address[] calldata path) public {
        router.swapExactTokensForTokens(amountIn, amountOutMin, path, msg.sender, block.timestamp);
    }
}
"###);
        assert!(
            MissingSlippageDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
