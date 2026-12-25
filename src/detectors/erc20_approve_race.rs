use crate::context::WorkspaceContext;
use crate::detectors::common::{contains_any, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct Erc20ApproveRaceDetector;

impl Detector for Erc20ApproveRaceDetector {
    fn id(&self) -> &str {
        "TOKEN-01"
    }
    fn title(&self) -> &str {
        "ERC20 approve race condition"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "approve() is called without first resetting the allowance to 0, enabling the spender to spend both old and new allowances (front-running race)."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            let body = &func.body_source;
            if body.contains(".approve(")
                && !contains_any(body, &[", 0)", "approve(address(0)", "approve(0"])
            {
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some(".approve("), "Set approve(spender, 0) before setting a non-zero allowance, or use increaseAllowance/decreaseAllowance.", Some("CWE-862"), Some("SWC-107")));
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
interface IERC20 { function approve(address spender, uint256 amount) external returns (bool); }
contract C {
    IERC20 token;
    function setAllowance(address spender, uint256 amount) public {
        token.approve(spender, amount);
    }
}
"###);
        assert!(
            !Erc20ApproveRaceDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
interface IERC20 { function approve(address spender, uint256 amount) external returns (bool); }
contract C {
    IERC20 token;
    function setAllowance(address spender, uint256 amount) public {
        token.approve(spender, 0);
        token.approve(spender, amount);
    }
}
"###);
        assert!(
            Erc20ApproveRaceDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
