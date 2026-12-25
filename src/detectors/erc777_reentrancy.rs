use crate::context::WorkspaceContext;
use crate::detectors::common::{contains_any, contract_of, finding, inherits_any};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct Erc777ReentrancyDetector;

impl Detector for Erc777ReentrancyDetector {
    fn id(&self) -> &str {
        "TOKEN-02"
    }
    fn title(&self) -> &str {
        "ERC777 tokensReceived/tokensToSend reentrancy surface"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "ERC777 hooks (tokensReceived/tokensToSend) invoke recipient/sender callbacks during transfers, re-entering the caller before state is settled."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            let body_hit = contains_any(
                &func.body_source,
                &["ERC777", "tokensReceived", "tokensToSend", "IERC777"],
            );
            let contract_hit = contract_of(ctx, func)
                .map(|c| inherits_any(c, &["ERC777", "IERC777"]))
                .unwrap_or(false);
            if body_hit || contract_hit {
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some("ERC777"), "Apply checks-effects-interactions and a reentrancy guard around transfers involving ERC777 tokens.", Some("CWE-841"), Some("SWC-107")));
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
contract C is ERC777 {
    function tokensReceived(address from, uint256 amount) public { }
}
"###);
        assert!(
            !Erc777ReentrancyDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract C is ERC20 {
    function transfer(address to, uint256 amount) public {}
}
"###);
        assert!(
            Erc777ReentrancyDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
