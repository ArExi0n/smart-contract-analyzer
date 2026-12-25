use crate::context::WorkspaceContext;
use crate::detectors::common::finding;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct CostlyLoopSloadDetector;

impl Detector for CostlyLoopSloadDetector {
    fn id(&self) -> &str {
        "GAS-01"
    }
    fn title(&self) -> &str {
        "State variable read inside loop (SLOAD in loop)"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Low
    }
    fn description(&self) -> &str {
        "A loop body reads a contract state variable on every iteration, paying an SLOAD per iteration instead of caching it in memory."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if !func.has_loops {
                continue;
            }
            let loop_pos = func
                .body_source
                .find("for")
                .or_else(|| func.body_source.find("while"))
                .unwrap_or(0);
            let has_sload = ctx
                .state_vars
                .iter()
                .filter(|v| v.contract_idx == func.contract_idx && !v.name.is_empty())
                .any(|v| func.body_source[loop_pos..].contains(&v.name));
            if has_sload {
                findings.push(finding(
                    ctx,
                    func,
                    self.id(),
                    self.title(),
                    *self.severity(),
                    *self.confidence(),
                    self.description(),
                    Some("for"),
                    "Cache state variables in a local/memory variable before the loop.",
                    Some("CWE-400"),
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
    fn positive() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract C {
    uint256 public total;
    function sum(uint256[] calldata xs) public view returns (uint256 acc) {
        for (uint256 i = 0; i < xs.length; i++) {
            acc += xs[i] * total;
        }
        return acc;
    }
}
"###);
        assert!(
            !CostlyLoopSloadDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract C {
    uint256 public total;
    function sum(uint256[] calldata xs) public pure returns (uint256 acc) {
        for (uint256 i = 0; i < xs.length; i++) {
            acc += xs[i] * 2;
        }
        return acc;
    }
    function getTotal() public view returns (uint256) { return total; }
}
"###);
        assert!(
            CostlyLoopSloadDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
