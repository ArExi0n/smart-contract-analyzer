use crate::context::WorkspaceContext;
use crate::detectors::common::{contract_of, finding, inherits_any};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct MissingDisableInitializersDetector;

impl Detector for MissingDisableInitializersDetector {
    fn id(&self) -> &str {
        "PROXY-02"
    }
    fn title(&self) -> &str {
        "Missing _disableInitializers() in constructor"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "Upgradeable contract has a constructor but never calls _disableInitializers(), leaving the implementation itself initializable."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if !func.is_constructor {
                continue;
            }
            let is_upgradeable = contract_of(ctx, func)
                .map(|c| inherits_any(c, &["Initializable", "Upgradeable"]))
                .unwrap_or(false);
            if !is_upgradeable {
                continue;
            }
            let disabled = ctx
                .functions
                .iter()
                .filter(|f| f.contract_idx == func.contract_idx)
                .any(|f| f.body_source.contains("_disableInitializers"));
            if !disabled {
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), None, "Call _disableInitializers() in the constructor of the implementation contract.", Some("CWE-862"), Some("SWC-124")));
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
contract Impl is Initializable {
    uint256 public value;
    constructor() {
        value = 1;
    }
    function initialize(uint256 v) public initializer { value = v; }
}
"###);
        assert!(
            !MissingDisableInitializersDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract Impl is Initializable {
    uint256 public value;
    constructor() {
        _disableInitializers();
    }
    function initialize(uint256 v) public initializer { value = v; }
}
"###);
        assert!(
            MissingDisableInitializersDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
