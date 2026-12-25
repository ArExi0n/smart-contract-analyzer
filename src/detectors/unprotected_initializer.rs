use crate::context::Visibility;
use crate::context::WorkspaceContext;
use crate::detectors::common::{finding, has_modifier};
use crate::detectors::{Confidence, Detector, Finding, Severity};
pub struct UnprotectedInitializerDetector;

impl Detector for UnprotectedInitializerDetector {
    fn id(&self) -> &str {
        "PROXY-01"
    }
    fn title(&self) -> &str {
        "Unprotected initializer function"
    }
    fn severity(&self) -> &Severity {
        &Severity::High
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "A public/external function whose name contains 'initialize' lacks the initializer modifier, so anyone can (re)initialize the contract."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if func.name.contains("initialize")
                && matches!(func.visibility, Visibility::Public | Visibility::External)
                && !has_modifier(func, &["initializer"])
            {
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), None, "Add the initializer modifier (and onlyOwner where appropriate) or make the function internal.", Some("CWE-862"), Some("SWC-124")));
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
contract Proxy {
    uint256 public value;
    function initialize(uint256 v) public {
        value = v;
    }
}
"###);
        assert!(
            !UnprotectedInitializerDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract Proxy {
    uint256 public value;
    function initialize(uint256 v) public initializer {
        value = v;
    }
}
"###);
        assert!(
            UnprotectedInitializerDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
