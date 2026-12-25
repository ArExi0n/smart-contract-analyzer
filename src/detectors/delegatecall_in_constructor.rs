use crate::context::WorkspaceContext;
use crate::detectors::common::finding;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct DelegatecallInConstructorDetector;

impl Detector for DelegatecallInConstructorDetector {
    fn id(&self) -> &str {
        "PROXY-04"
    }
    fn title(&self) -> &str {
        "delegatecall in constructor"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "A delegatecall executed in the constructor runs library/logic code in the deploying contract context during construction."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if func.is_constructor && func.body_source.contains(".delegatecall(") {
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some(".delegatecall("), "Avoid delegatecall in constructors; if required, document the trust assumption and restrict the target.", Some("CWE-829"), Some("SWC-123")));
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
    constructor(address target) {
        target.delegatecall(abi.encodeWithSignature("init()"));
    }
}
"###);
        assert!(
            !DelegatecallInConstructorDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract C {
    function run(address target) public {
        target.delegatecall(abi.encodeWithSignature("init()"));
    }
}
"###);
        assert!(
            DelegatecallInConstructorDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
