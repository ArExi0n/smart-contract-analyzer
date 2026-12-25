use crate::context::WorkspaceContext;
use crate::detectors::common;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct MultipleConstructorsDetector;

impl Detector for MultipleConstructorsDetector {
    fn id(&self) -> &str {
        "CTOR-01"
    }
    fn title(&self) -> &str {
        "Multiple Constructors"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "A contract declares more than one constructor; only one can be effective and the others indicate dead or ambiguous initialization logic."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for contract in &ctx.contracts {
            let ctors: Vec<_> = contract
                .functions
                .iter()
                .filter_map(|&i| ctx.functions.get(i))
                .filter(|f| f.is_constructor)
                .collect();
            for func in ctors.iter().skip(1) {
                findings.push(common::finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), None, "Keep a single constructor and move alternative initialization into an explicit initializer function.", Some("CWE-665"), None));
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
    fn detect(src: &str) -> Vec<Finding> {
        let parsed = parse_solidity(src, Path::new("Test.sol")).expect("parse");
        let ctx = WorkspaceContext::from_parsed_sources(&[parsed]);
        MultipleConstructorsDetector.detect(&ctx)
    }
    #[test]
    fn flags_second_constructor() {
        let src = "contract C { constructor() {} constructor(uint x) {} }";
        assert_eq!(detect(src).len(), 1);
    }
    #[test]
    fn ignores_single_constructor() {
        let src = "contract C { constructor() {} function f() external {} }";
        assert!(detect(src).is_empty());
    }
}
