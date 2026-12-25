use crate::context::WorkspaceContext;
use crate::detectors::common::finding;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct HardcodedGasDetector;

impl Detector for HardcodedGasDetector {
    fn id(&self) -> &str {
        "GAS-02"
    }
    fn title(&self) -> &str {
        "Hardcoded gas in low-level call"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "A low-level call forwards an explicit numeric gas stipend; hard-coded values break when gas costs change and can starve the callee."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            let body = &func.body_source;
            let mut needle: Option<&str> = None;
            let mut search_from = 0usize;
            while let Some(rel) = body[search_from..].find("gas:") {
                let idx = search_from + rel;
                let after = body[idx + 4..].trim_start();
                if after
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
                    && body[..idx].contains(".call")
                {
                    needle = Some("gas:");
                    break;
                }
                search_from = idx + 4;
            }
            if needle.is_some() {
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), needle, "Forward all remaining gas (omit the gas stipend) or derive the stipend from a measured/parameter value.", Some("CWE-400"), Some("SWC-134")));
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
    function pay(address payable to, uint256 amount) public {
        (bool ok, ) = to.call{gas: 50000, value: amount}("");
        require(ok);
    }
}
"###);
        assert!(
            !HardcodedGasDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract C {
    function pay(address payable to, uint256 amount, uint256 gasAmount) public {
        (bool ok, ) = to.call{gas: gasAmount, value: amount}("");
        require(ok);
    }
}
"###);
        assert!(
            HardcodedGasDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
