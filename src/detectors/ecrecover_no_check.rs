use crate::context::WorkspaceContext;
use crate::detectors::common::finding;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct EcrecoverNoCheckDetector;

impl Detector for EcrecoverNoCheckDetector {
    fn id(&self) -> &str {
        "CRYPTO-01"
    }
    fn title(&self) -> &str {
        "ecrecover result not checked for address(0)"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "ecrecover() can return address(0) for invalid signatures; without an explicit check such a signature may authenticate as the zero address."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if func.body_source.contains("ecrecover(") && !func.body_source.contains("address(0)") {
                findings.push(finding(
                    ctx,
                    func,
                    self.id(),
                    self.title(),
                    *self.severity(),
                    *self.confidence(),
                    self.description(),
                    Some("ecrecover("),
                    "Require the recovered signer != address(0) before trusting ecrecover.",
                    Some("CWE-347"),
                    Some("SWC-105"),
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
    function verify(bytes32 hash, uint8 v, bytes32 r, bytes32 s) public pure returns (bool) {
        address signer = ecrecover(hash, v, r, s);
        return signer == msg.sender;
    }
}
"###);
        assert!(
            !EcrecoverNoCheckDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract C {
    function verify(bytes32 hash, uint8 v, bytes32 r, bytes32 s) public pure returns (bool) {
        address signer = ecrecover(hash, v, r, s);
        require(signer != address(0), "invalid sig");
        return signer == msg.sender;
    }
}
"###);
        assert!(
            EcrecoverNoCheckDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
