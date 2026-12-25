use crate::context::WorkspaceContext;
use crate::detectors::common::{contains_any, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct MissingNonceDetector;

impl Detector for MissingNonceDetector {
    fn id(&self) -> &str {
        "CRYPTO-02"
    }
    fn title(&self) -> &str {
        "Signature verification without nonce (replay)"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "A signature is recovered/verified with no nonce or used-signature tracking, allowing the same signed message to be replayed."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            let body = &func.body_source;
            let verifies = contains_any(
                body,
                &["ecrecover(", "ECDSA.recover(", ".recover(", "verify("],
            );
            if verifies && !contains_any(body, &["nonce", "Nonce", "usedSignature", "nonceUsed"]) {
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some("ecrecover("), "Include a per-signer nonce (or used-signature mapping) in the signed payload and mark it used on verification.", Some("CWE-347"), Some("SWC-105")));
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
        require(signer != address(0));
        return signer == msg.sender;
    }
}
"###);
        assert!(
            !MissingNonceDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract C {
    mapping(address => uint256) public nonces;
    function verify(bytes32 hash, uint8 v, bytes32 r, bytes32 s, uint256 nonce) public returns (bool) {
        require(nonce == nonces[msg.sender], "bad nonce");
        nonces[msg.sender] = nonce + 1;
        address signer = ecrecover(hash, v, r, s);
        require(signer != address(0));
        return signer == msg.sender;
    }
}
"###);
        assert!(
            MissingNonceDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
