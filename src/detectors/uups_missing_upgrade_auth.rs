use crate::context::WorkspaceContext;
use crate::detectors::common::{contract_of, finding, inherits_any};
use crate::detectors::{Confidence, Detector, Finding, Severity};
use std::collections::HashSet;
pub struct UupsMissingUpgradeAuthDetector;

impl Detector for UupsMissingUpgradeAuthDetector {
    fn id(&self) -> &str {
        "PROXY-03"
    }
    fn title(&self) -> &str {
        "UUPS contract missing _authorizeUpgrade"
    }
    fn severity(&self) -> &Severity {
        &Severity::High
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "UUPSUpgradeable contract defines no _authorizeUpgrade override, so upgrade authorization is not explicitly guarded in this contract."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        let mut reported: HashSet<usize> = HashSet::new();
        for func in &ctx.functions {
            if reported.contains(&func.contract_idx) {
                continue;
            }
            let is_uups = contract_of(ctx, func)
                .map(|c| inherits_any(c, &["UUPSUpgradeable"]))
                .unwrap_or(false);
            if !is_uups {
                continue;
            }
            let has_auth = ctx
                .functions
                .iter()
                .filter(|f| f.contract_idx == func.contract_idx)
                .any(|f| f.name == "_authorizeUpgrade");
            if !has_auth {
                reported.insert(func.contract_idx);
                findings.push(finding(
                    ctx,
                    func,
                    self.id(),
                    self.title(),
                    *self.severity(),
                    *self.confidence(),
                    self.description(),
                    None,
                    "Override _authorizeUpgrade with an onlyOwner/access-control check.",
                    Some("CWE-862"),
                    Some("SWC-124"),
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
contract Impl is UUPSUpgradeable {
    uint256 public value;
    function doThing() public { value = 1; }
}
"###);
        assert!(
            !UupsMissingUpgradeAuthDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract Impl is UUPSUpgradeable {
    uint256 public value;
    function _authorizeUpgrade(address newImpl) internal override onlyOwner {}
    function doThing() public { value = 1; }
}
"###);
        assert!(
            UupsMissingUpgradeAuthDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
