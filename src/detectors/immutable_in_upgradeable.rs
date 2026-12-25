use crate::context::WorkspaceContext;
use crate::detectors::common::{contract_of, finding, inherits_any};
use crate::detectors::{Confidence, Detector, Finding, Severity};
use std::collections::HashSet;
pub struct ImmutableInUpgradeableDetector;

impl Detector for ImmutableInUpgradeableDetector {
    fn id(&self) -> &str {
        "PROXY-05"
    }
    fn title(&self) -> &str {
        "Immutable variable in upgradeable contract"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "An immutable state variable in an upgradeable contract is baked into the implementation bytecode and cannot be changed by upgrades (and is absent in proxy context semantics)."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        let mut reported: HashSet<usize> = HashSet::new();
        for func in &ctx.functions {
            if reported.contains(&func.contract_idx) {
                continue;
            }
            let is_upgradeable = contract_of(ctx, func)
                .map(|c| {
                    inherits_any(
                        c,
                        &[
                            "Initializable",
                            "Upgradeable",
                            "UUPSUpgradeable",
                            "TransparentUpgradeable",
                        ],
                    )
                })
                .unwrap_or(false);
            if !is_upgradeable {
                continue;
            }
            let has_immutable = ctx
                .state_vars
                .iter()
                .any(|v| v.contract_idx == func.contract_idx && v.is_immutable);
            if has_immutable {
                reported.insert(func.contract_idx);
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), None, "Use a regular storage variable set in initialize() instead of immutable in upgradeable contracts.", Some("CWE-665"), Some("SWC-124")));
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
    uint256 public immutable limit;
    constructor(uint256 lim) { limit = lim; }
    function doThing() public {}
}
"###);
        assert!(
            !ImmutableInUpgradeableDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract Impl {
    uint256 public immutable limit;
    constructor(uint256 lim) { limit = lim; }
    function doThing() public {}
}
"###);
        assert!(
            ImmutableInUpgradeableDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
