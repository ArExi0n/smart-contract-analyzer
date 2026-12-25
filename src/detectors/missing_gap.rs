use crate::context::WorkspaceContext;
use crate::detectors::common::{finding, inherits_any};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct MissingGapDetector;

const UPGRADEABLE_BASES: &[&str] = &[
    "Upgradeable",
    "upgradeable",
    "Initializable",
    "UUPSUpgradeable",
    "ERC1967Upgrade",
];

impl Detector for MissingGapDetector {
    fn id(&self) -> &str {
        "GAP-01"
    }
    fn title(&self) -> &str {
        "Missing __gap Storage Gap"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "An upgradeable contract without a `__gap` storage array risks storage slot collisions when new state variables are added in an upgraded version."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for contract in &ctx.contracts {
            if !inherits_any(contract, UPGRADEABLE_BASES) {
                continue;
            }
            let has_gap = contract
                .state_variables
                .iter()
                .any(|&idx| ctx.state_vars.get(idx).is_some_and(|v| v.name == "__gap"));
            if has_gap {
                continue;
            }
            let Some(func) = contract
                .functions
                .first()
                .and_then(|&idx| ctx.functions.get(idx))
            else {
                continue;
            };
            findings.push(finding(
                ctx,
                func,
                self.id(),
                self.title(),
                *self.severity(),
                *self.confidence(),
                "This upgradeable contract has no `__gap` reserved storage. Adding state variables in a future upgrade can shift storage slots and corrupt existing data.",
                None,
                "Reserve storage with a gap, e.g. `uint256[50] private __gap;`.",
                Some("CWE-664"),
                None,
            ));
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
    fn flags_upgradeable_without_gap() {
        let c =
            ctx("contract C is Initializable { uint256 public x; function f() public { x = 1; } }");
        let findings = MissingGapDetector.detect(&c);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector_id, "GAP-01");
    }

    #[test]
    fn allows_upgradeable_with_gap() {
        let c = ctx(
            "contract C is Initializable { uint256 public x; uint256[50] private __gap; function f() public { x = 1; } }",
        );
        assert!(MissingGapDetector.detect(&c).is_empty());
    }

    #[test]
    fn allows_non_upgradeable_without_gap() {
        let c = ctx("contract C { uint256 public x; function f() public { x = 1; } }");
        assert!(MissingGapDetector.detect(&c).is_empty());
    }
}
