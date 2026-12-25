use crate::context::{Mutability, WorkspaceContext};
use crate::detectors::common::{contains_any, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct LockedEtherDetector;

const EXIT_PATTERNS: &[&str] = &[
    "withdraw",
    ".transfer(",
    ".call{value",
    ".call(",
    ".send(",
    "transfer(",
];

impl Detector for LockedEtherDetector {
    fn id(&self) -> &str {
        "LOCKED-01"
    }
    fn title(&self) -> &str {
        "Locked Ether"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "This contract can receive Ether (payable/receive) but has no function that transfers Ether out, so deposited funds can become permanently locked."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (contract_idx, contract) in ctx.contracts.iter().enumerate() {
            let funcs: Vec<_> = ctx
                .functions
                .iter()
                .filter(|f| f.contract_idx == contract_idx)
                .collect();
            let payable_func = funcs
                .iter()
                .find(|f| f.mutability == Mutability::Payable || f.is_receive);
            let can_receive = payable_func.is_some() || contract.has_receive;
            if !can_receive {
                continue;
            }
            let has_exit = funcs
                .iter()
                .any(|f| contains_any(&f.body_source, EXIT_PATTERNS));
            if has_exit {
                continue;
            }
            if let Some(func) = payable_func {
                findings.push(finding(
                    ctx,
                    func,
                    self.id(),
                    self.title(),
                    *self.severity(),
                    *self.confidence(),
                    self.description(),
                    None,
                    "Add a withdrawal path (e.g. a guarded `withdraw` using `.transfer(` or `.call{value: ...}`) so Ether held by this contract can be recovered.",
                    Some("CWE-664"),
                    None,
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
    fn flags_payable_without_withdrawal() {
        let c = ctx(
            "contract C { uint256 public total; function deposit() public payable { total += msg.value; } }",
        );
        let findings = LockedEtherDetector.detect(&c);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector_id, "LOCKED-01");
    }

    #[test]
    fn allows_payable_with_withdrawal() {
        let c = ctx(
            "contract C { function deposit() public payable {} function withdraw() public { payable(msg.sender).transfer(address(this).balance); } }",
        );
        assert!(LockedEtherDetector.detect(&c).is_empty());
    }

    #[test]
    fn allows_non_payable_contract() {
        let c = ctx("contract C { uint256 public x; function set(uint256 v) public { x = v; } }");
        assert!(LockedEtherDetector.detect(&c).is_empty());
    }
}
