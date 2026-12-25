use crate::context::WorkspaceContext;
use crate::detectors::common::{contains_any, contract_of, finding, inherits_any};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct FirstDepositorDetector;

impl Detector for FirstDepositorDetector {
    fn id(&self) -> &str {
        "DEFI-03"
    }
    fn title(&self) -> &str {
        "ERC4626 first-depositor (inflation) attack surface"
    }
    fn severity(&self) -> &Severity {
        &Severity::High
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "Vault deposit mints shares based on totalAssets/supply without virtual-shares/decimals-offset protection; the first depositor can inflate the share price to steal later deposits."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            let body = &func.body_source;
            let is_deposit = func.name.contains("deposit")
                || body.contains("deposit(")
                || body.contains(".deposit(");
            if !is_deposit {
                continue;
            }
            let contract_hit = contract_of(ctx, func)
                .map(|c| inherits_any(c, &["ERC4626"]))
                .unwrap_or(false);
            // Vault signal must be ERC4626-specific: a mere `deposit` name/function
            // is not enough (plain escrows define deposit too).
            const VAULT_MARKERS: [&str; 4] = [
                "ERC4626",
                "totalAssets",
                "convertToShares",
                "convertToAssets",
            ];
            let body_hit = contains_any(body, &VAULT_MARKERS);
            // Vault membership may be in sibling functions of the same contract.
            let sibling_hit = ctx
                .functions
                .iter()
                .filter(|f| f.contract_idx == func.contract_idx)
                .any(|f| contains_any(&f.body_source, &VAULT_MARKERS));
            if !(contract_hit || body_hit || sibling_hit) {
                continue;
            }
            let guarded = ctx
                .functions
                .iter()
                .filter(|f| f.contract_idx == func.contract_idx)
                .any(|f| {
                    contains_any(&f.body_source, &["virtual", "_decimalsOffset", "+ 1", "+1"])
                });
            if !guarded {
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some("deposit"), "Use virtual shares/assets (OZ ERC4626 decimals offset) or seed initial liquidity so the first-depositor inflation attack is unprofitable.", Some("CWE-682"), Some("SWC-114")));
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
contract Vault is ERC4626 {
    function deposit(uint256 assets, address receiver) public returns (uint256 shares) {
        shares = assets * totalSupply() / totalAssets();
        return shares;
    }
}
"###);
        assert!(
            !FirstDepositorDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract Vault is ERC4626 {
    uint256 internal constant _decimalsOffset = 3;
    function deposit(uint256 assets, address receiver) public returns (uint256 shares) {
        shares = assets + _decimalsOffset;
        return shares;
    }
}
"###);
        assert!(
            FirstDepositorDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
