use crate::context::WorkspaceContext;
use crate::detectors::common::{contains_any, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct Create2AddressReuseDetector;

impl Detector for Create2AddressReuseDetector {
    fn id(&self) -> &str {
        "EVM-02"
    }
    fn title(&self) -> &str {
        "CREATE2 contract with selfdestruct (address reuse)"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Low
    }
    fn description(&self) -> &str {
        "Contract uses CREATE2 while selfdestruct exists somewhere in the contract; a destroyed CREATE2 contract's address can be recreated with different bytecode."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if !contains_any(&func.body_source, &["create2(", "CREATE2"]) {
                continue;
            }
            let has_selfdestruct = ctx
                .functions
                .iter()
                .filter(|f| f.contract_idx == func.contract_idx)
                .any(|f| f.body_source.contains("selfdestruct"));
            if has_selfdestruct {
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some("create2("), "Avoid selfdestruct in CREATE2-deployed contracts, or account for address reuse/randomized salts.", Some("CWE-665"), Some("SWC-134")));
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
contract Factory {
    function deploy2(bytes memory code, bytes32 salt) public returns (address addr) {
        assembly { addr := create2(0, add(code, 0x20), mload(code), salt) }
        return addr;
    }
    function destroy(address payable target) public {
        selfdestruct(target);
    }
}
contract Child {}
"###);
        assert!(
            !Create2AddressReuseDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract Factory {
    function deploy2(bytes memory code, bytes32 salt) public returns (address addr) {
        assembly { addr := create2(0, add(code, 0x20), mload(code), salt) }
        return addr;
    }
}
"###);
        assert!(
            Create2AddressReuseDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
