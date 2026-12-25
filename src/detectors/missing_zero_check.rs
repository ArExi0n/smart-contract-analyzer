use crate::context::WorkspaceContext;
use crate::detectors::common::finding;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct MissingZeroCheckDetector;

impl Detector for MissingZeroCheckDetector {
    fn id(&self) -> &str {
        "ZERO-01"
    }
    fn title(&self) -> &str {
        "Missing Zero Address Check in Constructor"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "An address constructor parameter is stored without checking it is not the zero address; a zero address would permanently brick ownership or fund transfers."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if !func.is_constructor {
                continue;
            }
            let has_address_param = func
                .params
                .iter()
                .any(|p| p.type_name.to_lowercase().contains("address"));
            if !has_address_param {
                continue;
            }
            let has_zero_check = func.body_source.contains("address(0)")
                || func.body_source.contains("address(0x0)")
                || func.body_source.contains("address(0x00)");
            if has_zero_check {
                continue;
            }
            findings.push(finding(
                ctx,
                func,
                self.id(),
                self.title(),
                *self.severity(),
                *self.confidence(),
                "This constructor accepts an address parameter without verifying it is not address(0). Deploying with the zero address can lock the contract or send funds to an unrecoverable address.",
                None,
                "Require the address parameter to be non-zero, e.g. `require(owner != address(0))`.",
                Some("CWE-703"),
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
    fn flags_constructor_without_zero_check() {
        let c = ctx(
            "contract C { address public owner; constructor(address _owner) { owner = _owner; } }",
        );
        let findings = MissingZeroCheckDetector.detect(&c);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector_id, "ZERO-01");
    }

    #[test]
    fn allows_constructor_with_zero_check() {
        let c = ctx(
            "contract C { address public owner; constructor(address _owner) { require(_owner != address(0)); owner = _owner; } }",
        );
        assert!(MissingZeroCheckDetector.detect(&c).is_empty());
    }

    #[test]
    fn allows_constructor_without_address_param() {
        let c = ctx("contract C { uint256 public x; constructor(uint256 _x) { x = _x; } }");
        assert!(MissingZeroCheckDetector.detect(&c).is_empty());
    }
}
