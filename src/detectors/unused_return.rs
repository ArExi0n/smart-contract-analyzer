use crate::context::WorkspaceContext;
use crate::detectors::common;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct UnusedReturnDetector;

impl Detector for UnusedReturnDetector {
    fn id(&self) -> &str {
        "RETURN-01"
    }
    fn title(&self) -> &str {
        "Unused Return Value"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Low
    }
    fn description(&self) -> &str {
        "An external call's return value is discarded; failure may be silently ignored."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            for raw_line in func.body_source.lines() {
                let line = raw_line.trim();
                if !line.ends_with(';') || !line.contains('(') || !line.contains('.') {
                    continue;
                }
                if ["require", "if", "return", "emit"]
                    .iter()
                    .any(|p| line.starts_with(p))
                {
                    continue;
                }
                // SafeERC20 wrappers revert on failure; discarding their
                // bool is intentional, not a bug.
                if ["safeTransfer", "safeTransferFrom", "safeApprove", "forceApprove",
                    "safeIncreaseAllowance", "safeDecreaseAllowance"]
                    .iter()
                    .any(|p| line.contains(p))
                {
                    continue;
                }
                let dot = line.find('.').unwrap();
                if line[..dot].contains('=') {
                    continue;
                }
                findings.push(common::finding(
                    ctx,
                    func,
                    self.id(),
                    self.title(),
                    *self.severity(),
                    *self.confidence(),
                    self.description(),
                    Some(line),
                    "Check and handle the return value of the external call.",
                    Some("CWE-754"),
                    Some("SWC-123"),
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
    fn detect(src: &str) -> Vec<Finding> {
        let parsed = parse_solidity(src, Path::new("Test.sol")).expect("parse");
        let ctx = WorkspaceContext::from_parsed_sources(&[parsed]);
        UnusedReturnDetector.detect(&ctx)
    }
    #[test]
    fn flags_discarded_transfer_from_result() {
        let src = "interface IERC20 { function transferFrom(address,address,uint) external returns (bool); }\ncontract C { function f(address t, address from, address to) external {\nIERC20(t).transferFrom(from, to, 1);\n} }";
        assert_eq!(detect(src).len(), 1);
    }
    #[test]
    fn ignores_assigned_result() {
        let src = "interface IERC20 { function transferFrom(address,address,uint) external returns (bool); } contract C { function f(address t, address from, address to) external returns (bool) { bool ok = IERC20(t).transferFrom(from, to, 1); return ok; } }";
        assert!(detect(src).is_empty());
    }
}
