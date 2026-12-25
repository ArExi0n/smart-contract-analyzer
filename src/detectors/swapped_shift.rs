use crate::context::WorkspaceContext;
use crate::detectors::common;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct SwappedShiftDetector;

impl Detector for SwappedShiftDetector {
    fn id(&self) -> &str {
        "SHIFT-01"
    }
    fn title(&self) -> &str {
        "Assembly Shift Operand Order"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Low
    }
    fn description(&self) -> &str {
        "Yul `shl`/`shr` take (shift, value) — the reverse of Solidity's `value << shift`. Swapped operands silently produce wrong results; verify argument order."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if !func.has_assembly {
                continue;
            }
            if let Some(needle) = common::first_match(&func.body_source, &["shl(", "shr("]) {
                findings.push(common::finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some(needle), "Confirm the first argument is the shift amount and the second is the value: `shl(shift, value)`.", Some("CWE-682"), None));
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
        SwappedShiftDetector.detect(&ctx)
    }
    #[test]
    fn flags_assembly_shift() {
        let src = "contract C { function f(uint v) external pure returns (uint r) { assembly { r := shl(8, v) } } }";
        assert_eq!(detect(src).len(), 1);
    }
    #[test]
    fn ignores_solidity_shift() {
        let src =
            "contract C { function f(uint v) external pure returns (uint) { return v << 8; } }";
        assert!(detect(src).is_empty());
    }
}
