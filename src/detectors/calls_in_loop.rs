use crate::context::WorkspaceContext;
use crate::detectors::common::{contains_any, finding, first_match};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct CallsInLoopDetector;

const PATTERNS: &[&str] = &[
    ".call{",
    ".call(",
    ".delegatecall(",
    ".staticcall(",
    ".transfer(",
    "transferFrom(",
    ".send(",
];

impl Detector for CallsInLoopDetector {
    fn id(&self) -> &str {
        "LOOP-01"
    }
    fn title(&self) -> &str {
        "External Call in Loop"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "External calls inside loops can run out of gas or be exploited to drain funds through reentrancy as iterations repeat the call."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if !func.has_loops {
                continue;
            }
            if let Some(pat) = first_match(&func.body_source, PATTERNS) {
                findings.push(finding(
                    ctx,
                    func,
                    self.id(),
                    self.title(),
                    *self.severity(),
                    *self.confidence(),
                    "This function performs an external call inside a loop. Repeated external calls can exhaust gas, and a malicious callee may re-enter during iteration.",
                    Some(pat),
                    "Move external calls out of the loop where possible, use pull payments, or apply reentrancy guards and gas bounds.",
                    Some("CWE-400"),
                    Some("SWC-128"),
                ));
            } else if contains_any(&func.body_source, &[".call", ".transfer", "delegatecall"]) {
                // Fallback for call shapes not in the primary list.
                let pat = first_match(&func.body_source, &[".call", ".transfer", "delegatecall"])
                    .unwrap_or(".call");
                findings.push(finding(
                    ctx,
                    func,
                    self.id(),
                    self.title(),
                    *self.severity(),
                    *self.confidence(),
                    "This function performs an external call inside a loop. Repeated external calls can exhaust gas, and a malicious callee may re-enter during iteration.",
                    Some(pat),
                    "Move external calls out of the loop where possible, use pull payments, or apply reentrancy guards and gas bounds.",
                    Some("CWE-400"),
                    Some("SWC-128"),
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
    fn flags_external_call_in_loop() {
        let c = ctx(
            "contract C { function f(address[] calldata a) public { for (uint i=0;i<a.length;i++) { payable(a[i]).transfer(1); } } }",
        );
        assert_eq!(CallsInLoopDetector.detect(&c).len(), 1);
        assert_eq!(CallsInLoopDetector.detect(&c)[0].detector_id, "LOOP-01");
        assert_eq!(CallsInLoopDetector.detect(&c)[0].severity, Severity::Medium);
    }

    #[test]
    fn allows_loop_without_external_call() {
        let c = ctx(
            "contract C { uint256 public s; function f() public { for (uint i=0;i<3;i++) { s += i; } } }",
        );
        assert!(CallsInLoopDetector.detect(&c).is_empty());
    }

    #[test]
    fn allows_external_call_outside_loop() {
        let c = ctx("contract C { function f(address a) public { payable(a).transfer(1); } }");
        assert!(CallsInLoopDetector.detect(&c).is_empty());
    }
}
