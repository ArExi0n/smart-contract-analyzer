use crate::context::{Visibility, WorkspaceContext};
use crate::detectors::common::finding;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct DefaultVisibilityDetector;

impl Detector for DefaultVisibilityDetector {
    fn id(&self) -> &str {
        "VIS-01"
    }
    fn title(&self) -> &str {
        "Default Function Visibility"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "A function without an explicit visibility defaults to public, which may expose a function that was intended to be internal or private."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if func.visibility != Visibility::Default {
                continue;
            }
            if func.is_constructor || func.is_receive || func.is_fallback || func.is_modifier {
                continue;
            }
            if func.name.is_empty() {
                continue;
            }
            findings.push(finding(
                ctx,
                func,
                self.id(),
                self.title(),
                *self.severity(),
                *self.confidence(),
                "This function has no explicit visibility specifier, so it defaults to `public`. If it was intended to be internal/private, it is unintentionally exposed.",
                None,
                "Add an explicit visibility (`public`, `external`, `internal`, or `private`) to every function.",
                Some("CWE-1188"),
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
    fn flags_default_visibility() {
        let c = ctx("contract C { uint256 public x; function setx(uint256 v) { x = v; } }");
        let findings = DefaultVisibilityDetector.detect(&c);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector_id, "VIS-01");
    }

    #[test]
    fn allows_explicit_visibility() {
        let c = ctx("contract C { uint256 public x; function setx(uint256 v) public { x = v; } }");
        assert!(DefaultVisibilityDetector.detect(&c).is_empty());
    }

    #[test]
    fn allows_constructor_without_visibility() {
        let c = ctx("contract C { uint256 public x; constructor(uint256 v) { x = v; } }");
        assert!(DefaultVisibilityDetector.detect(&c).is_empty());
    }
}
