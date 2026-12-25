use crate::context::WorkspaceContext;
use crate::detectors::common::finding;
use crate::detectors::{Confidence, Detector, Finding, Severity};
use std::collections::HashSet;
pub struct Push0CompatibilityDetector;

impl Detector for Push0CompatibilityDetector {
    fn id(&self) -> &str {
        "EVM-01"
    }
    fn title(&self) -> &str {
        "PUSH0 requires Shanghai (pragma >= 0.8.20)"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "Solidity >= 0.8.20 emits the PUSH0 opcode by default, which reverts on pre-Shanghai chains/EVMs that do not support it."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        let mut flagged_sources: HashSet<usize> = HashSet::new();
        for func in &ctx.functions {
            if flagged_sources.contains(&func.source_idx) {
                continue;
            }
            let Some(src) = ctx.sources.get(func.source_idx) else {
                continue;
            };
            let from_pragmas = src
                .pragmas
                .iter()
                .any(|p| parse_version(&p.version_req) >= (0, 8, 20));
            let from_source = src
                .source
                .split("pragma solidity")
                .nth(1)
                .map(|rest| parse_version(rest.split(';').next().unwrap_or("")) >= (0, 8, 20))
                .unwrap_or(false);
            let version_ok = from_pragmas || from_source;
            if version_ok {
                flagged_sources.insert(func.source_idx);
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), None, "Pin pragma < 0.8.20 or deploy only to Shanghai-or-later chains; consider viaIR/shanghai evm-version explicitly.", Some("CWE-1104"), Some("SWC-134")));
            }
        }
        findings
    }
}

fn parse_version(req: &str) -> (u64, u64, u64) {
    let mut nums: Vec<u64> = Vec::new();
    let mut cur = String::new();
    for ch in req.chars().chain(std::iter::once('.')) {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else if !cur.is_empty() {
            if let Ok(n) = cur.parse::<u64>() {
                nums.push(n);
            }
            cur.clear();
            if nums.len() >= 3 {
                break;
            }
        }
    }
    (
        nums.first().copied().unwrap_or(0),
        nums.get(1).copied().unwrap_or(0),
        nums.get(2).copied().unwrap_or(0),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::parse_solidity;
    use std::path::Path;
    fn ctx(src: &str) -> WorkspaceContext {
        let parsed = parse_solidity(src, Path::new("Test.sol")).expect("parse");
        let mut c = WorkspaceContext::from_parsed_sources(std::slice::from_ref(&parsed));
        // Base from_parsed_sources does not populate ctx.sources; do it here so pragma is visible.
        c.sources.push(parsed);
        c
    }
    #[test]
    fn positive() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract C {
    function f() public pure returns (uint256) { return 1; }
}
"###);
        assert!(
            !Push0CompatibilityDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.19;
contract C {
    function f() public pure returns (uint256) { return 1; }
}
"###);
        assert!(
            Push0CompatibilityDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
