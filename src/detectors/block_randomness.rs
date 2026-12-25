use crate::context::WorkspaceContext;
use crate::detectors::common::finding;
use crate::detectors::common::{contract_of, first_match, inherits_any};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct BlockRandomnessDetector;

const PATTERNS: &[&str] = &[
    "block.timestamp",
    "blockhash(",
    "block.number",
    "block.difficulty",
    "block.prevrandao",
    "prevrandao",
];

impl Detector for BlockRandomnessDetector {
    fn id(&self) -> &str {
        "RAND-01"
    }
    fn title(&self) -> &str {
        "Block Data Used as Randomness"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Low
    }
    fn description(&self) -> &str {
        "Block variables such as block.timestamp, blockhash, block.number or prevrandao are predictable/manipulable by miners and validators and must not be used as a source of randomness."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            let Some(pat) = first_match(&func.body_source, PATTERNS) else {
                continue;
            };
            // Suppress when a VRF is involved (contract/base/body).
            let body_lower = func.body_source.to_lowercase();
            let is_vrf = body_lower.contains("vrf")
                || contract_of(ctx, func).is_some_and(|c| {
                    c.name.to_lowercase().contains("vrf") || inherits_any(c, &["VRF", "vrf"])
                });
            if is_vrf {
                continue;
            }
            let confidence = if pat == "block.timestamp" && !func.body_source.contains('%') {
                Confidence::Low
            } else {
                Confidence::Medium
            };
            findings.push(finding(
                ctx,
                func,
                self.id(),
                self.title(),
                *self.severity(),
                confidence,
                "This function derives a value from block data (`block.timestamp`/`blockhash`/`block.number`/`block.difficulty`/`prevrandao`). Such values are visible to and influenceable by block producers, so they are predictable seeds.",
                Some(pat),
                "Use a verifiable randomness source such as Chainlink VRF instead of block variables for randomness.",
                Some("CWE-338"),
                Some("SWC-120"),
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
    fn flags_block_timestamp_as_randomness() {
        let c = ctx(
            "contract C { function pick() public view returns (uint256) { return block.timestamp % 100; } }",
        );
        let findings = BlockRandomnessDetector.detect(&c);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector_id, "RAND-01");
    }

    #[test]
    fn allows_no_block_data() {
        let c = ctx(
            "contract C { function pick(uint256 seed) public pure returns (uint256) { return seed % 100; } }",
        );
        assert!(BlockRandomnessDetector.detect(&c).is_empty());
    }
}
