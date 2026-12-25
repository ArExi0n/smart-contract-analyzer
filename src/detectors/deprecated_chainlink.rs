use crate::context::WorkspaceContext;
use crate::detectors::common::finding;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct DeprecatedChainlinkDetector;

impl Detector for DeprecatedChainlinkDetector {
    fn id(&self) -> &str {
        "ORACLE-02"
    }
    fn title(&self) -> &str {
        "Deprecated Chainlink latestAnswer() used"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "latestAnswer() is a deprecated Chainlink AggregatorV2 interface that does not expose round metadata for staleness/completeness checks."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if func.body_source.contains(".latestAnswer(") {
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some(".latestAnswer("), "Migrate to AggregatorV3Interface.latestRoundData() and validate updatedAt/answeredInRound.", Some("CWE-1104"), Some("SWC-105")));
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
contract Oracle {
    AggregatorV2V3Interface priceFeed;
    function getPrice() public view returns (int256) {
        return priceFeed.latestAnswer();
    }
}
"###);
        assert!(
            !DeprecatedChainlinkDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract Oracle {
    AggregatorV3Interface priceFeed;
    function getPrice() public view returns (int256) {
        (, int256 price, , , ) = priceFeed.latestRoundData();
        return price;
    }
}
"###);
        assert!(
            DeprecatedChainlinkDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
