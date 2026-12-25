use crate::context::WorkspaceContext;
use crate::detectors::common::{contains_any, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct OracleStalenessDetector;

impl Detector for OracleStalenessDetector {
    fn id(&self) -> &str {
        "ORACLE-01"
    }
    fn title(&self) -> &str {
        "Oracle price staleness not checked"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "latestRoundData() is consumed without checking updatedAt freshness or answeredInRound completeness; a stale round can be used as a current price."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            let body = &func.body_source;
            if !body.contains("latestRoundData(") {
                continue;
            }
            let has_updated_check = body.contains("updatedAt")
                && contains_any(body, &["require(", "if (", "if(", "block.timestamp -"]);
            let guarded = has_updated_check
                || body.contains("answeredInRound")
                || body.contains("block.timestamp -");
            if !guarded {
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some("latestRoundData("), "Require block.timestamp - updatedAt <= MAX_AGE and answeredInRound >= roundId before using the price.", Some("CWE-345"), Some("SWC-105")));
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
    AggregatorV3Interface priceFeed;
    function getPrice() public view returns (int256) {
        (, int256 price, , , ) = priceFeed.latestRoundData();
        return price;
    }
}
"###);
        assert!(
            !OracleStalenessDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract Oracle {
    AggregatorV3Interface priceFeed;
    function getPrice() public view returns (int256) {
        (, int256 price, , uint256 updatedAt, ) = priceFeed.latestRoundData();
        require(block.timestamp - updatedAt <= 3600, "stale");
        return price;
    }
}
"###);
        assert!(
            OracleStalenessDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
