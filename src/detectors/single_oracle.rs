use crate::context::WorkspaceContext;
use crate::detectors::common::{contains_any, contract_of, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct SingleOracleDetector;

impl Detector for SingleOracleDetector {
    fn id(&self) -> &str {
        "ORACLE-03"
    }
    fn title(&self) -> &str {
        "Single oracle without fallback"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Low
    }
    fn description(&self) -> &str {
        "Contract relies on a single oracle reading with no second feed or fallback identifier; one stale/broken feed bricks or corrupts pricing."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            let body = &func.body_source;
            if !contains_any(body, &["latestRoundData(", ".latestAnswer("]) {
                continue;
            }
            let has_fallback = match contract_of(ctx, func) {
                Some(_contract) => ctx
                    .functions
                    .iter()
                    .filter(|f| f.contract_idx == func.contract_idx)
                    .any(|f| {
                        contains_any(
                            &f.body_source,
                            &["aggregatorV3", "second", "fallback", "backup", "secondary"],
                        )
                    }),
                None => false,
            };
            if !has_fallback {
                findings.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), Some("latestRoundData("), "Add a secondary oracle/feed or circuit-breaker fallback and cross-check deviations.", Some("CWE-345"), Some("SWC-105")));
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
            !SingleOracleDetector.detect(&c).is_empty(),
            "expected finding for positive case"
        );
    }
    #[test]
    fn negative() {
        let c = ctx(r###"pragma solidity ^0.8.20;
contract Oracle {
    AggregatorV3Interface primary;
    AggregatorV3Interface backup;
    function getPrice() public view returns (int256) {
        (, int256 price, , , ) = primary.latestRoundData();
        (, int256 backupPrice, , , ) = backup.latestRoundData();
        if (backupPrice > 0) { return backupPrice; }
        return price;
    }
}
"###);
        assert!(
            SingleOracleDetector.detect(&c).is_empty(),
            "expected no finding for negative case"
        );
    }
}
