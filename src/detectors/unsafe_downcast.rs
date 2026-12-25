use crate::context::WorkspaceContext;
use crate::detectors::common::finding;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct UnsafeDowncastDetector;

const CASTS: &[&str] = &[
    "uint8(",
    "uint16(",
    "uint32(",
    "uint64(",
    "uint128(",
    "int8(",
    "int16(",
    "int32(",
    "int64(",
    "int128(",
    "address(uint160(",
    "uint160(",
];

fn has_bound_check_before(body: &str, cast_pos: usize) -> bool {
    let prefix = &body[..cast_pos.min(body.len())];
    let has_require = prefix.contains("require(") || prefix.contains("assert(");
    if !has_require {
        return false;
    }
    prefix.contains('<') || prefix.contains("type(") || prefix.to_lowercase().contains("max")
}

fn first_unguarded_cast(body: &str) -> Option<&'static str> {
    let mut best: Option<(usize, &'static str)> = None;
    for cast in CASTS {
        if let Some(pos) = body.find(cast) {
            // For types also reachable via address(uint160(, prefer the
            // address( form when it starts earlier/equal.
            if has_bound_check_before(body, pos) {
                continue;
            }
            if best.is_none_or(|(p, _)| pos < p) {
                best = Some((pos, cast));
            }
        }
    }
    // If the earliest cast is guarded but a later one is not, find() above
    // only surfaced the first occurrence per cast type. Handle the general
    // case by scanning all occurrences.
    if best.is_none() {
        return None;
    }
    // Re-scan all occurrences to be safe against a guarded first cast
    // hiding an unguarded later cast of the same type.
    let mut result: Option<(usize, &'static str)> = None;
    for cast in CASTS {
        let mut start = 0;
        while let Some(rel) = body[start..].find(cast) {
            let pos = start + rel;
            if !has_bound_check_before(body, pos) && result.is_none_or(|(p, _)| pos < p) {
                result = Some((pos, cast));
            }
            start = pos + cast.len();
        }
    }
    result.map(|(_, c)| c)
}

impl Detector for UnsafeDowncastDetector {
    fn id(&self) -> &str {
        "CAST-01"
    }
    fn title(&self) -> &str {
        "Unsafe Downcast"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "Casting a larger integer type down (e.g. uint256 to uint8) silently truncates overflowed values when no bound check precedes the cast."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            if let Some(cast) = first_unguarded_cast(&func.body_source) {
                findings.push(finding(
                    ctx,
                    func,
                    self.id(),
                    self.title(),
                    *self.severity(),
                    *self.confidence(),
                    "This function downcasts to a narrower integer type without a preceding bound check (require/assert with `<`, `<=`, or type-max). Values exceeding the target type's range are silently truncated.",
                    Some(cast),
                    "Check the value fits before casting, e.g. `require(x <= type(uint8).max)` then `uint8(x)`.",
                    Some("CWE-682"),
                    Some("SWC-101"),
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
    fn flags_unguarded_downcast() {
        let c = ctx(
            "contract C { function f(uint256 y) public pure returns (uint8) { return uint8(y); } }",
        );
        let findings = UnsafeDowncastDetector.detect(&c);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector_id, "CAST-01");
    }

    #[test]
    fn allows_guarded_downcast() {
        let c = ctx(
            "contract C { function f(uint256 y) public pure returns (uint8) { require(y < 256); return uint8(y); } }",
        );
        assert!(UnsafeDowncastDetector.detect(&c).is_empty());
    }

    #[test]
    fn allows_no_cast() {
        let c =
            ctx("contract C { function f(uint256 y) public pure returns (uint256) { return y; } }");
        assert!(UnsafeDowncastDetector.detect(&c).is_empty());
    }
}
