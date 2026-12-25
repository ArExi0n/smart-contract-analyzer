use crate::context::WorkspaceContext;
use crate::detectors::common::finding;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct FloatingPragmaDetector;

fn is_floating(ctx: &WorkspaceContext, source_idx: usize, version_req: &str) -> bool {
    if version_req.contains('^') || version_req.contains(">=") {
        return true;
    }
    // ParsedSource may drop the operator from version_req; fall back to
    // scanning the raw pragma line(s) in the source text.
    if let Some(src) = ctx.sources.get(source_idx) {
        for line in src.source.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("pragma solidity") {
                if trimmed.contains('^') || trimmed.contains(">=") {
                    return true;
                }
            }
        }
    }
    false
}

impl Detector for FloatingPragmaDetector {
    fn id(&self) -> &str {
        "PRAGMA-01"
    }
    fn title(&self) -> &str {
        "Floating Pragma"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "A floating pragma (`^` or `>=`) allows compilation with a newer compiler than intended, whose behavior changes may break the contract."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (source_idx, source) in ctx.sources.iter().enumerate() {
            for pragma in &source.pragmas {
                if pragma.version_req.is_empty() {
                    // Non-version pragmas (e.g. experimental) are not floating.
                    continue;
                }
                if !is_floating(ctx, source_idx, &pragma.version_req) {
                    continue;
                }
                // Anchor the finding on the first function of the first
                // contract defined in this source.
                let first_func = ctx
                    .contracts
                    .iter()
                    .filter(|c| c.source_idx == source_idx)
                    .find_map(|c| c.functions.first().copied())
                    .and_then(|idx| ctx.functions.get(idx));
                let Some(func) = first_func else {
                    continue;
                };
                findings.push(finding(
                    ctx,
                    func,
                    self.id(),
                    self.title(),
                    *self.severity(),
                    *self.confidence(),
                    "This file uses a floating pragma (`^` or `>=`), so it may be compiled with a different compiler version than the one it was tested with. Compiler behavior changes can alter semantics.",
                    None,
                    "Pin an exact compiler version, e.g. `pragma solidity 0.8.20;`.",
                    Some("CWE-664"),
                    None,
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
        let mut ctx = WorkspaceContext::from_parsed_sources(&[parsed.clone()]);
        // from_parsed_sources does not retain ParsedSources in ctx.sources;
        // this detector reads pragmas from there, so attach it manually.
        ctx.sources.push(parsed);
        ctx
    }

    #[test]
    fn flags_floating_pragma() {
        let c = ctx("pragma solidity ^0.8.20;\ncontract C { function f() public {} }");
        let findings = FloatingPragmaDetector.detect(&c);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector_id, "PRAGMA-01");
    }

    #[test]
    fn allows_pinned_pragma() {
        let c = ctx("pragma solidity 0.8.20;\ncontract C { function f() public {} }");
        assert!(FloatingPragmaDetector.detect(&c).is_empty());
    }
}
