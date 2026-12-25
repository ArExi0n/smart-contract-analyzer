use crate::context::WorkspaceContext;
use crate::detectors::common;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct UnicodeDirectionDetector;

const TROJAN_CHARS: [char; 9] = [
    '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}',
    '\u{2069}',
];

impl Detector for UnicodeDirectionDetector {
    fn id(&self) -> &str {
        "UNICODE-01"
    }
    fn title(&self) -> &str {
        "Unicode Direction Override Characters (Trojan Source)"
    }
    fn severity(&self) -> &Severity {
        &Severity::Medium
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "Source contains Unicode bidirectional/control characters that can make code display differently than it executes (Trojan Source, CVE-2021-42574)."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let is_trojan = |c: char| {
            TROJAN_CHARS.contains(&c) || c == '\u{200E}' || c == '\u{200F}' || c == '\u{FEFF}'
        };
        let mut findings = Vec::new();
        let mut covered: Vec<usize> = Vec::new();
        for (source_idx, source) in ctx.sources.iter().enumerate() {
            let has = source.source.chars().any(is_trojan);
            if !has {
                continue;
            }
            let Some(func) = ctx.functions.iter().find(|f| f.source_idx == source_idx) else {
                continue;
            };
            let needle_char: String = source
                .source
                .chars()
                .find(|c| TROJAN_CHARS.contains(c))
                .map(|c| c.to_string())
                .unwrap_or_default();
            let needle = if needle_char.is_empty() {
                None
            } else {
                Some(needle_char.as_str())
            };
            findings.push(common::finding(
                ctx,
                func,
                self.id(),
                self.title(),
                *self.severity(),
                *self.confidence(),
                self.description(),
                needle,
                "Remove all Unicode bidi/control characters from the source.",
                Some("CWE-451"),
                None,
            ));
            covered.push(source_idx);
        }
        // Fallback: `from_parsed_sources` may not populate `sources`; scan
        // function bodies for sources not already covered.
        for func in &ctx.functions {
            if covered.contains(&func.source_idx) {
                continue;
            }
            if let Some(c) = func.body_source.chars().find(|c| is_trojan(*c)) {
                let needle_char = c.to_string();
                findings.push(common::finding(
                    ctx,
                    func,
                    self.id(),
                    self.title(),
                    *self.severity(),
                    *self.confidence(),
                    self.description(),
                    Some(&needle_char),
                    "Remove all Unicode bidi/control characters from the source.",
                    Some("CWE-451"),
                    None,
                ));
                covered.push(func.source_idx);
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
        UnicodeDirectionDetector.detect(&ctx)
    }
    #[test]
    fn flags_bidi_override_in_source() {
        let src = format!(
            "contract C {{ function f() external pure returns (string memory) {{ return \"x{}y\"; }} }}",
            '\u{202E}'
        );
        assert_eq!(detect(&src).len(), 1);
    }
    #[test]
    fn ignores_clean_source() {
        let src = "contract C { function f() external {} }";
        assert!(detect(src).is_empty());
    }
}
