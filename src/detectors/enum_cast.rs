use crate::context::WorkspaceContext;
use crate::detectors::common;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct EnumCastDetector;

const BUILTIN_PREFIXES: &[&str] = &["Address", "Bool", "String", "Bytes", "Uint", "Int", "Byte"];

fn find_uppercase_cast(body: &str, events: &[String], bases: &[String]) -> Option<String> {
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_uppercase()
            && (i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'.'))
        {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &body[start..i];
            let iface = ident.starts_with('I')
                || bases.iter().any(|b| b == ident);
                && ident.get(1..2).map(|c| c.chars().next().unwrap_or('0').is_ascii_uppercase()).unwrap_or(false);
            if i < bytes.len()
                && bytes[i] == b'('
                && !iface
                && !events.iter().any(|e| e == ident)
                && !BUILTIN_PREFIXES.iter().any(|p| ident.starts_with(p))
            {
                return Some(format!("{ident}("));
            }
        } else {
            i += 1;
        }
    }
    None
}

impl Detector for EnumCastDetector {
    fn id(&self) -> &str {
        "ENUM-01"
    }
    fn title(&self) -> &str {
        "Unchecked Enum Cast"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Low
    }
    fn description(&self) -> &str {
        "Cast to a capitalized (enum) type without a visible range check; casting an out-of-range integer to an enum reverts or corrupts state depending on context."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            let (events, bases) = match crate::detectors::common::contract_of(ctx, func) {
                    Some(c) => (c.events.as_slice(), c.bases.as_slice()),
                    None => (&[][..], &[][..]),
                };
                if let Some(needle) = find_uppercase_cast(&func.body_source, events, bases) {
                findings.push(common::finding(
                    ctx,
                    func,
                    self.id(),
                    self.title(),
                    *self.severity(),
                    *self.confidence(),
                    self.description(),
                    Some(&needle),
                    "Validate the integer is within the enum's range before casting.",
                    Some("CWE-704"),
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
    fn detect(src: &str) -> Vec<Finding> {
        let parsed = parse_solidity(src, Path::new("Test.sol")).expect("parse");
        let ctx = WorkspaceContext::from_parsed_sources(&[parsed]);
        EnumCastDetector.detect(&ctx)
    }
    #[test]
    fn flags_capitalized_cast() {
        let src = "contract C { enum Status { Active, Paused } function f(uint raw) external pure returns (Status) { return Status(raw); } }";
        assert_eq!(detect(src).len(), 1);
    }
    #[test]
    fn ignores_builtin_casts() {
        let src = "contract C { function f(uint raw) external pure returns (uint) { return uint(raw); } }";
        assert!(detect(src).is_empty());
    }
}
