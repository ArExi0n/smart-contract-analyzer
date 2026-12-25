use crate::context::{Mutability, WorkspaceContext};
use crate::detectors::common;
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct EmptyPayableDetector;

fn strip_comments_and_braces(body: &str) -> String {
    let mut out = String::new();
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '/' && chars.peek() == Some(&'/') {
            for n in chars.by_ref() {
                if n == '\n' {
                    out.push('\n');
                    break;
                }
            }
        } else if c == '/' && chars.peek() == Some(&'*') {
            chars.next();
            let mut prev = '\0';
            for n in chars.by_ref() {
                if prev == '*' && n == '/' {
                    break;
                }
                prev = n;
            }
        } else if c != '{' && c != '}' {
            out.push(c);
        }
    }
    out
}

impl Detector for EmptyPayableDetector {
    fn id(&self) -> &str {
        "PAYABLE-01"
    }
    fn title(&self) -> &str {
        "Empty Payable Function"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "An empty payable/receive/fallback function accepts Ether without accounting for it or emitting an event; funds may become locked or untracked."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            // Skip declarations without a body (e.g. interface functions).
            if func.body_source.is_empty() {
                continue;
            }
            let is_payable_target =
                func.is_receive || func.is_fallback || func.mutability == Mutability::Payable;
            if !is_payable_target {
                continue;
            }
            if strip_comments_and_braces(&func.body_source)
                .trim()
                .is_empty()
            {
                findings.push(common::finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(), self.description(), None, "Record/account for received Ether, emit an event, or remove `payable` if Ether should not be accepted.", Some("CWE-664"), None));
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
        EmptyPayableDetector.detect(&ctx)
    }
    #[test]
    fn flags_empty_receive() {
        let src = "contract C { receive() external payable {} }";
        assert_eq!(detect(src).len(), 1);
    }
    #[test]
    fn ignores_receive_with_body() {
        let src =
            "contract C { uint public total; receive() external payable { total += msg.value; } }";
        assert!(detect(src).is_empty());
    }
}
