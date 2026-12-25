use crate::context::WorkspaceContext;
use crate::detectors::common::{contains_any, contract_of, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct UncheckedCallDetector;

impl Detector for UncheckedCallDetector {
    fn id(&self) -> &str {
        "UNCHECKED-01"
    }
    fn title(&self) -> &str {
        "Unchecked low-level call"
    }
    fn severity(&self) -> &Severity {
        &Severity::High
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "Result of a low-level .call is not checked, so a failed call may go unnoticed."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut out = Vec::new();
        for func in &ctx.functions {
            if skip_kind(ctx, func) {
                continue;
            }
            let stripped = strip_comments(&func.body_source);
            let body = stripped.as_str();
            let needle = if body.contains(".call(") {
                ".call("
            } else if body.contains(".call{") {
                ".call{"
            } else {
                continue;
            };
            let handled = contains_any(
                body,
                &[
                    "require(success",
                    "require( success",
                    "require(ok",
                    "require( ok",
                    "if (!success",
                    "if(!success",
                    "if (success",
                    "if(success",
                    "if (!ok",
                    "if(!ok",
                    "bool success",
                    "(bool success",
                    "(bool ok",
                ],
            );
            if handled {
                continue;
            }
            out.push(finding(ctx, func, self.id(), self.title(), eff_sev(func, *self.severity()), *self.confidence(),
                "A low-level .call is made without checking its success return value. Failure of the call is silently ignored.",
                Some(needle),
                "Check the boolean success return: (bool success, ) = target.call(...); require(success).",
                Some("CWE-703"), Some("SWC-104")));
        }
        out
    }
}

fn strip_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '/' && chars.peek() == Some(&'/') {
            chars.next();
            for n in chars.by_ref() {
                if n == '\n' {
                    out.push(n);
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
                if n == '\n' {
                    out.push(n);
                }
                prev = n;
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn skip_kind(ctx: &WorkspaceContext, func: &crate::context::FunctionInfo) -> bool {
    matches!(
        contract_of(ctx, func).map(|c| &c.kind),
        Some(
            crate::context::ContractKind::Interface
                | crate::context::ContractKind::Abstract
                | crate::context::ContractKind::Lib
        )
    )
}
fn eff_sev(func: &crate::context::FunctionInfo, sev: Severity) -> Severity {
    if matches!(
        func.visibility,
        crate::context::Visibility::Internal | crate::context::Visibility::Private
    ) {
        Severity::Medium
    } else {
        sev
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::parse_solidity;
    use crate::context::WorkspaceContext;
    use std::path::Path;
    fn run(src: &str) -> Vec<Finding> {
        let p = parse_solidity(src, Path::new("T.sol")).expect("parse");
        UncheckedCallDetector.detect(&WorkspaceContext::from_parsed_sources(&[p]))
    }
    #[test]
    fn flags_unchecked_call() {
        let f = run("contract T { function f(address to) public { to.call(\"\"); } }");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].detector_id, "UNCHECKED-01");
    }
    #[test]
    fn clean_when_success_required() {
        let f = run("contract T { function f(address payable to) public { (bool success, ) = to.call{value:1}(\"\"); require(success, \"failed\"); } }");
        assert!(f.is_empty(), "{f:?}");
    }
}
