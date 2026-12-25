use crate::context::WorkspaceContext;
use crate::detectors::common::{contains_any, contract_of, finding, has_modifier};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct UnsafeSelfdestructDetector;

impl Detector for UnsafeSelfdestructDetector {
    fn id(&self) -> &str {
        "DESTRUCT-01"
    }
    fn title(&self) -> &str {
        "Unprotected selfdestruct"
    }
    fn severity(&self) -> &Severity {
        &Severity::High
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "selfdestruct is reachable without an owner-only guard, allowing anyone to destroy the contract."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut out = Vec::new();
        for func in &ctx.functions {
            if skip_kind(ctx, func) {
                continue;
            }
            let stripped = strip_comments(&func.body_source);
            let body = stripped.as_str();
            if !body.contains("selfdestruct(") {
                continue;
            }
            if has_modifier(func, &["onlyOwner", "onlyAdmin"]) {
                continue;
            }
            if contains_any(
                body,
                &[
                    "require(msg.sender",
                    "require( msg.sender",
                    "require(tx.origin",
                ],
            ) {
                continue;
            }
            out.push(finding(ctx, func, self.id(), self.title(), eff_sev(func, *self.severity()), *self.confidence(),
                "selfdestruct is called without an onlyOwner/onlyAdmin modifier or a msg.sender check in the function body. Any caller may be able to destroy this contract and force its ether to the beneficiary.",
                Some("selfdestruct("),
                "Restrict selfdestruct with onlyOwner (or equivalent access control) and consider whether destruction is needed at all.",
                None, Some("SWC-106")));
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
        UnsafeSelfdestructDetector.detect(&WorkspaceContext::from_parsed_sources(&[p]))
    }
    #[test]
    fn flags_unguarded_selfdestruct() {
        let f = run("contract T { function kill() public { selfdestruct(payable(msg.sender)); } }");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].detector_id, "DESTRUCT-01");
    }
    #[test]
    fn clean_when_only_owner() {
        let f = run("contract T { address owner; modifier onlyOwner() { require(msg.sender==owner); _; } function kill() public onlyOwner { selfdestruct(payable(msg.sender)); } }");
        assert!(f.is_empty(), "{f:?}");
    }
}
