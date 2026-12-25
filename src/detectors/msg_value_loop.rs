use crate::context::WorkspaceContext;
use crate::detectors::common::{contract_of, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct MsgValueLoopDetector;

impl Detector for MsgValueLoopDetector {
    fn id(&self) -> &str {
        "MSGVAL-01"
    }
    fn title(&self) -> &str {
        "msg.value used inside a loop"
    }
    fn severity(&self) -> &Severity {
        &Severity::High
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "msg.value is read inside a loop; it is constant for the whole call, so repeated use misaccounts the amount sent."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut out = Vec::new();
        for func in &ctx.functions {
            if skip_kind(ctx, func) {
                continue;
            }
            if !func.has_loops {
                continue;
            }
            if !func.body_source.contains("msg.value") {
                continue;
            }
            out.push(finding(ctx, func, self.id(), self.title(), eff_sev(func, *self.severity()), *self.confidence(),
                "msg.value is referenced inside a function containing a loop. msg.value does not change between iterations, so using it per-iteration over-counts the ether actually sent.",
                Some("msg.value"),
                "Capture the intended per-iteration amount in a parameter/variable instead of re-reading msg.value in the loop.",
                Some("CWE-703"), None));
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
        MsgValueLoopDetector.detect(&WorkspaceContext::from_parsed_sources(&[p]))
    }
    #[test]
    fn flags_msg_value_in_loop() {
        let f = run("contract T { function f() public payable { uint s; for (uint i=0;i<3;i++) { s += msg.value; } } }");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].detector_id, "MSGVAL-01");
    }
    #[test]
    fn clean_without_loop() {
        let f =
            run("contract T { function f() public payable returns(uint) { return msg.value; } }");
        assert!(f.is_empty(), "{f:?}");
    }
    #[test]
    fn clean_loop_without_msg_value() {
        let f = run("contract T { function f(uint v) public { uint s; for (uint i=0;i<3;i++) { s += v; } } }");
        assert!(f.is_empty(), "{f:?}");
    }
}
