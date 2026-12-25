use crate::context::WorkspaceContext;
use crate::detectors::common::{contract_of, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct ArbitraryTransferfromDetector;
pub type ArbitraryTransferFromDetector = ArbitraryTransferfromDetector;

impl Detector for ArbitraryTransferfromDetector {
    fn id(&self) -> &str {
        "TRANSFER-01"
    }
    fn title(&self) -> &str {
        "Arbitrary transferFrom source"
    }
    fn severity(&self) -> &Severity {
        &Severity::High
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "transferFrom source address is a caller-supplied parameter, allowing tokens to be taken from any account that approved this contract."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut out = Vec::new();
        for func in &ctx.functions {
            if skip_kind(ctx, func) {
                continue;
            }
            let stripped = strip_comments(&func.body_source);
            let body = stripped.as_str();
            if !body.contains("transferFrom(") {
                continue;
            }
            let params: Vec<&str> = func
                .params
                .iter()
                .map(|p| p.name.as_str())
                .filter(|n| !n.is_empty())
                .collect();
            let mut rest = body;
            let mut flagged = false;
            while let Some(pos) = rest.find("transferFrom(") {
                let arg = rest[pos + "transferFrom(".len()..].trim_start();
                let first = {
                    let end = arg
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .unwrap_or(arg.len());
                    &arg[..end]
                };
                if params.contains(&first) {
                    flagged = true;
                    break;
                }
                rest = &rest[pos + 1..];
            }
            if !flagged {
                continue;
            }
            out.push(finding(ctx, func, self.id(), self.title(), eff_sev(func, *self.severity()), *self.confidence(),
                "transferFrom is called with a function parameter as the source (`from`) address. Any caller can move tokens from any account that has approved this contract.",
                Some("transferFrom("),
                "Use msg.sender as the source, or verify that the caller is authorized for the specified source.",
                Some("CWE-862"), None));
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
        ArbitraryTransferfromDetector.detect(&WorkspaceContext::from_parsed_sources(&[p]))
    }
    #[test]
    fn flags_param_source() {
        let f = run("interface I { function transferFrom(address a,address b,uint v) external returns(bool); } contract T { function f(I t,address from,uint v) public { t.transferFrom(from,msg.sender,v); } }");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].detector_id, "TRANSFER-01");
    }
    #[test]
    fn clean_with_msg_sender_source() {
        let f = run("interface I { function transferFrom(address a,address b,uint v) external returns(bool); } contract T { function f(I t,uint v) public { t.transferFrom(msg.sender,address(this),v); } }");
        assert!(f.is_empty(), "{f:?}");
    }
}
