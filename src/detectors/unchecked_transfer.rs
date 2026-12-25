use crate::context::WorkspaceContext;
use crate::detectors::common::{contains_any, contract_of, finding, inherits_any};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct UncheckedTransferDetector;

impl Detector for UncheckedTransferDetector {
    fn id(&self) -> &str {
        "UNCHECKED-02"
    }
    fn title(&self) -> &str {
        "Unchecked ERC20 transfer"
    }
    fn severity(&self) -> &Severity {
        &Severity::High
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "ERC20 transfer/transferFrom return value is not checked (no SafeERC20), so a failed token transfer may go unnoticed."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut out = Vec::new();
        for func in &ctx.functions {
            if skip_kind(ctx, func) {
                continue;
            }
            let stripped = strip_comments(&func.body_source);
            let body = stripped.as_str();
            let needle = if body.contains(".transferFrom(") {
                ".transferFrom("
            } else if body.contains(".transfer(") {
                ".transfer("
            } else {
                continue;
            };
            if contains_any(body, &["safeTransfer", "SafeERC20"]) {
                continue;
            }
            let source_text = ctx
                .sources
                .get(func.source_idx)
                .map(|s| s.source.as_str())
                .unwrap_or("");
            if contains_any(source_text, &["safeTransfer", "SafeERC20"]) {
                continue;
            }
            if let Some(c) = contract_of(ctx, func) {
                if inherits_any(c, &["SafeERC20"]) {
                    continue;
                }
            }
            out.push(finding(ctx, func, self.id(), self.title(), eff_sev(func, *self.severity()), *self.confidence(),
                "A token transfer/transferFrom is performed without SafeERC20. Tokens that return no bool (or false on failure) will cause silent accounting errors.",
                Some(needle),
                "Use SafeERC20.safeTransfer / safeTransferFrom, or explicitly require the returned bool.",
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
        UncheckedTransferDetector.detect(&WorkspaceContext::from_parsed_sources(&[p]))
    }
    #[test]
    fn flags_unchecked_transfer() {
        let f = run("interface I { function transferFrom(address a,address b,uint v) external returns(bool); } contract T { function f(I t,address from,uint v) public { t.transferFrom(from,msg.sender,v); } }");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].detector_id, "UNCHECKED-02");
    }
    #[test]
    fn clean_with_safe_erc20() {
        let f = run("interface I { function transferFrom(address a,address b,uint v) external returns(bool); } library SafeERC20 { function safeTransferFrom(I t,address a,address b,uint v) internal { t.transferFrom(a,b,v); } } contract T { function f(I t,address from,uint v) public { SafeERC20.safeTransferFrom(t,from,msg.sender,v); } }");
        assert!(f.is_empty(), "{f:?}");
    }
}
