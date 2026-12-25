use crate::context::WorkspaceContext;
use crate::detectors::common::{contract_of, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct TxOriginDetector;

impl Detector for TxOriginDetector {
    fn id(&self) -> &str {
        "TXORIGIN-01"
    }
    fn title(&self) -> &str {
        "tx.origin authentication"
    }
    fn severity(&self) -> &Severity {
        &Severity::High
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "tx.origin is used for authentication, which can be bypassed via phishing contracts."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut out = Vec::new();
        for func in &ctx.functions {
            if skip_kind(ctx, func) {
                continue;
            }
            let stripped = strip_comments(&func.body_source);
            let body = stripped.as_str();
            if !body.contains("tx.origin") {
                continue;
            }
            let confidence = if body.contains("msg.sender") {
                Confidence::Low
            } else {
                Confidence::High
            };
            let desc = if confidence == Confidence::Low {
                "tx.origin is used alongside msg.sender. msg.sender comparison mitigates some risk, but tx.origin remains phishable; prefer msg.sender alone."
            } else {
                "tx.origin is used (apparently for authentication). A malicious contract can trick the owner into calling it, since tx.origin is the original EOA. Use msg.sender."
            };
            out.push(finding(
                ctx,
                func,
                self.id(),
                self.title(),
                eff_sev(func, *self.severity()),
                confidence,
                desc,
                Some("tx.origin"),
                "Use msg.sender for authentication and authorization checks instead of tx.origin.",
                Some("CWE-807"),
                Some("SWC-115"),
            ));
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
        TxOriginDetector.detect(&WorkspaceContext::from_parsed_sources(&[p]))
    }
    #[test]
    fn flags_tx_origin() {
        let f = run(
            "contract T { address owner; function f() public { require(tx.origin == owner); } }",
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].detector_id, "TXORIGIN-01");
        assert_eq!(f[0].confidence, Confidence::High);
    }
    #[test]
    fn clean_with_msg_sender() {
        let f = run(
            "contract T { address owner; function f() public { require(msg.sender == owner); } }",
        );
        assert!(f.is_empty(), "{f:?}");
    }
    #[test]
    fn low_confidence_when_combined_with_msg_sender() {
        let f = run("contract T { address owner; function f() public { require(tx.origin == owner && msg.sender == owner); } }");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].confidence, Confidence::Low);
    }
}
