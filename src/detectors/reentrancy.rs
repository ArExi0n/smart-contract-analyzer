use crate::context::WorkspaceContext;
use crate::detectors::common::{contract_of, finding, has_modifier};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct ReentrancyDetector;

impl Detector for ReentrancyDetector {
    fn id(&self) -> &str {
        "REENT-01"
    }
    fn title(&self) -> &str {
        "Reentrancy via external call before state update"
    }
    fn severity(&self) -> &Severity {
        &Severity::High
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "External call is made before a state variable is written, allowing reentrant calls to observe stale state."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut out = Vec::new();
        for func in &ctx.functions {
            if skip_kind(ctx, func) {
                continue;
            }
            if has_modifier(func, &["nonReentrant", "ReentrancyGuard"]) {
                continue;
            }
            let stripped = strip_comments(&func.body_source);
            let body = stripped.as_str();
            let call_patterns = [".call{", ".call(", ".transfer(", ".send(", "transferFrom("];
            let Some((call_pos, needle)) = call_patterns
                .iter()
                .filter_map(|p| body.find(p).map(|pos| (pos, *p)))
                .min_by_key(|(pos, _)| *pos)
            else {
                continue;
            };
            let after = &body[call_pos..];
            let Some(contract) = contract_of(ctx, func) else {
                continue;
            };
            let state_names: Vec<&str> = contract
                .state_variables
                .iter()
                .filter_map(|&i| ctx.state_vars.get(i))
                .map(|v| v.name.as_str())
                .collect();
            if !state_names.iter().any(|n| writes_after(after, n)) {
                continue;
            }
            out.push(finding(ctx, func, self.id(), self.title(), eff_sev(func, *self.severity()), *self.confidence(),
                "An external call occurs before a contract state write in the same function. If the callee reenters, the not-yet-updated state can be exploited (checks-effects-interactions violation).",
                Some(needle),
                "Apply checks-effects-interactions: update state before making external calls, and/or use a reentrancy guard (nonReentrant).",
                Some("CWE-841"), Some("SWC-107")));
        }
        out
    }
}

fn writes_after(after: &str, name: &str) -> bool {
    let mut rest = after;
    while let Some(pos) = rest.find(name) {
        // Skip if preceded by identifier char (longer identifier) or '.' (member of something else)
        let before_ok = pos == 0
            || !rest.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && rest.as_bytes()[pos - 1] != b'_'
                && rest.as_bytes()[pos - 1] != b'.';
        if before_ok {
            let tail = rest[pos + name.len()..].trim_start();
            // Handle mapping/index write: name[...] = ...
            let tail = if let Some(stripped) = tail.strip_prefix('[') {
                match stripped.find(']') {
                    Some(end) => stripped[end + 1..].trim_start(),
                    None => tail,
                }
            } else {
                tail
            };
            if ["=", "+=", "-=", "*=", "/=", "++", "--"]
                .iter()
                .any(|op| tail.starts_with(op))
                && !tail.starts_with("==")
            {
                return true;
            }
        }
        rest = &rest[pos + name.len()..];
    }
    false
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
        ReentrancyDetector.detect(&WorkspaceContext::from_parsed_sources(&[p]))
    }
    #[test]
    fn flags_write_after_call() {
        let f = run("contract T { mapping(address=>uint) balances; function withdraw() public { uint a=balances[msg.sender]; (bool ok,)=msg.sender.call{value:a}(\"\"); balances[msg.sender]=0; require(ok); } }");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].detector_id, "REENT-01");
        assert_eq!(f[0].severity, Severity::High);
    }
    #[test]
    fn clean_when_nonreentrant() {
        let f = run("contract T { mapping(address=>uint) balances; modifier nonReentrant() { _; } function withdraw() public nonReentrant { (bool ok,)=msg.sender.call{value:balances[msg.sender]}(\"\"); balances[msg.sender]=0; require(ok); } }");
        assert!(f.is_empty(), "{f:?}");
    }
    #[test]
    fn clean_when_write_before_call_only() {
        let f = run("contract T { mapping(address=>uint) balances; function withdraw() public { uint a=balances[msg.sender]; balances[msg.sender]=0; (bool ok,)=msg.sender.call{value:a}(\"\"); require(ok); } }");
        assert!(f.is_empty(), "{f:?}");
    }
}
