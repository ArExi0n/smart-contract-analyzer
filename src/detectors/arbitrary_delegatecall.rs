use crate::context::WorkspaceContext;
use crate::detectors::common::{contract_of, finding, has_modifier};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct ArbitraryDelegatecallDetector;
pub type ArbitraryDelegateCallDetector = ArbitraryDelegatecallDetector;

impl Detector for ArbitraryDelegatecallDetector {
    fn id(&self) -> &str {
        "DELEGATECALL-01"
    }
    fn title(&self) -> &str {
        "Arbitrary delegatecall target"
    }
    fn severity(&self) -> &Severity {
        &Severity::High
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "delegatecall target is supplied by a function parameter, allowing arbitrary code execution in this contract's context."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut out = Vec::new();
        for func in &ctx.functions {
            if skip_kind(ctx, func) {
                continue;
            }
            let stripped = strip_comments(&func.body_source);
            let body = stripped.as_str();
            if !body.contains(".delegatecall(") {
                continue;
            }
            let params: Vec<&str> = func.params.iter().map(|p| p.name.as_str()).collect();
            let fixed: Vec<&str> = contract_of(ctx, func)
                .map(|c| {
                    c.state_variables
                        .iter()
                        .filter_map(|&i| ctx.state_vars.get(i))
                        .filter(|v| v.is_immutable || v.is_constant)
                        .map(|v| v.name.as_str())
                        .collect()
                })
                .unwrap_or_default();
            // Auth modifiers never suppress; they only downgrade confidence.
            let confidence = if has_modifier(func, &["onlyOwner", "onlyAdmin"]) {
                Confidence::Medium
            } else {
                *self.confidence()
            };
            if is_arbitrary(body, &params, &fixed) {
                out.push(finding(ctx, func, self.id(), self.title(), eff_sev(func, *self.severity()), confidence,
                    "delegatecall target comes from a caller-supplied parameter (directly or via a variable assigned from a parameter). The target code runs with this contract's storage and ether, enabling takeover.",
                    Some(".delegatecall("),
                    "Restrict delegatecall targets to fixed, trusted implementations (e.g. address(this) or an allow-listed implementation) and guard access.",
                    Some("CWE-829"), Some("SWC-112")));
            }
        }
        out
    }
}

fn first_word(s: &str) -> &str {
    let s = s.trim_start();
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(s.len());
    &s[..end]
}

fn is_arbitrary(body: &str, params: &[&str], fixed: &[&str]) -> bool {
    let mut rest = body;
    while let Some(pos) = rest.find(".delegatecall(") {
        // Receiver is the expression before `.delegatecall(`, e.g. `impl`, `address(this)`.
        let before_recv = rest[..pos].trim_end();
        let mut first: &str = "";
        let mut recv_fixed = false;
        if let Some(a) = before_recv.rfind("address(") {
            let inner = &before_recv[a + "address(".len()..];
            let inner_first = first_word(inner);
            if inner_first == "this" || inner.starts_with("0x") {
                recv_fixed = true;
            } else {
                first = inner_first;
            }
        } else {
            let start = before_recv
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map(|i| i + 1)
                .unwrap_or(0);
            first = &before_recv[start..];
        }
        if recv_fixed || first.is_empty() {
            rest = &rest[pos + 1..];
            continue;
        }
        if fixed.contains(&first) {
            rest = &rest[pos + 1..];
            continue;
        }
        // Allowlist-checked before this call: require(...allowed/whitelist/isAllowed...<first>...)
        let before = &rest[..pos];
        let allowlisted = before.rfind("require(").is_some_and(|r| {
            let req = &before[r..];
            req.contains(first)
                && [
                    "allowed",
                    "allowlist",
                    "whitelist",
                    "isAllowed",
                    "isWhitelisted",
                ]
                .iter()
                .any(|p| req.contains(p))
        });
        if allowlisted {
            rest = &rest[pos + 1..];
            continue;
        }
        if params.contains(&first) {
            return true;
        }
        // Variable assigned from a param: `<first> = <param>` (also `var = param;` forms)
        for p in params {
            if rest[..pos].contains(&format!("= {p}"))
                || rest[..pos].contains(&format!("={p}"))
                || rest[..pos].contains(&format!("= {p};"))
                || rest[..pos].contains(&format!("= {p},"))
                || rest[..pos].contains(&format!("({p}"))
                    && rest[..pos].contains(first)
                    && rest[..pos].contains('=')
            {
                // Confirm the assignment binds `first` specifically.
                for needle in [
                    format!("{first} = {p}"),
                    format!("{first} ={p}"),
                    format!("{first}= {p}"),
                    format!("{first}={p}"),
                ] {
                    if rest[..pos].contains(&needle) {
                        return true;
                    }
                }
            }
        }
        rest = &rest[pos + 1..];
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
        ArbitraryDelegatecallDetector.detect(&WorkspaceContext::from_parsed_sources(&[p]))
    }
    #[test]
    fn flags_param_target() {
        let f = run("contract T { function f(address impl, bytes memory d) public { impl.delegatecall(d); } }");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].detector_id, "DELEGATECALL-01");
    }
    #[test]
    fn flags_var_assigned_from_param() {
        let f = run("contract T { function f(address impl, bytes memory d) public { address target = impl; target.delegatecall(d); } }");
        assert_eq!(f.len(), 1);
    }
    #[test]
    fn clean_when_allowlisted() {
        let f = run("contract T { mapping(address=>bool) allowed; function f(address impl, bytes memory d) public { require(allowed[impl]); impl.delegatecall(d); } }");
        assert!(f.is_empty(), "{f:?}");
    }
    #[test]
    fn clean_with_this_target() {
        let f = run(
            "contract T { function f(bytes memory d) public { address(this).delegatecall(d); } }",
        );
        assert!(f.is_empty(), "{f:?}");
    }
}
