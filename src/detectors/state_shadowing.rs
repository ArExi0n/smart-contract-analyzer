use crate::context::WorkspaceContext;
use crate::detectors::common::{contract_of, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};
use std::collections::HashSet;

pub struct StateShadowingDetector;

impl Detector for StateShadowingDetector {
    fn id(&self) -> &str {
        "SHADOW-01"
    }
    fn title(&self) -> &str {
        "State variable shadowing"
    }
    fn severity(&self) -> &Severity {
        &Severity::High
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::High
    }
    fn description(&self) -> &str {
        "A function parameter has the same name as a contract state variable, shadowing it."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut out = Vec::new();
        for func in &ctx.functions {
            if skip_kind(ctx, func) {
                continue;
            }
            let Some(contract) = contract_of(ctx, func) else {
                continue;
            };
            let mut state_names: HashSet<&str> = contract
                .state_variables
                .iter()
                .filter_map(|&i| ctx.state_vars.get(i))
                .map(|v| v.name.as_str())
                .collect();
            // Include state vars of any base contract present in this workspace.
            for base in &contract.bases {
                for c in &ctx.contracts {
                    if c.name == *base || base.contains(&c.name) {
                        for &i in &c.state_variables {
                            if let Some(v) = ctx.state_vars.get(i) {
                                state_names.insert(v.name.as_str());
                            }
                        }
                    }
                }
            }
            for param in &func.params {
                if !param.name.is_empty() && state_names.contains(param.name.as_str()) {
                    out.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(),
                        &format!("Parameter `{}` shadows a state variable of the same name; references in the body bind to the parameter, not the state variable.", param.name),
                        if func.body_source.contains(&param.name) { Some(&param.name) } else { None },
                        "Rename the parameter (or the state variable) so the intended storage is unambiguous.",
                        Some("CWE-710"), Some("SWC-119")));
                    break; // one finding per function
                }
            }
        }
        out
    }
}

#[allow(dead_code)]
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
#[allow(dead_code)]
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
        StateShadowingDetector.detect(&WorkspaceContext::from_parsed_sources(&[p]))
    }
    #[test]
    fn flags_param_shadowing_state_var() {
        let f = run("contract T { uint256 total; function f(uint256 total) public returns(uint256) { return total; } }");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].detector_id, "SHADOW-01");
    }
    #[test]
    fn clean_when_param_name_differs() {
        let f = run("contract T { uint256 total; function f(uint256 amount) public returns(uint256) { total = amount; return total; } }");
        assert!(f.is_empty(), "{f:?}");
    }
}
