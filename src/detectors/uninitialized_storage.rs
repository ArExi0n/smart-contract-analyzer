use crate::context::WorkspaceContext;
use crate::detectors::common::{contract_of, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct UninitializedStorageDetector;

impl Detector for UninitializedStorageDetector {
    fn id(&self) -> &str {
        "UNINIT-01"
    }
    fn title(&self) -> &str {
        "Uninitialized storage pointer"
    }
    fn severity(&self) -> &Severity {
        &Severity::High
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Medium
    }
    fn description(&self) -> &str {
        "A storage pointer variable is declared without assignment, pointing at slot 0 by default."
    }
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut out = Vec::new();
        for func in &ctx.functions {
            if skip_kind(ctx, func) {
                continue;
            }
            let stripped = strip_comments(&func.body_source);
            let body = stripped.as_str();
            if has_uninitialized_storage(body) {
                out.push(finding(ctx, func, self.id(), self.title(), *self.severity(), *self.confidence(),
                    "A local `storage` pointer is declared without being assigned (no `=` before the terminating `;`). Uninitialized storage pointers default to slot 0 and writes can corrupt unrelated state.",
                    Some(" storage "),
                    "Initialize storage pointers, e.g. `MyStruct storage s = self.items[id];`.",
                    Some("CWE-908"), Some("SWC-109")));
            }
        }
        out
    }
}

fn has_uninitialized_storage(body: &str) -> bool {
    let mut rest = body;
    while let Some(pos) = rest.find(" storage ") {
        let after = &rest[pos + " storage ".len()..];
        let stmt_end = after.find(';').unwrap_or(after.len());
        let stmt = &after[..stmt_end];
        if !stmt.contains('=') {
            return true;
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
        UninitializedStorageDetector.detect(&WorkspaceContext::from_parsed_sources(&[p]))
    }
    #[test]
    fn flags_uninitialized_storage() {
        let f = run("contract T { struct S { uint a; } mapping(uint=>S) items; function f() public { S storage s; s.a = 1; } }");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].detector_id, "UNINIT-01");
    }
    #[test]
    fn clean_when_initialized() {
        let f = run("contract T { struct S { uint a; } mapping(uint=>S) items; function f(uint id) public { S storage s = items[id]; s.a = 1; } }");
        assert!(f.is_empty(), "{f:?}");
    }
}
