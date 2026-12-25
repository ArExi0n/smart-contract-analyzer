//! Shared helpers for pattern-based detectors.
//!
//! Detectors operate on the indexed [`WorkspaceContext`]: the raw
//! `body_source` (function-body text) is the primary signal, plus the
//! contract/function metadata extracted during context building. Keep
//! detectors conservative — prefer a false negative over flagging
//! known-safe patterns (guards listed in each detector).

use crate::context::{ContractInfo, FunctionInfo, WorkspaceContext};
use crate::detectors::{Confidence, Finding, Severity};
use solang_parser::pt::Loc as PtLoc;
use std::path::PathBuf;

/// Contract that owns `func`, if any.
pub fn contract_of<'a>(ctx: &'a WorkspaceContext, func: &FunctionInfo) -> Option<&'a ContractInfo> {
    ctx.contracts.get(func.contract_idx)
}

/// 1-based line of `func`'s declaration in its source file.
pub fn func_line(ctx: &WorkspaceContext, func: &FunctionInfo) -> usize {
    let source = ctx.sources.get(func.source_idx);
    match &func.loc {
        PtLoc::File(_, start, _) => source
            .map(|s| offset_to_line(&s.source, *start))
            .unwrap_or(1),
        _ => 1,
    }
}

/// (file, line) of `func`, optionally offset to a needle inside its body.
pub fn resolve_location(
    ctx: &WorkspaceContext,
    func: &FunctionInfo,
    needle: Option<&str>,
) -> (PathBuf, usize) {
    let file = ctx
        .sources
        .get(func.source_idx)
        .map(|s| s.path.clone())
        .unwrap_or_default();
    let mut line = func_line(ctx, func);
    if let (Some(needle), Some(src)) = (needle, ctx.sources.get(func.source_idx)) {
        if let Some(pos) = func.body_source.find(needle) {
            let abs = func.body_start + pos;
            line = offset_to_line(&src.source, abs.min(src.source.len()));
        }
    }
    (file, line)
}

pub fn offset_to_line(source: &str, offset: usize) -> usize {
    let mut end = offset.min(source.len());
    while end > 0 && !source.is_char_boundary(end) {
        end -= 1;
    }
    source[..end].bytes().filter(|&b| b == b'\n').count() + 1
}

/// Build a finding for `func`. `needle` (first occurrence in the body, if
/// given) pinpoints the reported line; fall back to the declaration line.
#[allow(clippy::too_many_arguments)]
pub fn finding(
    ctx: &WorkspaceContext,
    func: &FunctionInfo,
    detector_id: &str,
    title: &str,
    severity: Severity,
    confidence: Confidence,
    description: &str,
    needle: Option<&str>,
    remediation: &str,
    cwe: Option<&str>,
    swc: Option<&str>,
) -> Finding {
    let (file, line) = resolve_location(ctx, func, needle);
    let snippet = needle
        .and_then(|n| func.body_source.find(n))
        .map(|pos| {
            func.body_source[pos..]
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string()
        })
        .unwrap_or_else(|| func.name.clone());
    Finding {
        detector_id: detector_id.to_string(),
        title: title.to_string(),
        description: description.to_string(),
        severity,
        confidence,
        file,
        line,
        contract_name: contract_of(ctx, func)
            .map(|c| c.name.clone())
            .unwrap_or_default(),
        function_name: func.name.clone(),
        snippet,
        remediation: remediation.to_string(),
        cwe: cwe.map(str::to_string),
        swc: swc.map(str::to_string),
    }
}

/// True if `body` contains any of `patterns`.
pub fn contains_any(body: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|p| body.contains(p))
}

/// True if any modifier on `func` matches any of `patterns` (substring, case-sensitive as written).
pub fn has_modifier(func: &FunctionInfo, patterns: &[&str]) -> bool {
    func.modifiers
        .iter()
        .any(|m| patterns.iter().any(|p| m.contains(p)))
}

/// True if the contract inherits (directly, by name) any of `bases`.
pub fn inherits_any(contract: &ContractInfo, bases: &[&str]) -> bool {
    contract
        .bases
        .iter()
        .any(|b| bases.iter().any(|x| b.contains(x)))
}

/// First matching pattern present in `body`, in pattern order.
pub fn first_match<'a>(body: &str, patterns: &'a [&'a str]) -> Option<&'a str> {
    patterns.iter().find(|p| body.contains(**p)).copied()
}
