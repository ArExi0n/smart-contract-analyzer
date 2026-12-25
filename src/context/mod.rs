use std::path::Path;

use solang_parser::helpers::CodeLocation;
use solang_parser::pt::{self, Loc as PtLoc};

use crate::ast::{Loc, ParsedSource};

#[derive(Debug, Clone)]
pub struct ContractInfo {
    pub name: String,
    pub loc: PtLoc,
    pub kind: ContractKind,
    pub events: Vec<String>,
    pub functions: Vec<usize>,
    pub state_variables: Vec<usize>,
    pub bases: Vec<String>,
    pub modifiers: Vec<String>,
    pub source_idx: usize,
    pub has_fallback: bool,
    pub has_receive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractKind {
    Contract,
    Lib,
    Abstract,
    Interface,
}

#[derive(Debug, Clone)]
pub struct FunctionInfo {
    pub name: String,
    pub loc: PtLoc,
    pub mutability: Mutability,
    pub visibility: Visibility,
    pub contract_idx: usize,
    pub modifiers: Vec<String>,
    pub returns: Vec<ParamsInfo>,
    pub params: Vec<ParamsInfo>,
    pub body_source: String,
    pub body_start: usize,
    pub is_constructor: bool,
    pub is_fallback: bool,
    pub is_modifier: bool,
    pub is_receive: bool,
    pub external_calls: Vec<ExternalCallInfo>,
    pub state_writes: Vec<StateWriteInfo>,
    pub source_idx: usize,
    pub has_loops: bool,
    pub has_assembly: bool,
    pub state_reads: Vec<String>,
    pub emits: Vec<EmitInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Visibility {
    Public,
    External,
    Internal,
    Private,
    Default,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mutability {
    Pure,
    View,
    Payable,
    NonPayable,
}

#[derive(Debug, Clone)]
pub struct ParamsInfo {
    pub name: String,
    pub type_name: String,
}

/// Info about external calls within a function
#[derive(Debug, Clone)]
pub struct ExternalCallInfo {
    pub loc: Loc,
    pub target: String,
    pub call_type: ExternalCallType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalCallType {
    Call,
    DelegateCall,
    StaticCall,
    Send,
    Transfer,
    HighLevel,
}

/// Info about state variable write.
#[derive(Debug, Clone)]
pub struct StateWriteInfo {
    pub loc: Loc,
    pub variable_name: String,
}

/// Info about an emit statement
#[derive(Debug, Clone)]
pub struct EmitInfo {
    pub loc: Loc,
    pub event_name: String,
}

/// Extracted state variable information
#[derive(Debug, Clone)]
pub struct StateVarInfo {
    pub name: String,
    pub type_name: String,
    pub loc: PtLoc,
    pub contract_idx: usize,
    pub visibility: Visibility,
    pub is_constant: bool,
    pub is_immutable: bool,
    pub is_initialized: bool,
    pub source_idx: usize,
}

/// The central indexed AST database
pub struct WorkspaceContext {
    pub contracts: Vec<ContractInfo>,
    pub sources: Vec<ParsedSource>,
    pub functions: Vec<FunctionInfo>,
    pub state_vars: Vec<StateVarInfo>,
}

impl WorkspaceContext {
    pub fn from_parsed_sources(sources: &[ParsedSource]) -> Self {
        let mut ctx = WorkspaceContext {
            contracts: Vec::new(),
            sources: sources.to_vec(),
            functions: Vec::new(),
            state_vars: Vec::new(),
        };

        for (source_idx, parsed) in sources.iter().enumerate() {
            for part in &parsed.tree.0 {
                if let pt::SourceUnitPart::ContractDefinition(def) = part {
                    ctx.extract_contract(def, &parsed.source, &parsed.path, source_idx);
                }
            }
        }
        ctx
    }

    fn extract_contract(
        &mut self,
        def: &pt::ContractDefinition,
        source: &str,
        path: &Path,
        source_idx: usize,
    ) {
        let contract_idx = self.contracts.len();
        let name = def
            .name
            .as_ref()
            .map(|s| s.name.clone())
            .unwrap_or_default();
        let kind = match def.ty {
            pt::ContractTy::Contract(_) => ContractKind::Contract,
            pt::ContractTy::Library(_) => ContractKind::Lib,
            pt::ContractTy::Abstract(_) => ContractKind::Abstract,
            pt::ContractTy::Interface(_) => ContractKind::Interface,
        };

        let bases: Vec<String> = def
            .base
            .iter()
            .map(|b| {
                b.name
                    .identifiers
                    .iter()
                    .map(|i| i.name.clone())
                    .collect::<Vec<_>>()
                    .join(".")
            })
            .collect();

        let mut contract_info = ContractInfo {
            name,
            loc: def.loc,
            kind,
            events: Vec::new(),
            functions: Vec::new(),
            state_variables: Vec::new(),
            bases,
            modifiers: Vec::new(),
            source_idx,
            has_fallback: false,
            has_receive: false,
        };

        // Extract all parts of the contract
        for part in &def.parts {
            match part {
                pt::ContractPart::FunctionDefinition(func) => {
                    let func_idx = self.functions.len();
                    contract_info.functions.push(func_idx);
                    self.extract_function(func, source, path, contract_idx, source_idx);
                }
                pt::ContractPart::VariableDefinition(var) => {
                    let var_idx = self.state_vars.len();
                    contract_info.state_variables.push(var_idx);
                    self.extract_state_var(var, source, path, contract_idx, source_idx);
                }
                pt::ContractPart::EventDefinition(ev) => {
                    if let Some(name) = &ev.name {
                        contract_info.events.push(name.name.clone());
                    }
                }
                _ => {}
            }
        }

        let start = contract_info
            .functions
            .first()
            .copied()
            .unwrap_or(self.functions.len());
        for func in &self.functions[start..] {
            if func.is_fallback {
                contract_info.has_fallback = true;
            }
            if func.is_receive {
                contract_info.has_receive = true;
            }
        }

        self.contracts.push(contract_info);
    }

    fn extract_function(
        &mut self,
        func: &pt::FunctionDefinition,
        source: &str,
        path: &std::path::Path,
        contract_idx: usize,
        source_idx: usize,
    ) {
        let name = func
            .name
            .as_ref()
            .map(|n| n.name.clone())
            .unwrap_or_default();

        let is_modifier = matches!(func.ty, pt::FunctionTy::Modifier);
        let (is_constructor, is_receive, is_fallback) = match &func.ty {
            pt::FunctionTy::Constructor => (true, false, false),
            pt::FunctionTy::Receive => (false, true, false),
            pt::FunctionTy::Fallback => (false, false, true),
            pt::FunctionTy::Function => (false, false, false),
            pt::FunctionTy::Modifier => (false, false, false),
        };

        let visibility = func
            .attributes
            .iter()
            .find_map(|attr| match attr {
                pt::FunctionAttribute::Visibility(v) => Some(match v {
                    pt::Visibility::Public(_) => Visibility::Public,
                    pt::Visibility::External(_) => Visibility::External,
                    pt::Visibility::Internal(_) => Visibility::Internal,
                    pt::Visibility::Private(_) => Visibility::Private,
                }),
                _ => None,
            })
            .unwrap_or(Visibility::Default);

        let mutability = func
            .attributes
            .iter()
            .find_map(|attr| match attr {
                pt::FunctionAttribute::Mutability(m) => Some(match m {
                    pt::Mutability::Pure(_) => Mutability::Pure,
                    pt::Mutability::View(_) => Mutability::View,
                    pt::Mutability::Payable(_) => Mutability::Payable,
                    pt::Mutability::Constant(_) => Mutability::View,
                }),
                _ => None,
            })
            .unwrap_or(Mutability::NonPayable);

        let modifiers: Vec<String> = func
            .attributes
            .iter()
            .filter_map(|attr| {
                if let pt::FunctionAttribute::BaseOrModifier(_, base) = attr {
                    Some(
                        base.name
                            .identifiers
                            .iter()
                            .map(|i| i.name.clone())
                            .collect::<Vec<_>>()
                            .join("."),
                    )
                } else {
                    None
                }
            })
            .collect();

        let params = extract_params(&func.params);
        let returns = extract_params(&func.returns);

        let (body_source, body_start) = if let Some(body) = &func.body {
            match body.loc() {
                pt::Loc::File(_, start, end) => {
                    (blank_comments(source.get(start..end).unwrap_or("")), start)
                }
                _ => (String::new(), 0),
            }
        } else {
            (String::new(), 0)
        };

        // Analyze body for external calls, state writes, loops, state reads, and emits
        let external_calls = find_external_calls(&body_source, source, path);
        let state_writes = find_state_writes(&body_source, source, path);
        let state_reads = find_state_reads(&body_source);
        let emits = find_emits(&body_source, source, path);
        let has_loops = body_source.contains("for (")
            || body_source.contains("for(")
            || body_source.contains("while (")
            || body_source.contains("while(")
            || body_source.contains("do {");
        let has_assembly = body_source.contains("assembly {") || body_source.contains("assembly{");

        self.functions.push(FunctionInfo {
            name,
            loc: func.loc,
            contract_idx,
            visibility,
            mutability,
            modifiers,
            params,
            returns,
            is_constructor,
            is_receive,
            is_fallback,
            is_modifier,
            body_source,
            body_start,
            external_calls,
            state_writes,
            state_reads,
            has_loops,
            has_assembly,
            emits,
            source_idx,
        });
    }

    fn extract_state_var(
        &mut self,
        var: &pt::VariableDefinition,
        _source: &str,
        _path: &std::path::Path,
        contract_idx: usize,
        source_idx: usize,
    ) {
        let name = var
            .name
            .as_ref()
            .map(|n| n.name.clone())
            .unwrap_or_default();
        let type_name = format_type(&var.ty);

        let visibility = var
            .attrs
            .iter()
            .find_map(|attr| match attr {
                pt::VariableAttribute::Visibility(v) => Some(match v {
                    pt::Visibility::Public(_) => Visibility::Public,
                    pt::Visibility::External(_) => Visibility::External,
                    pt::Visibility::Internal(_) => Visibility::Internal,
                    pt::Visibility::Private(_) => Visibility::Private,
                }),
                _ => None,
            })
            .unwrap_or(Visibility::Internal);

        let is_constant = var
            .attrs
            .iter()
            .any(|a| matches!(a, pt::VariableAttribute::Constant(_)));
        let is_immutable = var
            .attrs
            .iter()
            .any(|a| matches!(a, pt::VariableAttribute::Immutable(_)));
        let is_initialized = var.initializer.is_some();

        self.state_vars.push(StateVarInfo {
            name,
            type_name,
            loc: var.loc,
            contract_idx,
            visibility,
            is_constant,
            is_immutable,
            is_initialized,
            source_idx,
        });
    }
}

// Helper functions
/// Replace comment bodies with spaces, preserving every byte offset and
/// newline. Detectors must not see guard/sentinel tokens that exist only in
/// prose (`// no address(0) check` would otherwise silence a
/// `!contains("address(0)")` guard). String literals are kept verbatim:
/// signature strings such as `"swap(uint256)"` are legitimate signals.
pub fn blank_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    // Per-byte mask; blanked ranges always cover whole UTF-8 characters.
    let mut blank = vec![false; bytes.len()];
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    blank[i] = true;
                    i += 1;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                blank[i] = true;
                blank[i + 1] = true;
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                        blank[i] = true;
                        blank[i + 1] = true;
                        i += 2;
                        break;
                    }
                    blank[i] = true;
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    // Newlines must survive so line offsets stay exact.
    for (k, b) in bytes.iter().enumerate() {
        if *b == b'\n' {
            blank[k] = false;
        }
    }
    let mut out = String::with_capacity(src.len());
    let mut idx = 0usize;
    for ch in src.chars() {
        let len = ch.len_utf8();
        if blank[idx] {
            for _ in 0..len {
                out.push(' ');
            }
        } else {
            out.push(ch);
        }
        idx += len;
    }
    out
}

fn extract_params(params: &[(pt::Loc, Option<pt::Parameter>)]) -> Vec<ParamsInfo> {
    params
        .iter()
        .filter_map(|(_, p)| {
            p.as_ref().map(|param| ParamsInfo {
                name: param
                    .name
                    .as_ref()
                    .map(|n| n.name.clone())
                    .unwrap_or_default(),
                type_name: format_type(&param.ty),
            })
        })
        .collect()
}

fn format_type(ty: &pt::Expression) -> String {
    match ty {
        pt::Expression::Type(_, ty) => format!("{ty:?}"),
        _ => format!("{ty:?}"),
    }
}

fn find_external_calls(body: &str, _source: &str, path: &std::path::Path) -> Vec<ExternalCallInfo> {
    let mut calls = Vec::new();
    let patterns = [
        (".call{", ExternalCallType::Call),
        (".call(", ExternalCallType::Call),
        (".delegatecall(", ExternalCallType::DelegateCall),
        (".staticcall(", ExternalCallType::StaticCall),
        (".send(", ExternalCallType::Send),
        (".transfer(", ExternalCallType::Transfer),
    ];

    for (pattern, call_type) in &patterns {
        if body.contains(pattern) {
            calls.push(ExternalCallInfo {
                loc: Loc {
                    file: path.to_path_buf(),
                    ..Default::default()
                },
                call_type: call_type.clone(),
                target: String::new(),
            });
        }
    }
    calls
}

fn find_emits(body: &str, _source: &str, path: &std::path::Path) -> Vec<EmitInfo> {
    let mut emits = Vec::new();
    let re = regex::Regex::new(r"emit\s+(\w+)").ok();
    if let Some(re) = re {
        for cap in re.captures_iter(body) {
            if let Some(name) = cap.get(1) {
                emits.push(EmitInfo {
                    event_name: name.as_str().to_string(),
                    loc: Loc {
                        file: path.to_path_buf(),
                        ..Default::default()
                    },
                });
            }
        }
    }
    emits
}

fn find_state_writes(body: &str, _source: &str, path: &std::path::Path) -> Vec<StateWriteInfo> {
    let mut writes = Vec::new();
    // Simple heuristic: look for assignment patterns
    let re = regex::Regex::new(r"(\w+)\s*(?:=|\+=|-=|\*=|/=)").ok();
    if let Some(re) = re {
        for cap in re.captures_iter(body) {
            if let Some(var_name) = cap.get(1) {
                let name = var_name.as_str().to_string();
                // Filter out local variable assignments (simple heuristic)
                if ![
                    "uint", "int", "bool", "address", "string", "bytes", "mapping",
                ]
                .iter()
                .any(|t| name.starts_with(t))
                {
                    writes.push(StateWriteInfo {
                        variable_name: name,
                        loc: Loc {
                            file: path.to_path_buf(),
                            ..Default::default()
                        },
                    });
                }
            }
        }
    }
    writes
}

fn find_state_reads(_body: &str) -> Vec<String> {
    // This is intentionally conservative; false negatives are fine
    Vec::new()
}

#[cfg(test)]
mod blanking_tests {
    use super::*;

    #[test]
    fn blanks_comments_keeps_offsets_and_newlines() {
        let src = "function f() {\n  // deadline check missing\n  g(); /* tx.origin */ h();\n}";
        let out = blank_comments(src);
        assert_eq!(out.len(), src.len());
        assert_eq!(out.lines().count(), src.lines().count());
        assert!(!out.contains("deadline"));
        assert!(!out.contains("tx.origin"));
        assert!(out.contains("g();"));
        assert!(out.contains("h();"));
    }

    #[test]
    fn keeps_string_literals() {
        let src = "router.call(abi.encodeWithSignature(\"swap(uint256)\")); // swap";
        let out = blank_comments(src);
        assert!(out.contains("\"swap(uint256)\""));
        assert!(!out.contains("// swap"));
        assert_eq!(out.len(), src.len());
    }
}
