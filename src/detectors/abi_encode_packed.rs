use crate::context::{FunctionInfo, WorkspaceContext};
use crate::detectors::{Confidence, Detector, Finding, Severity};
use solang_parser::pt::Loc as PtLoc;

pub struct AbiEncodePackedDetector;

impl Detector for AbiEncodePackedDetector {
    fn id(&self) -> &str {
        "ABI_ENCODE_PACKED"
    }
    fn title(&self) -> &str {
        "abi.encodePacked with Dynamics"
    }
    fn severity(&self) -> &Severity {
        &Severity::Low
    }
    fn confidence(&self) -> &Confidence {
        &Confidence::Low
    }
    fn description(&self) -> &str {
        "abi.encodePacked can lead to hash collisions."
    }

    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();

        for func in &ctx.functions {
            if func.body_source.contains("abi.encodePacked(") && func.body_source.contains(",") {
                let (file, line) = resolve_location(ctx, func);
                findings.push(Finding {
                    detector_id: self.id().to_string(),
                    title: self.title().to_string(),
                    descirption: self.description().to_string(),
                    sevierty: *self.severity(),
                    confidence: *self.confidence(),
                    file,
                    line,
                    contract_name: ctx
                        .contracts
                        .get(func.contract_idx)
                        .map(|c| c.name.clone())
                        .unwrap_or_default(),
                    function_name: func.name.clone(),
                    snippet: "abi.encodePacked".to_string(),
                    remediation: "Use abi.encode() instead if packing multiple dynamic parameters"
                        .to_string(),
                    cwe: None,
                    swc: None,
                });
            }
        }

        findings
    }
}

fn resolve_location(
    ctx: &WorkspaceContext,
    func: &FunctionInfo,
) -> (std::path::PathBuf, usize) {
    let source = ctx.sources.get(func.source_idx);
    let file = source
        .map(|s| s.path.clone())
        .unwrap_or_default();

    // `PtLoc::start()` panics on non-file locations, so match instead.
    let line = match &func.loc {
        PtLoc::File(_, start, _) => source
            .map(|s| offset_to_line(&s.source, *start))
            .unwrap_or(1),
        _ => 1,
    };

    (file, line)
}

fn offset_to_line(source: &str, offset: usize) -> usize {
    let mut end = offset.min(source.len());
    while end > 0 && !source.is_char_boundary(end) {
        end -= 1;
    }
    source[..end].bytes().filter(|&b| b == b'\n').count() + 1
}
