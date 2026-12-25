pub mod ast;
pub mod compiler;
pub mod config;
pub mod context;
pub mod detectors;
pub mod ingestion;
pub mod printers;
pub mod reporting;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub use crate::ast::*;
pub use crate::compiler::*;
pub use crate::context::*;
pub use crate::detectors::*;
pub use crate::ingestion::*;
pub use crate::printers::*;
pub use crate::reporting::*;

#[derive(Debug, thiserror::Error)]
pub enum SentinelError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Compilation error: {0}")]
    Compilation(String),
    #[error("Analysis error: {0}")]
    Analysis(String),
    #[error("Configuration error: {0}")]
    Config(String),
    #[error("Parse error: {0}")]
    Parse(String),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub struct AnalysisReport {
    pub findings: Vec<Finding>,
    pub project_type: ProjectType,
    /// Number of source files successfully parsed.
    pub source_files: usize,
    /// Number of .sol files discovered (before parsing).
    pub discovered_files: usize,
    /// Number of detectors registered (before disabled filtering).
    pub detectors_run: usize,
    /// Findings removed by inline suppressions.
    pub suppressed: usize,
    /// Non-fatal warnings (e.g. suppression naming an unknown detector).
    pub warnings: Vec<String>,
    /// Files skipped due to parse/IO errors: (path, error message).
    pub skipped_files: Vec<(PathBuf, String)>,
}

/// Make `path` relative to `root` when possible (forward-slash friendly via PathBuf).
pub fn relativize(path: &Path, root: &Path) -> PathBuf {
    let base = if root.is_file() {
        root.parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
    } else {
        root.to_path_buf()
    };
    if let Ok(rel) = path.strip_prefix(&base) {
        return rel.to_path_buf();
    }
    // Try canonical forms (handles "." / symlinked temp dirs).
    if let (Ok(p), Ok(b)) = (std::fs::canonicalize(path), std::fs::canonicalize(&base)) {
        if let Ok(rel) = p.strip_prefix(&b) {
            return rel.to_path_buf();
        }
    }
    path.to_path_buf()
}

/// Stable fingerprint for baseline matching:
/// `sha256(detector_id|relative_file|contract|function|trimmed_snippet_first_line)`
/// Line number deliberately excluded, so unrelated edits above a finding
/// don't resurrect it. `f.file` should already be root-relative (analyze
/// relativizes); callers with absolute paths should use `fingerprint_relative`.
pub fn fingerprint(f: &Finding) -> String {
    fingerprint_for(
        &f.detector_id,
        &f.file,
        &f.contract_name,
        &f.function_name,
        &f.snippet,
    )
}

pub fn fingerprint_relative(f: &Finding, root: &Path) -> String {
    let rel = relativize(&f.file, root);
    fingerprint_for(
        &f.detector_id,
        &rel,
        &f.contract_name,
        &f.function_name,
        &f.snippet,
    )
}

fn fingerprint_for(
    detector_id: &str,
    file: &Path,
    contract: &str,
    function: &str,
    snippet: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let first_line = snippet.lines().next().unwrap_or("").trim();
    let file_str = file.to_string_lossy().replace('\\', "/");
    let material = format!(
        "{}|{}|{}|{}|{}",
        detector_id, file_str, contract, function, first_line
    );
    let mut h = Sha256::new();
    h.update(material.as_bytes());
    hex::encode(h.finalize())
}

/// Suppression directives recognised in source comments (line based).
/// A detector ID is *required* — there is no bare suppress-all form:
/// - `sentinel-disable-next-line <ID>`: suppresses findings with that ID on
///   the following line. If that following line is a function(-like)
///   declaration, findings anywhere within the function body span are
///   suppressed instead.
/// - `sentinel-disable-line <ID>`: suppresses findings with that ID on the
///   same line (typically trailing comment).
/// A trailing ` -- reason` is ignored. Multiple IDs may be comma/space
/// separated. Unknown IDs produce a stderr warning only (see `warnings`).
#[derive(Default)]
struct Suppressions {
    /// file -> target line -> ids
    by_line: HashMap<PathBuf, HashMap<usize, Vec<String>>>,
    /// file -> (start line, end line, ids) for function-body spans.
    spans: HashMap<PathBuf, Vec<(usize, usize, Vec<String>)>>,
    /// Every (file, line, id) mentioned, for unknown-ID warnings.
    mentioned: Vec<(PathBuf, usize, String)>,
}

fn func_decl_re() -> &'static regex::Regex {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"\b(function|constructor|receive|fallback|modifier)\b").unwrap()
    })
}

/// 0-based index of the line holding the closing brace of the body that
/// starts at/after `start_idx`. Brace counting is naive (braces inside
/// string literals or comments are rare in declaration headers and the
/// heuristic only widens suppression scope slightly in pathological cases).
fn function_body_end(lines: &[&str], start_idx: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut started = false;
    for (i, line) in lines.iter().enumerate().skip(start_idx) {
        for ch in line.chars() {
            match ch {
                '{' => {
                    depth += 1;
                    started = true;
                }
                '}' => {
                    depth -= 1;
                    if started && depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn parse_suppression_ids(rest: &str) -> Vec<String> {
    // Ignore trailing " -- reason".
    let rest = match rest.find(" --") {
        Some(i) => &rest[..i],
        None => rest,
    };
    rest.trim_start_matches(|c: char| c == ':' || c == '-')
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_suppressions(sources: &[(PathBuf, String)], root: &Path) -> Suppressions {
    let mut sup = Suppressions::default();
    for (abs_path, text) in sources {
        // Findings are relativized against root before suppression, so the
        // directive maps must be keyed by the root-relative path too.
        let path = relativize(abs_path, root);
        let lines: Vec<&str> = text.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            let lineno = idx + 1;
            // Order matters: check next-line before line (shared prefix).
            if let Some(pos) = line.find("sentinel-disable-next-line") {
                let ids = parse_suppression_ids(&line[pos + "sentinel-disable-next-line".len()..]);
                for id in &ids {
                    sup.mentioned.push((path.clone(), lineno, id.clone()));
                }
                if ids.is_empty() {
                    continue;
                }
                let target = lineno + 1; // 1-based line after the comment
                let mut spanned = false;
                if let Some(t) = lines.get(target - 1) {
                    let trimmed = t.trim();
                    if !trimmed.is_empty() && func_decl_re().is_match(trimmed) {
                        if let Some(end_idx) = function_body_end(&lines, target - 1) {
                            sup.spans.entry(path.clone()).or_default().push((
                                target,
                                end_idx + 1,
                                ids.clone(),
                            ));
                            spanned = true;
                        }
                    }
                }
                if !spanned {
                    sup.by_line
                        .entry(path.clone())
                        .or_default()
                        .insert(target, ids);
                }
            } else if let Some(pos) = line.find("sentinel-disable-line") {
                let ids = parse_suppression_ids(&line[pos + "sentinel-disable-line".len()..]);
                for id in &ids {
                    sup.mentioned.push((path.clone(), lineno, id.clone()));
                }
                if !ids.is_empty() {
                    sup.by_line
                        .entry(path.clone())
                        .or_default()
                        .insert(lineno, ids);
                }
            }
        }
    }
    sup
}

fn is_suppressed(f: &Finding, sup: &Suppressions) -> bool {
    if let Some(lines) = sup.by_line.get(&f.file) {
        if let Some(ids) = lines.get(&f.line) {
            if ids.iter().any(|i| i == &f.detector_id) {
                return true;
            }
        }
    }
    if let Some(spans) = sup.spans.get(&f.file) {
        if spans.iter().any(|(start, end, ids)| {
            f.line >= *start && f.line <= *end && ids.iter().any(|i| i == &f.detector_id)
        }) {
            return true;
        }
    }
    false
}

/// File exclusion filter built from config `project.exclude_paths` and CLI
/// `--exclude` globs, matched against root-relative paths (forward slashes).
/// Entries containing glob metacharacters use globset; plain entries match
/// path components (so `test` or `src/legacy` exclude whole directories).
struct FileFilter {
    plain: Vec<String>,
    globs: Vec<globset::GlobMatcher>,
}

impl FileFilter {
    fn new<'a>(entries: impl Iterator<Item = &'a str>) -> Self {
        let mut plain = Vec::new();
        let mut globs = Vec::new();
        for entry in entries {
            let entry = entry.trim().trim_end_matches('/');
            if entry.is_empty() {
                continue;
            }
            if entry.contains(['*', '?', '[']) {
                if let Ok(g) = globset::Glob::new(entry) {
                    globs.push(g.compile_matcher());
                    continue;
                }
            }
            plain.push(entry.to_string());
        }
        Self { plain, globs }
    }

    fn is_excluded(&self, rel: &Path) -> bool {
        let s = rel.to_string_lossy().replace('\\', "/");
        if self.plain.iter().any(|p| {
            s == *p
                || s.starts_with(&format!("{p}/"))
                || rel.components().any(|c| c.as_os_str() == p.as_str())
        }) {
            return true;
        }
        let file_name = rel.file_name().map(|n| n.to_string_lossy().into_owned());
        self.globs.iter().any(|g| {
            g.is_match(s.as_str()) || file_name.as_deref().map(|f| g.is_match(f)).unwrap_or(false)
        })
    }
}

pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then(a.line.cmp(&b.line))
            .then(a.detector_id.cmp(&b.detector_id))
            .then(a.snippet.cmp(&b.snippet))
    });
}

pub fn analyze(
    root: &Path,
    config: &config::SentinelConfig,
) -> Result<AnalysisReport, SentinelError> {
    let discovered = ProjectDiscoverer::discover(root)?;
    let project_type = discovered.project_type.clone();

    // If root itself is a .sol file, discover() (Bare search) may miss it
    // depending on layout; handle explicitly.
    let mut files = discovered.source_files.clone();
    if root.is_file()
        && root.extension().map(|e| e == "sol").unwrap_or(false)
        && !files.contains(&root.to_path_buf())
    {
        files.push(root.to_path_buf());
    }

    // project.src_paths narrows the scan to files under those dirs (directory
    // scans only; an explicit single-file target is always kept).
    if root.is_dir() && !config.project.src_paths.is_empty() {
        let roots: Vec<String> = config
            .project
            .src_paths
            .iter()
            .map(|p| p.trim().trim_end_matches('/').to_string())
            .filter(|p| !p.is_empty())
            .collect();
        files.retain(|f| {
            let s = relativize(f, root).to_string_lossy().replace('\\', "/");
            roots
                .iter()
                .any(|r| s == *r || s.starts_with(&format!("{r}/")))
        });
    }
    // project.exclude_paths + CLI --exclude globs.
    let filter = FileFilter::new(
        config
            .project
            .exclude_paths
            .iter()
            .map(|s| s.as_str())
            .chain(config.exclude_globs.iter().map(|s| s.as_str())),
    );
    if !filter.plain.is_empty() || !filter.globs.is_empty() {
        files.retain(|f| !filter.is_excluded(&relativize(f, root)));
    }

    let mut parsed = Vec::new();
    let mut skipped_files: Vec<(PathBuf, String)> = Vec::new();
    let mut raw_sources: Vec<(PathBuf, String)> = Vec::new();
    for file in &files {
        match std::fs::read_to_string(file) {
            Ok(text) => {
                raw_sources.push((file.clone(), text.clone()));
                match parse_solidity(&text, file) {
                    Ok(p) => parsed.push(p),
                    Err(e) => {
                        eprintln!("warning: skipping {}: {}", file.display(), e);
                        skipped_files.push((file.clone(), e));
                    }
                }
            }
            Err(e) => {
                let msg = e.to_string();
                eprintln!("warning: skipping {}: {}", file.display(), msg);
                skipped_files.push((file.clone(), msg));
            }
        }
    }
    let discovered_files = files.len();
    if discovered_files == 0 {
        return Err(SentinelError::Analysis(format!(
            "no Solidity source files found under {}",
            root.display()
        )));
    }
    let source_files = parsed.len();
    if source_files == 0 {
        return Err(SentinelError::Analysis(format!(
            "no Solidity files could be parsed under {} ({} skipped)",
            root.display(),
            skipped_files.len()
        )));
    }
    let ctx = WorkspaceContext::from_parsed_sources(&parsed);

    let mut registry = DetectorRegistry::new();
    registry.register_defaults();
    let detectors_run = registry.len();
    let registered_ids: Vec<String> = registry
        .list()
        .iter()
        .map(|(id, ..)| id.to_string())
        .collect();

    // Unknown detector IDs in config or CLI selectors are configuration
    // (usage) errors.
    let check_id = |id: &str, ctx_label: &str| -> Result<(), SentinelError> {
        if !registered_ids.iter().any(|r| r == id) {
            return Err(SentinelError::Config(format!(
                "unknown detector id '{}' in {} (registered: {})",
                id,
                ctx_label,
                if registered_ids.is_empty() {
                    "<none>".to_string()
                } else {
                    registered_ids.join(", ")
                }
            )));
        }
        Ok(())
    };
    for id in config
        .detectors
        .disabled
        .iter()
        .chain(config.exclude_detectors.iter())
    {
        check_id(id, "detectors.disabled / --exclude-detector")?;
    }
    for id in &config.only_detectors {
        check_id(id, "--detector")?;
    }

    let mut findings = if config.only_detectors.is_empty() {
        registry.run_all(&ctx)
    } else {
        registry.run_filtered(&ctx, &config.only_detectors)
    };
    // Normalize finding paths to be relative to the scan root.
    for f in &mut findings {
        f.file = relativize(&f.file, root);
    }

    // Disabled detector list (config + CLI) + severity threshold.
    let disabled: HashSet<&str> = config
        .detectors
        .disabled
        .iter()
        .chain(config.exclude_detectors.iter())
        .map(|s| s.as_str())
        .collect();
    if !disabled.is_empty() {
        findings.retain(|f| !disabled.contains(f.detector_id.as_str()));
    }
    if let Some(threshold) = config.severity_threshold() {
        findings = filter_by_severity(&findings, threshold);
    }

    // Inline suppressions (require a detector ID; unknown IDs warn only).
    let sup = parse_suppressions(&raw_sources, root);
    let mut warnings: Vec<String> = Vec::new();
    for (p, line, id) in &sup.mentioned {
        if !registered_ids.iter().any(|r| r == id) {
            warnings.push(format!(
                "unknown detector id '{}' in suppression at {}:{}",
                id,
                p.display(),
                line
            ));
        }
    }
    for w in &warnings {
        eprintln!("warning: {}", w);
    }
    let before = findings.len();
    findings.retain(|f| !is_suppressed(f, &sup));
    let suppressed = before - findings.len();

    sort_findings(&mut findings);

    Ok(AnalysisReport {
        findings,
        project_type,
        source_files,
        discovered_files,
        detectors_run,
        suppressed,
        warnings,
        skipped_files,
    })
}

/// Build a WorkspaceContext for `root` (used by `print` subcommand).
pub fn build_context(
    root: &Path,
) -> Result<(WorkspaceContext, Vec<(PathBuf, String)>), SentinelError> {
    let discovered = ProjectDiscoverer::discover(root)?;
    let mut files = discovered.source_files;
    if root.is_file()
        && root.extension().map(|e| e == "sol").unwrap_or(false)
        && !files.contains(&root.to_path_buf())
    {
        files.push(root.to_path_buf());
    }
    let mut parsed = Vec::new();
    let mut skipped = Vec::new();
    for file in &files {
        match std::fs::read_to_string(file) {
            Ok(text) => match parse_solidity(&text, file) {
                Ok(p) => parsed.push(p),
                Err(e) => skipped.push((file.clone(), e)),
            },
            Err(e) => skipped.push((file.clone(), e.to_string())),
        }
    }
    Ok((WorkspaceContext::from_parsed_sources(&parsed), skipped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detectors::{Confidence, Severity};

    fn finding(line: usize, id: &str) -> Finding {
        Finding {
            detector_id: id.into(),
            title: "t".into(),
            description: "d".into(),
            severity: Severity::High,
            confidence: Confidence::High,
            file: PathBuf::from("A.sol"),
            line,
            contract_name: "A".into(),
            function_name: "f".into(),
            snippet: "x".into(),
            remediation: String::new(),
            cwe: None,
            swc: None,
        }
    }

    #[test]
    fn suppression_next_line_and_line_require_id() {
        let src = "\
            // sentinel-disable-next-line TX-ORIGIN -- reason\n\
            tx.origin\n\
            call // sentinel-disable-line REENTRANCY\n\
            // sentinel-disable-next-line\n\
            tx.origin\n";
        let sup = parse_suppressions(&[(PathBuf::from("A.sol"), src.to_string())], Path::new("."));
        assert!(is_suppressed(&finding(2, "TX-ORIGIN"), &sup));
        assert!(!is_suppressed(&finding(2, "OTHER"), &sup));
        assert!(is_suppressed(&finding(3, "REENTRANCY"), &sup));
        assert!(!is_suppressed(&finding(3, "TX-ORIGIN"), &sup));
        // Bare directive (no ID) suppresses nothing.
        assert!(!is_suppressed(&finding(5, "TX-ORIGIN"), &sup));
    }

    #[test]
    fn suppression_next_line_on_function_decl_spans_whole_body() {
        let src = "// sentinel-disable-next-line TXORIGIN-01\nfunction auth() public {\n    tx.origin;\n    more();\n}\nafter();\n";
        let sup = parse_suppressions(&[(PathBuf::from("A.sol"), src.to_string())], Path::new("."));
        // Findings anywhere within lines 2..=5 (declaration to closing brace).
        assert!(is_suppressed(&finding(2, "TXORIGIN-01"), &sup));
        assert!(is_suppressed(&finding(3, "TXORIGIN-01"), &sup));
        assert!(is_suppressed(&finding(5, "TXORIGIN-01"), &sup));
        // Outside the body or other ids are untouched.
        assert!(!is_suppressed(&finding(6, "TXORIGIN-01"), &sup));
        assert!(!is_suppressed(&finding(3, "OTHER-01"), &sup));
    }

    #[test]
    fn file_filter_matches_dirs_and_globs() {
        let f = FileFilter::new(["test", "lib/**/*.sol", "script/"].into_iter());
        assert!(f.is_excluded(Path::new("test/Foo.t.sol")));
        assert!(f.is_excluded(Path::new("lib/vendor/X.sol")));
        assert!(f.is_excluded(Path::new("script/Deploy.sol")));
        assert!(!f.is_excluded(Path::new("src/Main.sol")));
    }

    #[test]
    fn fingerprint_is_sha256_and_excludes_line() {
        let a = fingerprint(&finding(2, "TX-ORIGIN"));
        let b = fingerprint(&finding(99, "TX-ORIGIN"));
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn analyze_temp_project_finds_tx_origin() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Foo.sol"),
            "pragma solidity ^0.8.20;\ncontract Foo { function f() public { address x = tx.origin; } }\n",
        )
        .unwrap();
        let cfg = config::SentinelConfig::default();
        let report = analyze(dir.path(), &cfg).unwrap();
        assert_eq!(report.source_files, 1);
        assert_eq!(report.detectors_run, 31);
        // Default registry (from main) reports tx.origin usage.
        assert!(report
            .findings
            .iter()
            .any(|f| f.detector_id == "TXORIGIN-01"));
        // Finding paths are root-relative.
        assert!(report
            .findings
            .iter()
            .all(|f| f.file == PathBuf::from("Foo.sol")));
    }
}
