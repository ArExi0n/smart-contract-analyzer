//! Report rendering: terminal, JSON, SARIF 2.1.0, Markdown.

use crate::detectors::{Finding, Severity};
use std::collections::BTreeMap;

pub fn severity_label(s: &Severity) -> &'static str {
    match s {
        Severity::Informational => "informational",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

pub fn parse_severity(s: &str) -> Option<Severity> {
    match s.trim().to_ascii_lowercase().as_str() {
        "informational" | "info" | "informational " => Some(Severity::Informational),
        "low" => Some(Severity::Low),
        "medium" | "med" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" | "crit" => Some(Severity::Critical),
        _ => None,
    }
}

/// Keep findings with severity >= min (Severity derives Ord).
pub fn filter_by_severity(findings: &[Finding], min: Severity) -> Vec<Finding> {
    findings
        .iter()
        .filter(|f| f.severity >= min)
        .cloned()
        .collect()
}

/// Count findings by severity label (all levels present, ordered).
pub fn count_by_severity(findings: &[Finding]) -> BTreeMap<String, usize> {
    let mut m: BTreeMap<String, usize> = ["informational", "low", "medium", "high", "critical"]
        .iter()
        .map(|s| (s.to_string(), 0usize))
        .collect();
    for f in findings {
        *m.entry(severity_label(&f.severity).to_string())
            .or_insert(0) += 1;
    }
    m
}

fn use_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    // colored crate also checks its own env; honor CLICOLOR=0 there.
    true
}

pub fn render_terminal(findings: &[Finding], severity_filter: Option<Severity>) -> String {
    let filtered: Vec<Finding> = match severity_filter {
        Some(min) => filter_by_severity(findings, min),
        None => findings.to_vec(),
    };
    let color = use_color();
    let mut out = String::new();
    if color {
        use colored::Colorize;
        out.push_str(&format!("{}\n\n", "Sentinel findings".bold().to_string()));
    } else {
        out.push_str("Sentinel findings\n\n");
    }
    if filtered.is_empty() {
        out.push_str("No findings.\n");
        return out;
    }
    let counts = count_by_severity(&filtered);
    out.push_str(&format!("{} finding(s):\n", filtered.len()));
    for (sev, n) in &counts {
        if *n > 0 {
            out.push_str(&format!("  {}: {}\n", sev, n));
        }
    }
    out.push('\n');
    for f in &filtered {
        let label = severity_label(&f.severity).to_ascii_uppercase();
        let header = if color {
            use colored::Colorize;
            match f.severity {
                Severity::Critical | Severity::High => label.red().bold().to_string(),
                Severity::Medium => label.yellow().to_string(),
                Severity::Low => label.cyan().to_string(),
                Severity::Informational => label.normal().to_string(),
            }
        } else {
            label
        };
        out.push_str(&format!(
            "[{}] {} ({})\n  {}:{}",
            header,
            f.title,
            f.detector_id,
            f.file.display(),
            f.line
        ));
        if !f.contract_name.is_empty() || !f.function_name.is_empty() {
            out.push_str(&format!("  {}::{}", f.contract_name, f.function_name));
        }
        out.push('\n');
        if !f.description.is_empty() {
            out.push_str(&format!("  {}\n", f.description));
        }
        if !f.snippet.trim().is_empty() {
            out.push_str(&format!("  {}\n", f.snippet.trim()));
        }
        if !f.remediation.is_empty() {
            out.push_str(&format!("  Remediation: {}\n", f.remediation));
        }
        out.push('\n');
    }
    out
}

pub fn confidence_label(c: &crate::detectors::Confidence) -> &'static str {
    match c {
        crate::detectors::Confidence::Low => "low",
        crate::detectors::Confidence::Medium => "medium",
        crate::detectors::Confidence::High => "high",
    }
}

pub fn count_by_confidence(findings: &[Finding]) -> BTreeMap<String, usize> {
    let mut m: BTreeMap<String, usize> = ["low", "medium", "high"]
        .iter()
        .map(|s| (s.to_string(), 0usize))
        .collect();
    for f in findings {
        *m.entry(confidence_label(&f.confidence).to_string())
            .or_insert(0) += 1;
    }
    m
}

/// Sorted copy: (file, line, detector_id, snippet).
pub fn sorted_findings(findings: &[Finding]) -> Vec<Finding> {
    let mut v = findings.to_vec();
    crate::sort_findings(&mut v);
    v
}

/// JSON envelope:
/// `{tool{name,version}, findings(with fingerprint), summary{total,by_severity,
/// by_confidence,files_scanned,suppressed,baselined}, errors}`.
/// Finding files are expected root-relative (analyze relativizes);
/// `errors` paths likewise.
pub fn render_json_report(
    findings: &[Finding],
    errors: &[(std::path::PathBuf, String)],
    files_scanned: usize,
    suppressed: usize,
    baselined: usize,
) -> String {
    let sorted = sorted_findings(findings);
    let findings_json: Vec<_> = sorted
        .iter()
        .map(|f| {
            let mut v = serde_json::to_value(f).unwrap_or(serde_json::Value::Null);
            if let serde_json::Value::Object(ref mut map) = v {
                map.insert(
                    "fingerprint".to_string(),
                    serde_json::Value::String(crate::fingerprint(f)),
                );
                map.insert(
                    "file".to_string(),
                    serde_json::Value::String(f.file.to_string_lossy().replace('\\', "/")),
                );
            }
            v
        })
        .collect();
    let errors_json: Vec<_> = errors
        .iter()
        .map(|(p, e)| {
            serde_json::json!({"file": p.to_string_lossy().replace('\\', "/"), "error": e})
        })
        .collect();
    let doc = serde_json::json!({
        "tool": {"name": "sentinel", "version": env!("CARGO_PKG_VERSION")},
        "findings": findings_json,
        "summary": {
            "total": sorted.len(),
            "by_severity": count_by_severity(&sorted),
            "by_confidence": count_by_confidence(&sorted),
            "files_scanned": files_scanned,
            "suppressed": suppressed,
            "baselined": baselined
        },
        "errors": errors_json
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}

pub fn render_json(findings: &[Finding]) -> String {
    render_json_report(findings, &[], 0, 0, 0)
}

fn sarif_level(s: &Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        _ => "note",
    }
}

/// SARIF with driver rules taken from ALL registered detectors
/// (`registry.list()` tuples), snippet text, startColumn=1 (column is not
/// fabricated beyond the SARIF-required 1), and an invocation whose
/// executionSuccessful reflects "exit != 3".
pub fn render_sarif_with_rules(
    findings: &[Finding],
    tool_name: &str,
    rules: &[(&str, &str, Severity, crate::detectors::Confidence)],
    execution_successful: bool,
) -> String {
    let name = if tool_name.is_empty() {
        "sentinel"
    } else {
        tool_name
    };
    let rules_json: Vec<_> = rules
        .iter()
        .map(|(id, title, sev, conf)| {
            serde_json::json!({
                "id": id,
                "name": id,
                "shortDescription": {"text": title},
                "fullDescription": {"text": title},
                "helpUri": serde_json::Value::Bool(false),
                "defaultConfiguration": {"level": sarif_level(sev)},
                "properties": {
                    "severity": severity_label(sev),
                    "confidence": confidence_label(conf)
                }
            })
        })
        .collect();
    let sorted = sorted_findings(findings);
    let results: Vec<_> = sorted
        .iter()
        .map(|f| {
            serde_json::json!({
                "ruleId": f.detector_id,
                "level": sarif_level(&f.severity),
                "message": {"text": f.title},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file.to_string_lossy().replace('\\', "/")},
                        "region": {
                            "startLine": if f.line == 0 { 1 } else { f.line },
                            "startColumn": 1,
                            "snippet": {"text": f.snippet}
                        }
                    }
                }],
                "properties": {
                    "severity": severity_label(&f.severity),
                    "confidence": confidence_label(&f.confidence),
                    "contract": f.contract_name,
                    "function": f.function_name,
                    "snippet": f.snippet,
                    "remediation": f.remediation,
                    "cwe": f.cwe,
                    "swc": f.swc
                }
            })
        })
        .collect();

    let doc = serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": name,
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": serde_json::Value::Bool(false),
                "rules": rules_json
            }},
            "invocations": [{"executionSuccessful": execution_successful}],
            "results": results
        }]
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}

pub fn render_sarif(findings: &[Finding], tool_name: &str) -> String {
    // Legacy helper: rules derived from findings (deduped by detector_id).
    let mut seen: Vec<String> = Vec::new();
    let mut rules: Vec<(String, String, Severity, crate::detectors::Confidence)> = Vec::new();
    for f in findings {
        if !seen.contains(&f.detector_id) {
            seen.push(f.detector_id.clone());
            rules.push((
                f.detector_id.clone(),
                f.title.clone(),
                f.severity,
                f.confidence,
            ));
        }
    }
    let refs: Vec<(&str, &str, Severity, crate::detectors::Confidence)> = rules
        .iter()
        .map(|(id, t, s, c)| (id.as_str(), t.as_str(), *s, *c))
        .collect();
    render_sarif_with_rules(findings, tool_name, &refs, true)
}

pub fn render_markdown(findings: &[Finding]) -> String {
    let mut out = String::from("# Sentinel Report\n\n");
    out.push_str(&format!("Total findings: {}\n\n", findings.len()));
    out.push_str("## Summary by severity\n\n");
    out.push_str("| Severity | Count |\n|----------|-------|\n");
    for (sev, n) in count_by_severity(findings) {
        out.push_str(&format!("| {} | {} |\n", sev, n));
    }
    out.push_str("\n## Findings\n\n");
    if findings.is_empty() {
        out.push_str("No findings.\n");
        return out;
    }
    out.push_str("| Severity | Detector | Title | Location | Contract::Function |\n");
    out.push_str("|----------|----------|-------|----------|--------------------|\n");
    for f in findings {
        let esc = |s: &str| s.replace('|', "\\|").replace('\n', " ");
        out.push_str(&format!(
            "| {} | {} | {} | {}:{} | {}::{} |\n",
            severity_label(&f.severity),
            esc(&f.detector_id),
            esc(&f.title),
            esc(&f.file.to_string_lossy()),
            f.line,
            esc(&f.contract_name),
            esc(&f.function_name)
        ));
    }
    for f in findings {
        out.push_str(&format!("\n### {} — {}\n\n", f.detector_id, f.title));
        if !f.description.is_empty() {
            out.push_str(&format!("{}\n\n", f.description));
        }
        if !f.snippet.trim().is_empty() {
            out.push_str(&format!("```solidity\n{}\n```\n\n", f.snippet.trim()));
        }
        if !f.remediation.is_empty() {
            out.push_str(&format!("**Remediation:** {}\n\n", f.remediation));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detectors::{Confidence, Finding};
    use std::path::PathBuf;

    fn sample(sev: Severity) -> Finding {
        Finding {
            detector_id: "TEST-001".into(),
            title: "Test finding".into(),
            description: "A test".into(),
            severity: sev,
            confidence: Confidence::High,
            file: PathBuf::from("contracts/Foo.sol"),
            line: 42,
            contract_name: "Foo".into(),
            function_name: "bar".into(),
            snippet: "tx.origin".into(),
            remediation: "Use msg.sender".into(),
            cwe: Some("CWE-477".into()),
            swc: None,
        }
    }

    #[test]
    fn sarif_structure() {
        let v: serde_json::Value =
            serde_json::from_str(&render_sarif(&[sample(Severity::High)], "sentinel")).unwrap();
        assert_eq!(v["version"], "2.1.0");
        assert!(v["$schema"].as_str().unwrap().contains("2.1.0"));
        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "sentinel");
        assert!(!run["tool"]["driver"]["version"]
            .as_str()
            .unwrap()
            .is_empty());
        assert_eq!(run["tool"]["driver"]["rules"][0]["id"], "TEST-001");
        assert_eq!(run["results"][0]["level"], "error");
        assert_eq!(run["results"][0]["ruleId"], "TEST-001");
        assert_eq!(run["invocations"][0]["executionSuccessful"], true);
        let loc = &run["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uri"], "contracts/Foo.sol");
        assert_eq!(loc["region"]["startLine"], 42);
        assert_eq!(loc["region"]["startColumn"], 1);
        assert_eq!(loc["region"]["snippet"]["text"], "tx.origin");
    }

    #[test]
    fn sarif_rules_cover_all_registered() {
        let rules = [
            ("A-1", "Alpha", Severity::Low, Confidence::Low),
            ("B-2", "Beta", Severity::Critical, Confidence::High),
        ];
        let v: serde_json::Value = serde_json::from_str(&render_sarif_with_rules(
            &[sample(Severity::High)],
            "sentinel",
            &rules,
            true,
        ))
        .unwrap();
        let driver_rules = &v["runs"][0]["tool"]["driver"]["rules"];
        assert_eq!(driver_rules.as_array().unwrap().len(), 2);
        assert_eq!(driver_rules[0]["defaultConfiguration"]["level"], "note");
        assert_eq!(driver_rules[1]["defaultConfiguration"]["level"], "error");
    }

    #[test]
    fn json_envelope_shape() {
        let input = vec![sample(Severity::Low), sample(Severity::Critical)];
        let v: serde_json::Value = serde_json::from_str(&render_json(&input)).unwrap();
        assert_eq!(v["tool"]["name"], "sentinel");
        assert!(!v["tool"]["version"].as_str().unwrap().is_empty());
        assert_eq!(v["summary"]["total"], 2);
        assert_eq!(v["summary"]["by_severity"]["critical"], 1);
        assert_eq!(v["summary"]["by_confidence"]["high"], 2);
        assert_eq!(v["summary"]["files_scanned"], 0);
        assert!(v["errors"].is_array());
        let fp = v["findings"][0]["fingerprint"].as_str().unwrap();
        assert_eq!(fp.len(), 64);
        // Every finding round-trips through the Finding type.
        let findings: Vec<Finding> = serde_json::from_value(v["findings"].clone()).unwrap();
        assert_eq!(findings.len(), 2);
    }

    #[test]
    fn markdown_contains_title_and_counts() {
        let md = render_markdown(&[sample(Severity::Medium)]);
        assert!(md.contains("# Sentinel Report"));
        assert!(md.contains("| medium | 1 |"));
    }

    #[test]
    fn severity_filter_and_counts() {
        let input = vec![
            sample(Severity::Low),
            sample(Severity::High),
            sample(Severity::Critical),
        ];
        assert_eq!(filter_by_severity(&input, Severity::High).len(), 2);
        let c = count_by_severity(&input);
        assert_eq!(c["low"], 1);
        assert_eq!(c["critical"], 1);
        assert_eq!(c["informational"], 0);
    }

    #[test]
    fn terminal_renders() {
        // Force NO_COLOR-independent path: just ensure content present.
        let out = render_terminal(&[sample(Severity::High)], None);
        assert!(out.contains("TEST-001") || out.contains("Test finding"));
        assert!(out.contains("contracts/Foo.sol:42") || out.contains("Test finding"));
    }
}
