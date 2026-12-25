//! Fixture-level sanity checks: vulnerable fixtures must trigger the expected
//! detectors; the safe reference fixture must not trigger High-severity ones.

use std::path::Path;

use smartcontract_analyzer::ast::parse_solidity;
use smartcontract_analyzer::context::WorkspaceContext;
use smartcontract_analyzer::detectors::{DetectorRegistry, Severity};

fn run(dir: &str) -> Vec<smartcontract_analyzer::detectors::Finding> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(dir);
    let mut sources = Vec::new();
    for e in std::fs::read_dir(&base).unwrap().flatten() {
        let path = e.path();
        if path.extension().map(|x| x == "sol").unwrap_or(false) {
            let src = std::fs::read_to_string(&path).unwrap();
            sources.push(parse_solidity(&src, &path).expect("fixture parses"));
        }
    }
    assert!(!sources.is_empty(), "no fixtures under {dir}");
    let ctx = WorkspaceContext::from_parsed_sources(&sources);
    let mut reg = DetectorRegistry::new();
    reg.register_defaults();
    reg.run_all(&ctx)
}

#[test]
fn vulnerable_fixtures_trigger_expected_detectors() {
    let findings = run("vulnerable");
    assert!(
        findings.iter().all(|f| f.line >= 1),
        "every finding must carry a valid line"
    );
    let ids: Vec<&str> = findings.iter().map(|f| f.detector_id.as_str()).collect();
    let mut uniq = ids.clone();
    uniq.sort();
    uniq.dedup();
    for expected in [
        "TXORIGIN-01",
        "DESTRUCT-01",
        "REENT-01",
        "PRAGMA-01",
        "RAND-01",
        "PRECISION-01",
        "CAST-01",
        "QUALITY-01",
        "ORACLE-02",
        "ORACLE-03",
        "CRYPTO-01",
        "CRYPTO-02",
        "DEFI-02",
        "UNCHECKED-01",
        "UNCHECKED-02",
        "ZERO-01",
        "DEFI-01",
        "EVM-01",
    ] {
        assert!(
            uniq.contains(&expected),
            "expected {expected} to fire on vulnerable fixtures, fired: {uniq:?}"
        );
    }
}

#[test]
fn safe_fixture_avoids_high_findings() {
    let high: Vec<_> = run("safe")
        .into_iter()
        .filter(|f| matches!(f.severity, Severity::High | Severity::Critical))
        .map(|f| (f.detector_id, f.contract_name, f.function_name, f.snippet))
        .collect();
    assert!(
        high.is_empty(),
        "safe fixture must not trigger High/Critical detectors: {high:?}"
    );
}
