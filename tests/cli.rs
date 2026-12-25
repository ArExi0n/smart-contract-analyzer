//! End-to-end CLI tests for the `sentinel` binary.
//!
//! Note: the detector registry now ships 31 wired detectors (merged to main),
//! so the vulnerable fixture produces a High `TXORIGIN-01` finding and a
//! Medium `PRAGMA-01` finding. Tests that only inspect output pass
//! `--fail-on never` to keep exit 0 deterministic.

use assert_cmd::Command;
use std::fs;
use tempfile::TempDir;

const VULN_SRC: &str = r#"
pragma solidity ^0.8.20;
contract Vulnerable {
    function auth() public {
        require(tx.origin == msg.sender);
    }
}
"#;

fn write_vulnerable(dir: &TempDir) {
    fs::write(dir.path().join("Vulnerable.sol"), VULN_SRC).unwrap();
}

fn scan_json(dir: &std::path::Path, extra: &[&str]) -> serde_json::Value {
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    let out = cmd
        .args(["scan", "--format", "json", "--fail-on", "never"])
        .args(extra)
        .arg(dir)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    serde_json::from_slice(&out).unwrap()
}

#[test]
fn scan_json_envelope() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    let v = scan_json(dir.path(), &[]);
    assert_eq!(v["tool"]["name"], "sentinel");
    assert!(!v["tool"]["version"].as_str().unwrap().is_empty());
    assert_eq!(v["summary"]["files_scanned"], 1);
    assert!(v["errors"].is_array());
    // The merged registry actually detects tx.origin usage.
    let ids: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["detector_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"TXORIGIN-01"), "findings: {:?}", ids);
    for f in v["findings"].as_array().unwrap() {
        assert_eq!(f["fingerprint"].as_str().unwrap().len(), 64);
    }
}

#[test]
fn default_fail_on_high_exits_1() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    // No --fail-on override: High finding => exit 1.
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "-q"])
        .arg(dir.path())
        .assert()
        .code(1);
}

#[test]
fn severity_flag_filters_output() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    let v = scan_json(dir.path(), &["--severity", "critical"]);
    assert_eq!(v["summary"]["total"], 0);
}

#[test]
fn help_succeeds() {
    Command::cargo_bin("sentinel")
        .unwrap()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicates::str::contains("sentinel"));
}

#[test]
fn list_detectors_succeeds() {
    Command::cargo_bin("sentinel")
        .unwrap()
        .arg("list-detectors")
        .assert()
        .success()
        .stdout(predicates::str::contains("TXORIGIN-01"));
}

#[test]
fn detector_flag_selects_single_detector() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    let v = scan_json(dir.path(), &["--detector", "PRAGMA-01"]);
    let findings = v["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert!(findings.iter().all(|f| f["detector_id"] == "PRAGMA-01"));
}

#[test]
fn exclude_detector_flag_hides_finding() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    let v = scan_json(dir.path(), &["--exclude-detector", "TXORIGIN-01"]);
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["detector_id"] != "TXORIGIN-01"));
}

#[test]
fn unknown_detector_flag_exit_2() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "--detector", "NO-SUCH-01"])
        .arg(dir.path())
        .assert()
        .code(2);
}

#[test]
fn exclude_glob_skips_files() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    fs::create_dir(dir.path().join("vendor")).unwrap();
    fs::write(
        dir.path().join("vendor/Dep.sol"),
        "pragma solidity 0.8.20;\ncontract Dep {}\n",
    )
    .unwrap();
    let v = scan_json(dir.path(), &["--exclude", "vendor/**"]);
    assert_eq!(v["summary"]["files_scanned"], 1);
    let v = scan_json(dir.path(), &[]);
    assert_eq!(v["summary"]["files_scanned"], 2);
}

#[test]
fn scan_terminal_and_markdown_and_sarif() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    for fmt in ["terminal", "markdown", "sarif"] {
        let mut cmd = Command::cargo_bin("sentinel").unwrap();
        cmd.args(["scan", "--format", fmt, "--fail-on", "never"])
            .arg(dir.path());
        let out = cmd.assert().success().get_output().stdout.clone();
        let s = String::from_utf8_lossy(&out);
        if fmt == "sarif" {
            let v: serde_json::Value = serde_json::from_str(&s).unwrap();
            assert_eq!(v["version"], "2.1.0");
            assert!(v["runs"].is_array());
            assert_eq!(v["runs"][0]["invocations"][0]["executionSuccessful"], true);
            // Rules come from the full registry.
            assert_eq!(
                v["runs"][0]["tool"]["driver"]["rules"]
                    .as_array()
                    .unwrap()
                    .len(),
                31
            );
            // Relative artifact URIs with forward slashes.
            let uri = v["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
                ["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
                .to_string();
            assert!(!uri.starts_with('/') && !uri.contains('\\'));
        } else if fmt == "markdown" {
            assert!(s.contains("# Sentinel Report"));
        } else {
            assert!(!s.is_empty());
        }
    }
}

#[test]
fn output_dash_writes_stdout_and_file_writes_file() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    // "-" means stdout.
    let out = Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "scan",
            "--format",
            "json",
            "--fail-on",
            "never",
            "--output",
            "-",
        ])
        .arg(dir.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    serde_json::from_slice::<serde_json::Value>(&out).unwrap();
    // Real file path writes and stdout stays empty.
    let target = dir.path().join("report.json");
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "--format", "json", "--fail-on", "never", "--output"])
        .arg(&target)
        .arg(dir.path())
        .assert()
        .success();
    fs::read_to_string(&target).unwrap();
}

#[test]
fn output_write_failure_exit_3() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "--output", "/nonexistent-dir-xyz/report.json"])
        .arg(dir.path())
        .assert()
        .code(3);
}

#[test]
fn print_subcommands_succeed() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    for printer in [
        "inheritance",
        "functions",
        "state-vars",
        "external-calls",
        "permissions",
    ] {
        Command::cargo_bin("sentinel")
            .unwrap()
            .args(["print", printer])
            .arg(dir.path())
            .assert()
            .success();
    }
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["print", "functions"])
        .arg(dir.path())
        .assert()
        .success()
        .stdout(predicates::str::contains("auth"));
}

#[test]
fn write_baseline_format_and_roundtrip() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    let baseline = dir.path().join("baseline.json");
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "--write-baseline"])
        .arg(&baseline)
        .arg(dir.path())
        .assert()
        .success();
    let v: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&baseline).unwrap()).unwrap();
    assert_eq!(v["version"], 1);
    assert_eq!(v["tool"], "sentinel");
    let fps = v["fingerprints"].as_array().unwrap();
    assert!(!fps.is_empty());
    // Fingerprints sorted and hex.
    let strs: Vec<&str> = fps.iter().map(|x| x.as_str().unwrap()).collect();
    let mut sorted = strs.clone();
    sorted.sort_unstable();
    assert_eq!(strs, sorted);
    // Reading it back suppresses all findings => exit 0, baselined counted.
    let out = Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "--format", "json", "--baseline"])
        .arg(&baseline)
        .arg(dir.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["findings"].as_array().unwrap().len(), 0);
    assert!(v["summary"]["baselined"].as_u64().unwrap() >= 1);
}

#[test]
fn update_baseline_is_write_baseline_alias() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    let baseline = dir.path().join("b.json");
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "--update-baseline"])
        .arg(&baseline)
        .arg(dir.path())
        .assert()
        .success();
    assert!(baseline.exists());
    // Conflicts with --baseline (read+write) => exit 2.
    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "scan",
            "--baseline",
            "a.json",
            "--update-baseline",
            "b.json",
        ])
        .arg(dir.path())
        .assert()
        .code(2);
}

#[test]
fn baseline_path_from_config_is_read() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    let baseline = dir.path().join("base.json");
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "--write-baseline"])
        .arg(&baseline)
        .arg(dir.path())
        .assert()
        .success();
    fs::write(
        dir.path().join("sentinel.toml"),
        "[baseline]\npath = \"base.json\"\n",
    )
    .unwrap();
    // Plain scan (default fail-on high): everything baselined => exit 0.
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "-q"])
        .arg(dir.path())
        .assert()
        .success();
}

#[test]
fn stale_baseline_warns_without_failing() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    let baseline = dir.path().join("base.json");
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "--write-baseline"])
        .arg(&baseline)
        .arg(dir.path())
        .assert()
        .success();
    // Replace with safe code; baseline entries are now stale.
    fs::write(
        dir.path().join("Vulnerable.sol"),
        "pragma solidity 0.8.20;\ncontract Safe { function a() public view returns (uint256) { return 1; } }\n",
    )
    .unwrap();
    let out = Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "--baseline"])
        .arg(&baseline)
        .arg(dir.path())
        .assert()
        .success()
        .get_output()
        .clone();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(stderr.contains("stale"), "stderr: {}", stderr);
}

#[test]
fn inline_suppressions_end_to_end() {
    let dir = TempDir::new().unwrap();
    // Next-line directive on a function declaration suppresses the whole body.
    fs::write(
        dir.path().join("Suppressed.sol"),
        "pragma solidity ^0.8.20;\ncontract Suppressed {\n    // sentinel-disable-next-line TXORIGIN-01\n    function auth() public {\n        require(tx.origin == msg.sender);\n    }\n}\n",
    )
    .unwrap();
    fs::write(dir.path().join("NotSuppressed.sol"), VULN_SRC).unwrap();
    let v = scan_json(dir.path(), &["--detector", "TXORIGIN-01"]);
    let tx: Vec<&serde_json::Value> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["file"] == "NotSuppressed.sol")
        .collect();
    let sup: Vec<&serde_json::Value> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["file"] == "Suppressed.sol")
        .collect();
    assert_eq!(tx.len(), 1);
    assert!(sup.is_empty());
    assert_eq!(v["summary"]["suppressed"].as_u64().unwrap(), 1);
}

#[test]
fn unknown_suppression_id_warns_only() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.path().join("A.sol"),
        "// sentinel-disable-next-line NOT-A-REAL-ID\npragma solidity 0.8.20;\ncontract A {}\n",
    )
    .unwrap();
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan"])
        .arg(dir.path())
        .assert()
        .success()
        .stderr(predicates::str::contains("NOT-A-REAL-ID"));
}

#[test]
fn missing_path_exit_3() {
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "/definitely/does/not/exist-xyz"])
        .assert()
        .code(3);
}

#[test]
fn empty_dir_exit_3() {
    let dir = TempDir::new().unwrap();
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan"])
        .arg(dir.path())
        .assert()
        .code(3);
}

#[test]
fn explicit_missing_config_exit_2() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "--config"])
        .arg(dir.path().join("nope.toml"))
        .arg(dir.path())
        .assert()
        .code(2);
}

#[test]
fn malformed_config_exit_2() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    fs::write(dir.path().join("sentinel.toml"), "not = valid = toml").unwrap();
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan"])
        .arg(dir.path())
        .assert()
        .code(2);
}

#[test]
fn malformed_baseline_exit_3() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    let bad = dir.path().join("bad.json");
    fs::write(&bad, "not json").unwrap();
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "--baseline"])
        .arg(&bad)
        .arg(dir.path())
        .assert()
        .code(3);
}

#[test]
fn conflicting_baseline_flags_exit_2() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "--baseline", "a.json", "--write-baseline", "b.json"])
        .arg(dir.path())
        .assert()
        .code(2);
}

#[test]
fn unknown_printer_exit_2_lists_valid() {
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["print", "bogus"])
        .assert()
        .code(2)
        .stderr(predicates::str::contains("state-vars"));
}

#[test]
fn unknown_detector_in_config_exit_2() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    fs::write(
        dir.path().join("sentinel.toml"),
        "[detectors]\ndisabled = [\"no-such-detector\"]\n",
    )
    .unwrap();
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan"])
        .arg(dir.path())
        .assert()
        .code(2);
}

#[test]
fn parse_failure_of_one_file_still_succeeds_with_errors() {
    let dir = TempDir::new().unwrap();
    write_vulnerable(&dir);
    fs::write(dir.path().join("Broken.sol"), "contract {{{").unwrap();
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    let out = cmd
        .args(["scan", "--format", "json", "--fail-on", "never"])
        .arg(dir.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["summary"]["files_scanned"], 1);
    assert_eq!(v["errors"].as_array().unwrap().len(), 1);
}

#[test]
fn bad_flag_exit_2() {
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["scan", "--bogus-flag"])
        .assert()
        .code(2);
}
