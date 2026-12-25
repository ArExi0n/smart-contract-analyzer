use clap::{Parser, Subcommand, ValueEnum};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use smartcontract_analyzer::config::{load_config, SentinelConfig};
use smartcontract_analyzer::printers;
use smartcontract_analyzer::reporting::{
    count_by_severity, filter_by_severity, parse_severity, render_json_report, render_markdown,
    render_sarif_with_rules, render_terminal, severity_label,
};
use smartcontract_analyzer::{
    analyze, build_context, fingerprint, relativize, sort_findings, DetectorRegistry, Finding,
    SentinelError, Severity,
};

/// Exit codes: 0 pass, 1 findings >= fail_on, 2 usage/config errors,
/// 3 runtime failures.
enum CliError {
    Usage(String),
    Runtime(String),
}

impl CliError {
    fn message(&self) -> &str {
        match self {
            CliError::Usage(m) | CliError::Runtime(m) => m,
        }
    }
    fn code(&self) -> u8 {
        match self {
            CliError::Usage(_) => 2,
            CliError::Runtime(_) => 3,
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "sentinel", version, about = "Smart contract security analyzer")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan a project/file for security findings
    Scan {
        /// Path to scan (project root or .sol file); default: current dir
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = Format::Terminal)]
        format: Format,
        /// Write report to FILE instead of stdout
        #[arg(long)]
        output: Option<PathBuf>,
        /// Minimum severity to report
        #[arg(long)]
        severity: Option<String>,
        /// Fail (exit 1) if any finding at/above this severity (overrides config)
        #[arg(long)]
        fail_on: Option<String>,
        /// Explicit config file (default: <path>/sentinel.toml if present)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Baseline JSON file of fingerprints to suppress (read). Defaults to
        /// [baseline].path from config if unset.
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Write current fingerprints to FILE and exit 0 (cannot combine with --baseline)
        #[arg(long = "write-baseline")]
        write_baseline: Option<PathBuf>,
        /// Alias for --write-baseline: write fingerprints to FILE and exit 0
        #[arg(long = "update-baseline", value_name = "FILE")]
        update_baseline: Option<PathBuf>,
        /// Run only this detector ID (repeatable; unknown ID is a usage error)
        #[arg(long = "detector")]
        detector: Vec<String>,
        /// Disable this detector ID (repeatable; unknown ID is a usage error)
        #[arg(long = "exclude-detector")]
        exclude_detector: Vec<String>,
        /// Exclude files matching this glob (repeatable), relative to scan root
        #[arg(long = "exclude")]
        exclude: Vec<String>,
        /// Suppress non-report output on stderr
        #[arg(long, short)]
        quiet: bool,
    },
    /// List registered detectors
    ListDetectors,
    /// Print a structural summary built from the workspace context.
    /// One of: inheritance, functions, state-vars, external-calls, permissions
    Print {
        what: String,
        #[arg(default_value = ".")]
        path: PathBuf,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Format {
    Terminal,
    Json,
    Sarif,
    Markdown,
}

const PRINTER_NAMES: [&str; 5] = [
    "inheritance",
    "functions",
    "state-vars",
    "external-calls",
    "permissions",
];

fn parse_sev(s: &str, label: &str) -> Result<Severity, CliError> {
    parse_severity(s)
        .ok_or_else(|| CliError::Usage(format!("invalid severity '{}' for {}", s, label)))
}

fn resolve_config(
    scan_path: &Path,
    explicit: &Option<PathBuf>,
) -> Result<SentinelConfig, CliError> {
    let target = match explicit {
        Some(p) => p.clone(),
        None => {
            if scan_path.is_file() {
                scan_path
                    .parent()
                    .map(|d| d.join("sentinel.toml"))
                    .unwrap_or_else(|| PathBuf::from("sentinel.toml"))
            } else {
                scan_path.join("sentinel.toml")
            }
        }
    };
    if explicit.is_some() && !target.exists() {
        return Err(CliError::Usage(format!(
            "config file not found: {}",
            target.display()
        )));
    }
    load_config(&target).map_err(|e| match e {
        SentinelError::Config(m) => CliError::Usage(m),
        other => CliError::Runtime(other.to_string()),
    })
}

fn map_sentinel(e: SentinelError) -> CliError {
    match e {
        SentinelError::Config(m) => CliError::Usage(m),
        other => CliError::Runtime(other.to_string()),
    }
}

fn load_baseline(path: &Path) -> Result<HashSet<String>, CliError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| CliError::Runtime(format!("reading baseline {}: {}", path.display(), e)))?;
    let v: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| CliError::Runtime(format!("malformed baseline {}: {}", path.display(), e)))?;
    let mut set = HashSet::new();
    match &v {
        serde_json::Value::Array(arr) => {
            // Legacy plain-array format (still accepted on read).
            for item in arr {
                if let Some(s) = item.as_str() {
                    set.insert(s.to_string());
                } else if let Some(s) = item.get("fingerprint").and_then(|x| x.as_str()) {
                    set.insert(s.to_string());
                } else {
                    return Err(CliError::Runtime(format!(
                        "malformed baseline {}: fingerprint entries must be strings",
                        path.display()
                    )));
                }
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(version) = map.get("version") {
                if version.as_i64() != Some(1) {
                    return Err(CliError::Runtime(format!(
                        "malformed baseline {}: unsupported version {:?}",
                        path.display(),
                        version
                    )));
                }
            }
            match map.get("fingerprints") {
                Some(serde_json::Value::Array(arr)) => {
                    for item in arr {
                        match item.as_str() {
                            Some(s) => {
                                set.insert(s.to_string());
                            }
                            None => {
                                return Err(CliError::Runtime(format!(
                                    "malformed baseline {}: fingerprints must be strings",
                                    path.display()
                                )))
                            }
                        }
                    }
                }
                _ => {
                    return Err(CliError::Runtime(format!(
                        "malformed baseline {}: missing fingerprints array",
                        path.display()
                    )))
                }
            }
        }
        _ => {
            return Err(CliError::Runtime(format!(
                "malformed baseline {}: expected object or array",
                path.display()
            )))
        }
    }
    Ok(set)
}

fn write_baseline(path: &Path, findings: &[Finding]) -> Result<(), CliError> {
    let mut fps: Vec<String> = findings.iter().map(fingerprint).collect();
    fps.sort();
    fps.dedup();
    let doc = serde_json::json!({
        "version": 1,
        "tool": "sentinel",
        "fingerprints": fps
    });
    let text = serde_json::to_string_pretty(&doc).map_err(|e| CliError::Runtime(e.to_string()))?;
    std::fs::write(path, text + "\n")
        .map_err(|e| CliError::Runtime(format!("writing baseline {}: {}", path.display(), e)))
}

struct ScanArgs {
    path: PathBuf,
    format: Format,
    output: Option<PathBuf>,
    severity: Option<String>,
    fail_on: Option<String>,
    config: Option<PathBuf>,
    baseline: Option<PathBuf>,
    write_baseline: Option<PathBuf>,
    update_baseline: Option<PathBuf>,
    detector: Vec<String>,
    exclude_detector: Vec<String>,
    exclude: Vec<String>,
    quiet: bool,
}

/// `--output -` (or unset) means stdout.
fn is_stdout(path: &Path) -> bool {
    path == Path::new("-")
}

/// Relative config paths (baseline.path) resolve against the scan root.
fn resolve_against_root(p: &Path, root: &Path) -> PathBuf {
    if p.is_absolute() {
        return p.to_path_buf();
    }
    let base = if root.is_dir() {
        root.to_path_buf()
    } else {
        root.parent().map(|d| d.to_path_buf()).unwrap_or_default()
    };
    base.join(p)
}

fn run_scan(args: ScanArgs) -> Result<i32, CliError> {
    // Conflicting baseline flags -> usage (2).
    let write_target: Option<PathBuf> = match (&args.write_baseline, &args.update_baseline) {
        (Some(w), Some(u)) if w == u => Some(w.clone()),
        (Some(_), Some(_)) => {
            return Err(CliError::Usage(
                "--write-baseline and --update-baseline are aliases; pass only one".into(),
            ))
        }
        (Some(w), None) => Some(w.clone()),
        (None, Some(u)) => Some(u.clone()),
        (None, None) => None,
    };
    if write_target.is_some() && args.baseline.is_some() {
        return Err(CliError::Usage(
            "--baseline (read) conflicts with --write-baseline/--update-baseline (write)".into(),
        ));
    }

    // Severity / fail-on flag parsing -> usage (2) before any I/O.
    // `--fail-on never` disables exit 1 entirely.
    let threshold = match &args.severity {
        Some(s) => Some(parse_sev(s, "--severity")?),
        None => None,
    };
    let cli_fail_on: Option<Option<Severity>> = match &args.fail_on {
        Some(s) if s.eq_ignore_ascii_case("never") => Some(None),
        Some(s) => Some(Some(parse_sev(s, "--fail-on")?)),
        None => None,
    };

    let mut cfg = resolve_config(&args.path, &args.config)?;
    let threshold = threshold.or(cfg.severity_threshold());
    let fail_on = cli_fail_on.unwrap_or_else(|| cfg.fail_on_severity());

    // Merge CLI detector selectors and glob excludes into the config so the
    // core pipeline honors a single source of truth. Validate IDs against
    // the registry up-front: usage errors (2) precede runtime errors (3).
    let mut registry = DetectorRegistry::new();
    registry.register_defaults();
    let registered: Vec<&str> = registry.list().iter().map(|(id, ..)| *id).collect();
    for id in args.detector.iter().chain(args.exclude_detector.iter()) {
        if !registered.contains(&id.as_str()) {
            return Err(CliError::Usage(format!(
                "unknown detector id '{}' (see `sentinel list-detectors`)",
                id
            )));
        }
    }
    cfg.only_detectors = args.detector.clone();
    cfg.exclude_detectors = args.exclude_detector.clone();
    cfg.exclude_globs = args.exclude.clone();

    // Missing scan path -> runtime (3).
    if !args.path.exists() {
        return Err(CliError::Runtime(format!(
            "path does not exist: {}",
            args.path.display()
        )));
    }

    let mut report = analyze(&args.path, &cfg).map_err(map_sentinel)?;

    if let Some(min) = threshold {
        report.findings = filter_by_severity(&report.findings, min);
    }

    // Write-baseline mode: write fingerprints, exit 0 without failing.
    if let Some(bp) = &write_target {
        write_baseline(bp, &report.findings)?;
        if !args.quiet {
            eprintln!(
                "wrote {} baseline fingerprint(s) to {}",
                report.findings.len(),
                bp.display()
            );
        }
        return Ok(0);
    }

    // Read-baseline mode (flag, else config baseline.path).
    let baseline_target = args.baseline.clone().or_else(|| {
        cfg.baseline
            .path
            .as_deref()
            .map(|p| resolve_against_root(p, &args.path))
    });
    let mut baselined = 0usize;
    if let Some(bp) = &baseline_target {
        let base = load_baseline(bp)?;
        let present: HashSet<String> = report.findings.iter().map(fingerprint).collect();
        let stale = base.iter().filter(|fp| !present.contains(*fp)).count();
        if stale > 0 && !args.quiet {
            eprintln!(
                "warning: baseline {}: {} stale fingerprint(s) no longer match any finding",
                bp.display(),
                stale
            );
        }
        let before = report.findings.len();
        report.findings.retain(|f| !base.contains(&fingerprint(f)));
        baselined = before - report.findings.len();
        if !args.quiet {
            eprintln!("baseline: suppressed {} finding(s)", baselined);
        }
    }
    sort_findings(&mut report.findings);

    // Registry rules for SARIF (source of truth: registry.list()).
    let rules = registry.list();

    let errors_rel: Vec<(PathBuf, String)> = report
        .skipped_files
        .iter()
        .map(|(p, e)| (relativize(p, &args.path), e.clone()))
        .collect();

    let output = match args.format {
        Format::Terminal => render_terminal(&report.findings, threshold),
        Format::Json => render_json_report(
            &report.findings,
            &errors_rel,
            report.source_files,
            report.suppressed,
            baselined,
        ),
        Format::Sarif => render_sarif_with_rules(&report.findings, "sentinel", &rules, true),
        Format::Markdown => render_markdown(&report.findings),
    };

    match &args.output {
        Some(p) if !is_stdout(p) => std::fs::write(p, &output)
            .map_err(|e| CliError::Runtime(format!("writing {}: {}", p.display(), e)))?,
        _ => print!("{}", output),
    }

    if !args.quiet {
        let counts = count_by_severity(&report.findings);
        let summary: Vec<String> = counts
            .iter()
            .filter(|(_, n)| **n > 0)
            .map(|(k, n)| format!("{}={}", k, n))
            .collect();
        eprintln!(
            "scanned {} file(s), {} detector(s) run, {} finding(s)[{}] ({} skipped, {} suppressed, {} baselined)",
            report.source_files,
            report.detectors_run,
            report.findings.len(),
            summary.join(", "),
            report.skipped_files.len(),
            report.suppressed,
            baselined
        );
    }

    let failing = fail_on.map_or(false, |fo| report.findings.iter().any(|f| f.severity >= fo));
    Ok(if failing { 1 } else { 0 })
}

fn run_print(what: &str, path: &Path) -> Result<i32, CliError> {
    if !PRINTER_NAMES.contains(&what) {
        return Err(CliError::Usage(format!(
            "unknown printer '{}'; valid names: {}",
            what,
            PRINTER_NAMES.join(", ")
        )));
    }
    if !path.exists() {
        return Err(CliError::Runtime(format!(
            "path does not exist: {}",
            path.display()
        )));
    }
    let (ctx, skipped) = build_context(path).map_err(map_sentinel)?;
    for (p, e) in &skipped {
        eprintln!("warning: skipping {}: {}", p.display(), e);
    }
    let out = match what {
        "inheritance" => printers::print_inheritance(&ctx),
        "functions" => printers::print_functions(&ctx),
        "state-vars" => printers::print_state_variable(&ctx),
        "external-calls" => printers::print_external_calls(&ctx),
        "permissions" => printers::print_permissions(&ctx),
        _ => unreachable!(),
    };
    print!("{}", out);
    Ok(0)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code: Result<i32, CliError> = match cli.command {
        Commands::Scan {
            path,
            format,
            output,
            severity,
            fail_on,
            config,
            baseline,
            write_baseline,
            update_baseline,
            detector,
            exclude_detector,
            exclude,
            quiet,
        } => run_scan(ScanArgs {
            path,
            format,
            output,
            severity,
            fail_on,
            config,
            baseline,
            write_baseline,
            update_baseline,
            detector,
            exclude_detector,
            exclude,
            quiet,
        }),
        Commands::ListDetectors => {
            let mut reg = DetectorRegistry::new();
            reg.register_defaults();
            let list = reg.list();
            if list.is_empty() {
                println!("No detectors registered.");
            } else {
                println!(
                    "{:<32} {:<40} {:<16} {}",
                    "ID", "TITLE", "SEVERITY", "CONFIDENCE"
                );
                for (id, title, sev, conf) in &list {
                    println!(
                        "{:<32} {:<40} {:<16} {:?}",
                        id,
                        title,
                        severity_label(sev),
                        conf
                    );
                }
                println!("\n{} detector(s)", list.len());
            }
            Ok(0)
        }
        Commands::Print { what, path } => run_print(&what, &path),
    };
    match code {
        Ok(c) => ExitCode::from(c as u8),
        Err(e) => {
            eprintln!("error: {}", e.message());
            ExitCode::from(e.code())
        }
    }
}
