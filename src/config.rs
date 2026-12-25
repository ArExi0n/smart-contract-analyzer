//! `sentinel.toml` configuration.
//!
//! Canonical shape (see `sentinel.toml` example in repo root):
//! ```toml
//! [project]
//! name = "my-project"
//! src_paths = ["src"]
//! exclude_paths = ["test", "script"]
//!
//! [analysis]
//! severity_threshold = "low"
//! fail_on = "high"
//!
//! [detectors]
//! disabled = ["some-detector"]
//!
//! [baseline]
//! path = "sentinel-baseline.json"
//! ```
//! For compatibility with the legacy `arex.toml` shape, `src`/`exclude`
//! are accepted as aliases for `src_paths`/`exclude_paths`, `disable`
//! (singular) as an alias for `disabled`,
//! `detectors.severity_threshold` is honoured as a fallback for
//! `analysis.severity_threshold`, and `[ci] fail_on` as a fallback for
//! `analysis.fail_on`.

use serde::{Deserialize, Serialize};
use std::path::Path;
use std::path::PathBuf;

use crate::detectors::Severity;
use crate::reporting::parse_severity;
use crate::SentinelError;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SentinelConfig {
    #[serde(default)]
    pub project: ProjectConfig,
    #[serde(default)]
    pub analysis: AnalysisConfig,
    #[serde(default)]
    pub detectors: DetectorsConfig,
    #[serde(default)]
    pub baseline: BaselineConfig,
    #[serde(default)]
    pub ci: CiConfig,
    /// CLI-only whitelist (`--detector`): when non-empty, only these
    /// detector ids run. Never deserialized from sentinel.toml.
    #[serde(skip)]
    pub only_detectors: Vec<String>,
    /// CLI-only additions (`--exclude-detector`) to `detectors.disabled`.
    #[serde(skip)]
    pub exclude_detectors: Vec<String>,
    /// CLI-only glob excludes (`--exclude`), matched against root-relative paths.
    #[serde(skip)]
    pub exclude_globs: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default, alias = "src")]
    pub src_paths: Vec<String>,
    #[serde(default, alias = "exclude")]
    pub exclude_paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AnalysisConfig {
    #[serde(default)]
    pub severity_threshold: Option<String>,
    #[serde(default)]
    pub fail_on: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DetectorsConfig {
    #[serde(default, alias = "disable")]
    pub disabled: Vec<String>,
    /// Legacy arex.toml location; fallback for analysis threshold.
    #[serde(default)]
    pub severity_threshold: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BaselineConfig {
    /// Default baseline file used when no --baseline/--write-baseline flag is given.
    #[serde(default)]
    pub path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiConfig {
    #[serde(default = "default_fail_on")]
    pub fail_on: String,
}

impl Default for CiConfig {
    fn default() -> Self {
        Self {
            fail_on: default_fail_on(),
        }
    }
}

fn default_fail_on() -> String {
    "high".to_string()
}

impl SentinelConfig {
    /// Effective severity threshold (analysis takes precedence over legacy detectors key).
    pub fn severity_threshold(&self) -> Option<Severity> {
        let raw = self
            .analysis
            .severity_threshold
            .as_deref()
            .or(self.detectors.severity_threshold.as_deref())?;
        parse_severity(raw)
    }

    /// Effective fail-on severity (analysis.fail_on > ci.fail_on > high).
    /// `"never"` disables CI failing entirely (returns None).
    pub fn fail_on_severity(&self) -> Option<Severity> {
        let raw = self
            .analysis
            .fail_on
            .as_deref()
            .or(Some(self.ci.fail_on.as_str()));
        match raw {
            Some(s) if s.eq_ignore_ascii_case("never") => None,
            Some(s) => Some(parse_severity(s).unwrap_or(Severity::High)),
            None => Some(Severity::High),
        }
    }
}

/// Load config from `path`. If the file does not exist, return defaults.
/// If `path` is a directory, look for `sentinel.toml` inside it.
/// Errors on unreadable/invalid TOML or an invalid severity string.
pub fn load_config(path: &Path) -> Result<SentinelConfig, SentinelError> {
    let file = if path.is_dir() {
        path.join("sentinel.toml")
    } else {
        path.to_path_buf()
    };
    if !file.exists() {
        return Ok(SentinelConfig::default());
    }
    let content = std::fs::read_to_string(&file)
        .map_err(|e| SentinelError::Config(format!("reading {}: {}", file.display(), e)))?;
    let cfg: SentinelConfig = toml::from_str(&content)
        .map_err(|e| SentinelError::Config(format!("parsing {}: {}", file.display(), e)))?;
    validate(&cfg)?;
    Ok(cfg)
}

fn validate(cfg: &SentinelConfig) -> Result<(), SentinelError> {
    for (label, val) in [
        (
            "analysis.severity_threshold",
            cfg.analysis.severity_threshold.as_deref(),
        ),
        (
            "detectors.severity_threshold",
            cfg.detectors.severity_threshold.as_deref(),
        ),
        ("analysis.fail_on", cfg.analysis.fail_on.as_deref()),
    ] {
        if let Some(v) = val {
            if parse_severity(v).is_none() && !v.eq_ignore_ascii_case("never") {
                return Err(SentinelError::Config(format!(
                    "invalid severity '{}' for {}",
                    v, label
                )));
            }
        }
    }
    if parse_severity(&cfg.ci.fail_on).is_none() && !cfg.ci.fail_on.eq_ignore_ascii_case("never") {
        return Err(SentinelError::Config(format!(
            "invalid severity '{}' for ci.fail_on",
            cfg.ci.fail_on
        )));
    }
    Ok(())
}

/// Convenience: load `sentinel.toml` from `root` (absent => defaults).
pub fn load_from_root(root: &Path) -> Result<SentinelConfig, SentinelError> {
    load_config(&root.join("sentinel.toml"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_canonical_toml() {
        let s = r#"
[project]
name = "demo"
src_paths = ["contracts"]
exclude_paths = ["test"]

[analysis]
severity_threshold = "medium"

[detectors]
disabled = ["tx-origin"]

[ci]
fail_on = "critical"
"#;
        let cfg: SentinelConfig = toml::from_str(s).unwrap();
        assert_eq!(cfg.project.name, "demo");
        assert_eq!(cfg.project.src_paths, vec!["contracts"]);
        assert_eq!(cfg.detectors.disabled, vec!["tx-origin"]);
        assert_eq!(cfg.severity_threshold(), Some(Severity::Medium));
        assert_eq!(cfg.fail_on_severity(), Some(Severity::Critical));
    }

    #[test]
    fn analysis_fail_on_and_baseline_path() {
        let s = r#"
[analysis]
fail_on = "medium"

[baseline]
path = "snap/base.json"
"#;
        let cfg: SentinelConfig = toml::from_str(s).unwrap();
        assert_eq!(cfg.fail_on_severity(), Some(Severity::Medium));
        assert_eq!(
            cfg.baseline.path,
            Some(std::path::PathBuf::from("snap/base.json"))
        );
    }

    #[test]
    fn fail_on_never() {
        let s = "[analysis]\nfail_on = \"never\"\n";
        let cfg: SentinelConfig = toml::from_str(s).unwrap();
        assert_eq!(cfg.fail_on_severity(), None);
        let cfg = SentinelConfig::default();
        assert_eq!(cfg.fail_on_severity(), Some(Severity::High));
    }

    #[test]
    fn parse_legacy_arex_shape() {
        let s = r#"
[project]
name = "example"
exclude = ["test/", "script/"]
src = ["src/"]

[detectors]
disable = []
severity_threshold = "low"
enable_all = true

[ci]
fail_on = "high"
"#;
        let cfg: SentinelConfig = toml::from_str(s).unwrap();
        assert_eq!(cfg.project.src_paths, vec!["src/"]);
        assert_eq!(cfg.project.exclude_paths, vec!["test/", "script/"]);
        assert_eq!(cfg.severity_threshold(), Some(Severity::Low));
    }

    #[test]
    fn defaults_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = load_config(&dir.path().join("nope.toml")).unwrap();
        assert_eq!(cfg.fail_on_severity(), Some(Severity::High));
        assert!(cfg.detectors.disabled.is_empty());
    }

    #[test]
    fn parse_sample_from_load() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sentinel.toml");
        std::fs::write(&p, "[ci]\nfail_on = \"low\"\n").unwrap();
        let cfg = load_config(&p).unwrap();
        assert_eq!(cfg.fail_on_severity(), Some(Severity::Low));
    }
}
