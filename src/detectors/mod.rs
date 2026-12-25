use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::WorkspaceContext;

#[derive(Debug, Clone, Copy, Eq, PartialEq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Finding {
    pub detector_id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub file: PathBuf,
    pub line: usize,
    pub contract_name: String,
    pub function_name: String,
    pub snippet: String,
    pub remediation: String,
    pub cwe: Option<String>,
    pub swc: Option<String>,
}

pub trait Detector: Send + Sync {
    fn id(&self) -> &str;
    fn title(&self) -> &str;
    fn severity(&self) -> &Severity;
    fn confidence(&self) -> &Confidence;
    fn description(&self) -> &str;
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding>;
}

pub mod common;

// Registry holding all detectors.
pub struct DetectorRegistry {
    detectors: Vec<Box<dyn Detector>>,
}

/// Backwards-compatible alias for the original (misspelled) name.
#[deprecated(note = "use DetectorRegistry")]
pub type DetectorRegistery = DetectorRegistry;

impl Default for DetectorRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl DetectorRegistry {
    pub fn new() -> Self {
        Self {
            detectors: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.detectors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.detectors.is_empty()
    }

    /// Run only detectors whose id is in `only` (empty = all).
    pub fn run_filtered(&self, ctx: &WorkspaceContext, only: &[String]) -> Vec<Finding> {
        self.detectors
            .iter()
            .filter(|d| only.is_empty() || only.iter().any(|o| o == d.id()))
            .flat_map(|d| d.detect(ctx))
            .collect()
    }

    pub fn register(&mut self, d: Box<dyn Detector>) {
        self.detectors.push(d);
    }

    pub fn register_defaults(&mut self) {}

    pub fn run_all(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        self.detectors.iter().flat_map(|d| d.detect(ctx)).collect()
    }
    pub fn list(&self) -> Vec<(&str, &str, Severity, Confidence)> {
        self.detectors
            .iter()
            .map(|d| (d.id(), d.title(), *d.severity(), *d.confidence()))
            .collect()
    }
}

pub mod arbitrary_delegatecall;
pub mod arbitrary_transferfrom;
pub mod msg_value_loop;
pub mod reentrancy;
pub mod state_shadowing;
pub mod tx_origin;
pub mod unchecked_call;
pub mod unchecked_transfer;
pub mod uninitialized_storage;
pub mod unsafe_selfdestruct;

pub mod block_randomness;
pub mod calls_in_loop;
pub mod default_visibility;
pub mod division_before_multiply;
pub mod floating_pragma;
pub mod locked_ether;
pub mod missing_gap;
pub mod missing_zero_check;
pub mod strict_balance;
pub mod unsafe_downcast;

pub mod abi_encode_packed;
pub mod assembly_return;
pub mod empty_payable;
pub mod enum_cast;
pub mod multiple_constructors;
pub mod struct_mapping_delete;
pub mod swapped_shift;
pub mod unary_plus;
pub mod unicode_direction;
pub mod unused_return;

pub mod boolean_constant_comparison;
pub mod costly_loop_sload;
pub mod create2_address_reuse;
pub mod delegatecall_in_constructor;
pub mod deprecated_chainlink;
pub mod ecrecover_no_check;
pub mod erc20_approve_race;
pub mod erc777_reentrancy;
pub mod first_depositor;
pub mod hardcoded_gas;
pub mod immutable_in_upgradeable;
pub mod missing_deadline;
pub mod missing_disable_initializers;
pub mod missing_nonce;
pub mod missing_slippage;
pub mod oracle_staleness;
pub mod push0_compatibility;
pub mod single_oracle;
pub mod unprotected_initializer;
pub mod uups_missing_upgrade_auth;
