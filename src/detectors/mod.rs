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

    pub fn register_defaults(&mut self) {
        // Tier 1 — High
        self.register(Box::new(reentrancy::ReentrancyDetector));
        self.register(Box::new(unchecked_call::UncheckedCallDetector));
        self.register(Box::new(unchecked_transfer::UncheckedTransferDetector));
        self.register(Box::new(tx_origin::TxOriginDetector));
        self.register(Box::new(unsafe_selfdestruct::UnsafeSelfdestructDetector));
        self.register(Box::new(
            arbitrary_delegatecall::ArbitraryDelegatecallDetector,
        ));
        self.register(Box::new(
            arbitrary_transferfrom::ArbitraryTransferfromDetector,
        ));
        self.register(Box::new(
            uninitialized_storage::UninitializedStorageDetector,
        ));
        self.register(Box::new(state_shadowing::StateShadowingDetector));
        self.register(Box::new(msg_value_loop::MsgValueLoopDetector));
        // Tier 2 — Medium
        self.register(Box::new(calls_in_loop::CallsInLoopDetector));
        self.register(Box::new(
            division_before_multiply::DivisionBeforeMultiplyDetector,
        ));
        self.register(Box::new(missing_zero_check::MissingZeroCheckDetector));
        self.register(Box::new(locked_ether::LockedEtherDetector));
        self.register(Box::new(block_randomness::BlockRandomnessDetector));
        self.register(Box::new(strict_balance::StrictBalanceDetector));
        self.register(Box::new(floating_pragma::FloatingPragmaDetector));
        self.register(Box::new(unsafe_downcast::UnsafeDowncastDetector));
        self.register(Box::new(missing_gap::MissingGapDetector));
        self.register(Box::new(default_visibility::DefaultVisibilityDetector));
        // Tier 3 — Low / Informational
        self.register(Box::new(unused_return::UnusedReturnDetector));
        self.register(Box::new(abi_encode_packed::AbiEncodePackedDetector));
        self.register(Box::new(struct_mapping_delete::StructMappingDeleteDetector));
        self.register(Box::new(empty_payable::EmptyPayableDetector));
        self.register(Box::new(unicode_direction::UnicodeDirectionDetector));
        self.register(Box::new(unary_plus::UnaryPlusDetector));
        self.register(Box::new(assembly_return::AssemblyReturnDetector));
        self.register(Box::new(swapped_shift::SwappedShiftDetector));
        self.register(Box::new(
            multiple_constructors::MultipleConstructorsDetector,
        ));
        self.register(Box::new(enum_cast::EnumCastDetector));
        self.register(Box::new(
            boolean_constant_comparison::BooleanConstantComparisonDetector,
        ));
        // Oracle / price feeds
        self.register(Box::new(oracle_staleness::OracleStalenessDetector));
        self.register(Box::new(deprecated_chainlink::DeprecatedChainlinkDetector));
        self.register(Box::new(single_oracle::SingleOracleDetector));
        // Proxy / upgradeability
        self.register(Box::new(
            unprotected_initializer::UnprotectedInitializerDetector,
        ));
        self.register(Box::new(
            missing_disable_initializers::MissingDisableInitializersDetector,
        ));
        self.register(Box::new(
            uups_missing_upgrade_auth::UupsMissingUpgradeAuthDetector,
        ));
        self.register(Box::new(
            delegatecall_in_constructor::DelegatecallInConstructorDetector,
        ));
        self.register(Box::new(
            immutable_in_upgradeable::ImmutableInUpgradeableDetector,
        ));
        // Token / DeFi
        self.register(Box::new(erc20_approve_race::Erc20ApproveRaceDetector));
        self.register(Box::new(erc777_reentrancy::Erc777ReentrancyDetector));
        self.register(Box::new(missing_slippage::MissingSlippageDetector));
        self.register(Box::new(missing_deadline::MissingDeadlineDetector));
        self.register(Box::new(first_depositor::FirstDepositorDetector));
        // Signature / crypto
        self.register(Box::new(ecrecover_no_check::EcrecoverNoCheckDetector));
        self.register(Box::new(missing_nonce::MissingNonceDetector));
        // Modern EVM / gas
        self.register(Box::new(push0_compatibility::Push0CompatibilityDetector));
        self.register(Box::new(create2_address_reuse::Create2AddressReuseDetector));
        self.register(Box::new(costly_loop_sload::CostlyLoopSloadDetector));
        self.register(Box::new(hardcoded_gas::HardcodedGasDetector));
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_registry_registers_all_detectors() {
        // Keep in sync with docs/DETECTORS.md row count (list-detectors is the runtime source of truth).
        let mut r = DetectorRegistry::new();
        r.register_defaults();
        assert_eq!(r.len(), 50);
        let mut ids: Vec<&str> = r.list().iter().map(|(id, ..)| *id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), r.len(), "duplicate detector ids");
    }
}
