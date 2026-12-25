# Detector catalog

The **registry is the source of truth** for which detectors are
implemented. This table is the full catalog of **50 planned detector
IDs**; in the current build, `sentinel list-detectors` reports the 31
implemented and registered detectors (Tiers 1–3), and the source files
for the remaining 19 IDs exist as placeholders awaiting implementation.
If this table and `list-detectors` disagree about an implemented
detector, trust `list-detectors` and fix this file.

Severity is the detector's default severity (`informational` < `low` <
`medium` < `high` < `critical`) — registered for implemented detectors,
documented target for placeholder rows. Confidence is not listed per
row; see `list-detectors` for the registered confidence of each
implemented detector.

Every detector can be suppressed inline with
`// sentinel-disable-next-line <ID>` or `// sentinel-disable-line <ID>`
(see [USAGE.md](USAGE.md)); the detector ID is required. The
`Suppression` column shows the next-line form with the row's ID.

Shared rules for all body detectors (enforced in detector code, not in
this table): contracts of kind `ContractKind::Interface` are skipped
(`Abstract`/`Lib` are scanned only when a detector targets them);
an authorization modifier (e.g. `onlyOwner`, `auth`-style guards)
**never** suppresses reentrancy, unchecked-call, or
delegatecall-target findings (`nonReentrant` may only downgrade
reentrancy where a detector explicitly checks for it);
`internal`/`private` functions downgrade attack-surface findings
rather than suppressing them outright.

## Tier 1 — exploitable / classic vulnerabilities

| ID | File | Name | Severity | What it flags | Suppression |
|---|---|---|---|---|---|
| REENT-01 | `src/detectors/reentrancy.rs` | Reentrancy | High | External call before state updates in the same function body (checks-effects-interactions violation). `nonReentrant`-style guards are not treated as removing the finding by auth modifiers. | `// sentinel-disable-next-line REENT-01` |
| UNCHECKED-01 | `src/detectors/unchecked_call.rs` | Unchecked low-level call | High | `.call()` / `.delegatecall()` / `.staticcall()` result ignored, or success boolean never checked. | `// sentinel-disable-next-line UNCHECKED-01` |
| UNCHECKED-02 | `src/detectors/unchecked_transfer.rs` | Unchecked token transfer | High | ERC-20 `transfer`/`transferFrom` return value ignored. | `// sentinel-disable-next-line UNCHECKED-02` |
| TXORIGIN-01 | `src/detectors/tx_origin.rs` | `tx.origin` authentication | High | `tx.origin` used in an authorization comparison. | `// sentinel-disable-next-line TXORIGIN-01` |
| DESTRUCT-01 | `src/detectors/unsafe_selfdestruct.rs` | Unprotected `selfdestruct` | High | `selfdestruct`/`suicide` reachable without an obvious access-control guard in the function/modifier names. | `// sentinel-disable-next-line DESTRUCT-01` |
| DELEGATECALL-01 | `src/detectors/arbitrary_delegatecall.rs` | Arbitrary `delegatecall` target | High | `delegatecall` whose target is a parameter or otherwise not a fixed, known address. An auth modifier does not suppress this. | `// sentinel-disable-next-line DELEGATECALL-01` |
| TRANSFER-01 | `src/detectors/arbitrary_transferfrom.rs` | Arbitrary `transferFrom` source | High | `transferFrom` pulling from an address taken from a parameter without an allowance/owner check pattern in the body. | `// sentinel-disable-next-line TRANSFER-01` |
| UNINIT-01 | `src/detectors/uninitialized_storage.rs` | Uninitialized storage pointer | High | Local storage pointer declared without initialization (pre-0.8.18 style) / uninitialized state variable pattern. | `// sentinel-disable-next-line UNINIT-01` |
| SHADOW-01 | `src/detectors/state_shadowing.rs` | State variable shadowing | High | Local/parameter/derived-contract name shadowing an inherited state variable. | `// sentinel-disable-next-line SHADOW-01` |
| MSGVAL-01 | `src/detectors/msg_value_loop.rs` | `msg.value` inside a loop | High | `msg.value` compared/used inside a loop body, which is constant across iterations. | `// sentinel-disable-next-line MSGVAL-01` |

## Tier 2 — logic, arithmetic, and deployment hazards

| ID | File | Name | Severity | What it flags | Suppression |
|---|---|---|---|---|---|
| LOOP-01 | `src/detectors/calls_in_loop.rs` | External call in loop | Medium | External call inside a `for`/`while` loop body (gas + reentrancy surface). | `// sentinel-disable-next-line LOOP-01` |
| PRECISION-01 | `src/detectors/division_before_multiply.rs` | Division before multiplication | Medium | `a / b * c` ordering that truncates before scaling. | `// sentinel-disable-next-line PRECISION-01` |
| ZERO-01 | `src/detectors/missing_zero_check.rs` | Missing zero-address check | Medium | Address parameter used as recipient/owner with no `address(0)` comparison in the body. | `// sentinel-disable-next-line ZERO-01` |
| LOCKED-01 | `src/detectors/locked_ether.rs` | Locked ether | Medium | Contract can receive ether (`payable`/`receive`) but has no apparent withdrawal/send path. | `// sentinel-disable-next-line LOCKED-01` |
| RAND-01 | `src/detectors/block_randomness.rs` | Weak randomness from block values | Medium | `block.timestamp`/`blockhash`/`block.difficulty` used as a randomness/entropy source. | `// sentinel-disable-next-line RAND-01` |
| BALANCE-01 | `src/detectors/strict_balance.rs` | Strict balance equality | Medium | `address.balance == <amount>` equality that can be griefed by forced ether. | `// sentinel-disable-next-line BALANCE-01` |
| PRAGMA-01 | `src/detectors/floating_pragma.rs` | Floating pragma | Medium | Unspecific `pragma solidity` range instead of a pinned version. | `// sentinel-disable-next-line PRAGMA-01` |
| CAST-01 | `src/detectors/unsafe_downcast.rs` | Unsafe downcast | Medium | Narrowing cast (`uint160(...)`, `address(...)`, etc.) without a preceding bounds/range check pattern. | `// sentinel-disable-next-line CAST-01` |
| GAP-01 | `src/detectors/missing_gap.rs` | Missing storage gap | Medium | Upgradeable-style contract with state variables but no `__gap` storage reservation. | `// sentinel-disable-next-line GAP-01` |
| VIS-01 | `src/detectors/default_visibility.rs` | Default visibility | Medium | Function/state variable with implicit (default) visibility. | `// sentinel-disable-next-line VIS-01` |

## Tier 3 — code quality and correctness footguns

| ID | File | Name | Severity | What it flags | Suppression |
|---|---|---|---|---|---|
| RETURN-01 | `src/detectors/unused_return.rs` | Unused return value | Medium | Call result assigned/returned nowhere and not checked (non-`void` high-level call used as a statement). | `// sentinel-disable-next-line RETURN-01` |
| ENCODE-01 | `src/detectors/abi_encode_packed.rs` | `abi.encodePacked` with dynamic types | Medium | `abi.encodePacked(...)` with multiple/dynamic arguments (hash-collision risk). | `// sentinel-disable-next-line ENCODE-01` |
| STRUCT-01 | `src/detectors/struct_mapping_delete.rs` | Deleting struct mapping entry with mappings inside | Medium | `delete` on a mapping entry whose struct contains a nested mapping/array (delete does not clear them). | `// sentinel-disable-next-line STRUCT-01` |
| PAYABLE-01 | `src/detectors/empty_payable.rs` | Empty `payable` function | Medium | `payable` function/constructor with an empty body and no ether handling. | `// sentinel-disable-next-line PAYABLE-01` |
| UNICODE-01 | `src/detectors/unicode_direction.rs` | Unicode direction override | Medium | Unicode bidi control characters in source/comments that can visually reorder code. | `// sentinel-disable-next-line UNICODE-01` |
| UNARY-01 | `src/detectors/unary_plus.rs` | Unary plus | Low | Unary `+` operator, which has no effect and usually signals a typo. | `// sentinel-disable-next-line UNARY-01` |
| ASM-01 | `src/detectors/assembly_return.rs` | Assembly `return` without length check | Low | Inline assembly `return(...)` whose length is not derived from the returned data. | `// sentinel-disable-next-line ASM-01` |
| SHIFT-01 | `src/detectors/swapped_shift.rs` | Possibly swapped shift operands | Low | Shift amount that is a large literal / `type(...).max`-style value suggestive of reversed operands. | `// sentinel-disable-next-line SHIFT-01` |
| CTOR-01 | `src/detectors/multiple_constructors.rs` | Multiple constructors | Low | More than one constructor definition in a contract (rejected by modern solc; usually a shadowing mistake). | `// sentinel-disable-next-line CTOR-01` |
| ENUM-01 | `src/detectors/enum_cast.rs` | Unsafe enum cast | Low | `Enum(...)` cast from an integer without a range check pattern. | `// sentinel-disable-next-line ENUM-01` |
| QUALITY-01 | `src/detectors/boolean_constant_comparison.rs` | Boolean constant comparison | Low | Comparison of a boolean against `true`/`false` literal (`x == true`). Also listed under Gas below; counted **once**. | `// sentinel-disable-next-line QUALITY-01` |

## Oracle

| ID | File | Name | Severity | What it flags | Suppression |
|---|---|---|---|---|---|
| ORACLE-01 | `src/detectors/oracle_staleness.rs` | Missing staleness check | Medium | `latestRoundData` consumed without checking `updatedAt` freshness. | `// sentinel-disable-next-line ORACLE-01` |
| ORACLE-02 | `src/detectors/deprecated_chainlink.rs` | Deprecated Chainlink API | Medium | Use of deprecated aggregator interface/round fields. | `// sentinel-disable-next-line ORACLE-02` |
| ORACLE-03 | `src/detectors/single_oracle.rs` | Single oracle source | Low | Price consumed from exactly one external oracle/feed with no second source or sanity bound in the body. | `// sentinel-disable-next-line ORACLE-03` |

## Proxy / upgradeability

| ID | File | Name | Severity | What it flags | Suppression |
|---|---|---|---|---|---|
| PROXY-01 | `src/detectors/unprotected_initializer.rs` | Unprotected initializer | High | `initializer` function with no access-control modifier/guard pattern. | `// sentinel-disable-next-line PROXY-01` |
| PROXY-02 | `src/detectors/missing_disable_initializers.rs` | Missing `_disableInitializers` | Medium | Initializable implementation contract that never calls `_disableInitializers()` in its constructor. | `// sentinel-disable-next-line PROXY-02` |
| PROXY-03 | `src/detectors/uups_missing_upgrade_auth.rs` | UUPS upgrade without auth | High | `_authorizeUpgrade` missing, empty, or without an access-control guard pattern. | `// sentinel-disable-next-line PROXY-03` |
| PROXY-04 | `src/detectors/delegatecall_in_constructor.rs` | `delegatecall` in constructor | Medium | `delegatecall` executed from a constructor body. | `// sentinel-disable-next-line PROXY-04` |
| PROXY-05 | `src/detectors/immutable_in_upgradeable.rs` | `immutable` in upgradeable contract | Low | `immutable` state variable in a contract that also looks initializable/upgradeable. | `// sentinel-disable-next-line PROXY-05` |

## Token

| ID | File | Name | Severity | What it flags | Suppression |
|---|---|---|---|---|---|
| TOKEN-01 | `src/detectors/erc20_approve_race.rs` | ERC-20 `approve` race | Medium | Non-zero-to-non-zero `approve` allowance change (front-running race enablement pattern). | `// sentinel-disable-next-line TOKEN-01` |
| TOKEN-02 | `src/detectors/erc777_reentrancy.rs` | ERC-777 callback reentrancy | Medium | Token send/transfer in a contract that also implements ERC-777 receiver hooks without a reentrancy guard pattern. | `// sentinel-disable-next-line TOKEN-02` |

## DeFi

| ID | File | Name | Severity | What it flags | Suppression |
|---|---|---|---|---|---|
| DEFI-01 | `src/detectors/missing_slippage.rs` | Missing slippage protection | Medium | Swap/AMM interaction with no `amountOutMin`-style bound parameter or check. | `// sentinel-disable-next-line DEFI-01` |
| DEFI-02 | `src/detectors/missing_deadline.rs` | Missing deadline | Medium | Swap/permit-style call with no deadline parameter or expiry check. | `// sentinel-disable-next-line DEFI-02` |
| DEFI-03 | `src/detectors/first_depositor.rs` | First-depositor / vault inflation | High | `deposit`/`mint` share issuance with no dead-share/virtual-offset/minimum-liquidity pattern. | `// sentinel-disable-next-line DEFI-03` |

## Crypto / signatures

| ID | File | Name | Severity | What it flags | Suppression |
|---|---|---|---|---|---|
| CRYPTO-01 | `src/detectors/ecrecover_no_check.rs` | Unchecked `ecrecover` | Medium | `ecrecover` result used without an `address(0)` check. | `// sentinel-disable-next-line CRYPTO-01` |
| CRYPTO-02 | `src/detectors/missing_nonce.rs` | Missing nonce on signed/meta messages | Medium | Signed or meta-transaction handler with no nonce parameter/state, allowing replay. | `// sentinel-disable-next-line CRYPTO-02` |

## EVM

| ID | File | Name | Severity | What it flags | Suppression |
|---|---|---|---|---|---|
| EVM-01 | `src/detectors/push0_compatibility.rs` | `PUSH0` compatibility | Low | Target pragma/EVM-version combination incompatible with the `PUSH0` opcode (pre-Shanghai). | `// sentinel-disable-next-line EVM-01` |
| EVM-02 | `src/detectors/create2_address_reuse.rs` | CREATE2 address reuse risk | Low | CREATE2 deployment with salt derived only from predictable inputs and no collision/redeploy handling pattern. | `// sentinel-disable-next-line EVM-02` |

## Gas

`QUALITY-01` (Tier 3 above) is also a gas/code-quality finding and is
cross-listed here per the catalog grouping; it is **one** detector and
counted once in the total below.

| ID | File | Name | Severity | What it flags | Suppression |
|---|---|---|---|---|---|
| GAS-01 | `src/detectors/costly_loop_sload.rs` | Costly SLOAD in loop | Low | Storage read (`SLOAD`-producing state variable access / `sload`) repeated inside a loop body. | `// sentinel-disable-next-line GAS-01` |
| GAS-02 | `src/detectors/hardcoded_gas.rs` | Hardcoded gas amount | Low | Fixed gas literal forwarded to a call (`{gas: N}`), brittle across forks/repricing. | `// sentinel-disable-next-line GAS-02` |

## Recount (50)

| Group | Count |
|---|---:|
| Tier 1 | 10 |
| Tier 2 | 10 |
| Tier 3 (including QUALITY-01) | 11 |
| Oracle | 3 |
| Proxy | 5 |
| Token | 2 |
| DeFi | 3 |
| Crypto | 2 |
| EVM | 2 |
| Gas (GAS-01, GAS-02; QUALITY-01 already counted in Tier 3) | 2 |
| **Total** | **50** |

10 + 10 + 11 + 3 + 5 + 2 + 3 + 2 + 2 + 2 = 50 catalog IDs. Of these,
31 (Tiers 1–3) are registered in the current build; `sentinel
list-detectors` remains the source of truth if the registry changes.
