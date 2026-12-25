# Architecture

Sentinel is a Rust workspace-in-one-crate: `src/lib.rs` re-exports
seven modules (`ast`, `compiler`, `context`, `detectors`,
`ingestion`, `printers`, `reporting`). There is no separate config
module in the tree today — configuration types/loading live with the
CLI/reporting path and are described in
[docs/CONFIGURATION.md](docs/CONFIGURATION.md); `SentinelError` in
`src/lib.rs` reserves a `Config(String)` variant for it.

## Data flow

```
                         CLI (clap) / lib API
                                   |
        +--------------------------+---------------------------+
        |                          |                           |
   ingestion                 compiler                    config
   ProjectDiscoverer        CompilerManager          (sentinel.toml /
   - detect project type    - Foundry/Hardhat/       arex.toml, CLI
   - walk *.sol files         Bare/Unknown             overrides)
   - honour excludes        - foundry.toml src
        |                          |
        +-------------+------------+
                      v
                  ast::parse  (solang-parser)
                  ParsedSource { path, source, tree: pt::SourceUnit,
                                 pragmas, imports }
                      |
                      v
        context::WorkspaceContext::from_parsed_sources()
        contracts[] | functions[] | state_vars[] | sources[]
                      |
          +-----------+------------+
          |                        |
          v                        v
   detectors (DetectorRegistry)  printers
   - run_all / run_filtered      - inheritance (mermaid)
   - each Detector::detect(ctx)  - functions table
     -> Vec<Finding>             - state-variables table
          |                        |
          +-----------+------------+
                      v
   reporting: filter (severity threshold, config disable,
   inline sentinel-disable-next-line/-line, baseline fingerprint) ->
   terminal | json | sarif | markdown -> stdout/file
                      |
                      v
   exit code: 0 ok | 1 fail-on | 2 usage/config | 3 runtime/parse
```

## Modules

| Module | Responsibility |
|---|---|
| `src/ast/mod.rs` | Parsing. `ParsedSource` holds path, raw source, the `solang-parser` `pt::SourceUnit` tree, pragmas, imports. `Loc` converts parse-tree locations to 1-based file/line/column. |
| `src/compiler/mod.rs` | Project-type detection only (`CompilerManager::detect_project`): Foundry (`foundry.toml`), Hardhat (`hardhat.config.*`), Bare (`.sol` present), else Unknown. It does not invoke solc. |
| `src/context/mod.rs` | The indexed `WorkspaceContext` and extraction of contracts/functions/state variables from parse trees. Also derives per-function signals (external calls, state writes/reads, emits, `has_loops`, `has_assembly`) by scanning `body_source`. |
| `src/ingestion/mod.rs` | Source discovery. `ProjectDiscoverer::discover` picks src dirs / exclude dirs per project type (Foundry: configured `src`, exclude `test`/`script`/`lib`; Hardhat: `contracts`, exclude `node_modules`/`artifacts`/`cache`; Bare/Unknown: root with conservative excludes) and walks for `*.sol`. |
| `src/detectors/` | All detectors, the `Detector` trait, `Finding`/`Severity`/`Confidence`, `DetectorRegistry`, and shared helpers in `common.rs`. One file per detector, registered in `mod.rs`. |
| `src/printers/mod.rs` | Structural summaries (`print_inheritance`, `print_functions`, `print_state_variable`) as strings, behind `sentinel print`. |
| `src/reporting/mod.rs` | Output rendering and filtering: severity threshold, config disables, inline suppressions, baseline fingerprints (detector ID + contract + function + normalised-snippet hash, **excluding line numbers**), and the terminal/json/sarif/markdown printers. |
| config (CLI layer) | `sentinel.toml` (legacy `arex.toml` fallback) merged under CLI flags. See [docs/CONFIGURATION.md](docs/CONFIGURATION.md). |

## WorkspaceContext

```rust
pub struct WorkspaceContext {
    pub contracts: Vec<ContractInfo>,
    pub sources: Vec<ParsedSource>,
    pub functions: Vec<FunctionInfo>,
    pub state_vars: Vec<StateVarInfo>,
}
```

- `ContractInfo`: name, parse-tree location, `ContractKind`
  (`Contract`/`Lib`/`Abstract`/`Interface`), events, function/state-var
  indices, base contract names, modifier names, source index,
  `has_fallback`/`has_receive`.
- `FunctionInfo`: name, location, mutability
  (`Pure`/`View`/`Payable`/`NonPayable`), visibility
  (`Public`/`External`/`Internal`/`Private`/`Default`), owning
  contract index, modifiers, params/returns, **`body_source`**
  (raw text of the function body — detectors' primary signal),
  `body_start` byte offset, is-constructor/fallback/receive flags,
  `external_calls`, `state_writes`, `state_reads`, `emits`,
  `has_loops`, `has_assembly`, source index.
- `StateVarInfo`: name, type name (textual), location, contract
  index, visibility, is-constant/immutable/initialized, source index.

There is no resolved type environment, CFG, or IR in the context —
see [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md). Indices
(`contract_idx`, `source_idx`, function/state-var index lists) are
the join keys between the slices.

## Detector trait contract

```rust
pub trait Detector: Send + Sync {
    fn id(&self) -> &str;                    // stable, e.g. "REENT-01"
    fn title(&self) -> &str;
    fn severity(&self) -> &Severity;         // Informational..Critical
    fn confidence(&self) -> &Confidence;     // Low|Medium|High
    fn description(&self) -> &str;
    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding>;
}
```

Rules every body detector must follow:

1. **Skip `ContractKind::Interface`** contracts. Scan `Abstract`/`Lib`
   only when the detector specifically targets them.
2. **Authorization modifiers never suppress** reentrancy,
   unchecked-call, or delegatecall-target findings. (A real
   `nonReentrant` guard may be handled explicitly by the reentrancy
   detector; `onlyOwner`/`auth`-style names must not silence those
   three classes.)
3. **`internal`/`private` functions downgrade** attack-surface
   findings (severity/confidence) rather than suppressing them,
   unless the detector's rationale says otherwise.
4. **Build findings with `common::finding()`** — do not hand-construct
   `Finding { .. }` in detector bodies. `common` resolves
   contract/function names and (optionally, via a needle string found
   in `body_source`) the reported line.
5. Prefer a false negative over flagging known-safe patterns; encode
   each guard you rely on next to the pattern, and say so in the
   detector's doc comment.
6. IDs are forever: renaming an ID breaks baselines, suppressions,
   and SARIF rule IDs in the wild.

## Adding a detector (step by step)

1. **Pick the ID and file.** IDs are grouped in
   [docs/DETECTORS.md](docs/DETECTORS.md) (`TIER-NN` / `GROUP-NN`).
   `sentinel list-detectors` is the registry source of truth for the
   count — do not invent a count in the PR.
2. **Create `src/detectors/<snake_name>.rs`** implementing `Detector`
   over `WorkspaceContext`/`FunctionInfo.body_source`:
3. **Register it** in `src/detectors/mod.rs` (`pub mod <snake_name>;`,
   add to `DetectorRegistry::register_defaults`).
4. **Add tests/fixtures**: a `.sol` fixture that triggers exactly
   this ID, plus safe-pattern fixtures that must not trigger if the
   detector has guards.
5. **Document it**: one row in `docs/DETECTORS.md` (ID, file, name,
   severity, what it flags, suppression) and update the recount.
6. **Verify**: `cargo test`, `cargo clippy --all-targets
   --all-features` (plain — CI no longer denies warnings or gates on
   `cargo fmt` while the codebase matures, but `cargo fmt` output and
   warning-free clippy are still expected for new code), and diff
   `sentinel list-detectors` against the catalog. Note any deviation
   from the guard rules in the PR body.

```rust
//! REENT-01: external call before state updates in the same body.
use crate::context::WorkspaceContext;
use crate::detectors::common::{contract_of, finding};
use crate::detectors::{Confidence, Detector, Finding, Severity};

pub struct ReentrancyDetector;

impl Detector for ReentrancyDetector {
    fn id(&self) -> &str { "REENT-01" }
    fn title(&self) -> &str { "Reentrancy" }
    fn severity(&self) -> &Severity { &Severity::High }
    fn confidence(&self) -> &Confidence { &Confidence::Medium }
    fn description(&self) -> &str {
        "External call occurs before state variables are updated."
    }

    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for func in &ctx.functions {
            // Rule 1: interfaces have no bodies to flag.
            if contract_of(ctx, func).is_some_and(|c| {
                c.kind == crate::context::ContractKind::Interface
            }) {
                continue;
            }
            // Rule 2: do NOT skip when an auth-looking modifier name
            // is present. (A genuine nonReentrant check, if used,
            // belongs here explicitly and must be justified.)
            let call_pos = func.body_source.find(".call");
            let write_pos = func.body_source.find('=');
            if let (Some(c), Some(w)) = (call_pos, write_pos) {
                if c < w {
                    findings.push(finding(self, ctx, func, Some(".call")));
                }
            }
        }
        findings
    }
}
```

`common::finding()` fills `detector_id`/`title`/`description`/
`severity`/`confidence` from the detector itself and resolves the
file/line (needle = first occurrence of the given text in
`body_source`, falling back to the declaration line).
