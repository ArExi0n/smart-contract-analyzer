# Contributing

## Setup

```sh
git clone https://github.com/ArExi0n/smart-contract-analyzer.git
cd smart-contract-analyzer
cargo build --release
./target/release/sentinel --help
```

Rust stable with `rustfmt` and `clippy` (see
`rust-toolchain.toml`). No `solc` install is needed to build or test
Sentinel itself; parser fixtures are `.sol` files parsed by
`solang-parser`.

## Workflow

1. Branch from `main` (`feat/<topic>`, `fix/<topic>`, `docs/<topic>`).
2. Make the change; keep it scoped to one concern per PR.
3. Run the verification commands below (CI runs the same).
4. Open the PR against `main` using the template in
   `.github/PULL_REQUEST_TEMPLATE.md`. Note any deviation from the
   detector guard rules explicitly in the PR body.

## Verification (must pass before requesting review)

```sh
cargo clippy --all-targets --all-features
cargo test
```

CI runs exactly these (plus a build). `cargo fmt --all` is expected for
touched files, and new code should add no clippy warnings, but CI does
not gate on formatting or warning-free clippy while the codebase
matures — run `cargo fmt --all` and plain `cargo clippy` locally to
keep the diff clean.

## Adding or changing a detector

Follow the step-by-step in [ARCHITECTURE.md](ARCHITECTURE.md#adding-a-detector-step-by-step).
The non-negotiables:

- `sentinel list-detectors` is the source of truth for the registry
  and count. Never state a detector count in a PR or doc as a
  hand-typed fact without checking it against that output, and never
  claim measured precision/recall numbers you did not measure.
- Skip `ContractKind::Interface` in body detectors; scan
  `Abstract`/`Lib` only when the detector targets them.
- Authorization modifiers never suppress reentrancy, unchecked-call,
  or delegatecall-target findings.
- `internal`/`private` visibility downgrades attack-surface findings
  instead of suppressing them.
- Build findings with `common::finding()`, not hand-built
  `Finding { .. }`.
- Detector IDs are permanent (baselines, inline suppressions, and
  SARIF rule IDs depend on them). Update
  [docs/DETECTORS.md](docs/DETECTORS.md), including the recount, in
  the same PR.
- Add triggering and safe-pattern fixtures; state expected finding
  IDs in the test.

## Documentation

CLI/config/output changes must update, in the same PR as applicable:
[README.md](README.md), [docs/USAGE.md](docs/USAGE.md),
[docs/CONFIGURATION.md](docs/CONFIGURATION.md),
[docs/DETECTORS.md](docs/DETECTORS.md), and
[KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md). Do not document
features the code does not implement — if in doubt, phrase the doc
to match the code and file the gap as a follow-up issue.

## Style

- `cargo fmt` formatting; new code should be clippy-warning-free
  (CI runs `cargo clippy` without `-D warnings` for now).
- Small, focused detector files (one detector per file under
  `src/detectors/`); shared helpers go in `src/detectors/common.rs`.
- Detector comments explain *why* a pattern is safe/unsafe and which
  guards are encoded, not what the code literally does.
- Conventional-commit-style messages (`feat:`, `fix:`, `docs:`,
  `test:`, `refactor:`, `chore:`, `ci:`).

## Reporting rules that are wrong

A false positive/negative report is most useful with: the minimal
`.sol` snippet, the `sentinel` command and `--format json` output,
the detector ID, and whether the snippet is exploitable/safe and
why. See [SECURITY.md](SECURITY.md) if the example involves a real
deployed contract holding funds.
