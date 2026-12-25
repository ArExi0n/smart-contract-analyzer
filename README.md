# Sentinel — smartcontract-analyzer

Sentinel is a static analyzer for Solidity source code. It parses
contracts with `solang-parser`, indexes them into a workspace
context, and runs a registry of pattern-based detectors over
function bodies, reporting findings with severity, location,
evidence, and remediation — in the terminal, JSON, SARIF (for GitHub
code scanning), or Markdown.

**Honest scope up front.** Sentinel matches patterns on the parse
tree / function-body text. It does **not** do symbolic execution
(use [Halmos](https://github.com/a16z/halmos)), fuzzing (use
Foundry's fuzzer or [Echidna](https://github.com/crytic/echidna)),
bytecode analysis, type resolution, or CFG/IR-based dataflow. No
precision/recall figures are claimed; expect heuristic false
positives and negatives. The registered detector count is whatever
`sentinel list-detectors` prints for your build (the current build
registers the 31 implemented Tier 1–3 detectors; the catalog in
[docs/DETECTORS.md](docs/DETECTORS.md) documents 50 planned IDs) —
that command, not this README, is the source of truth. Full caveats:
[KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md).

Inspiration: this project was inspired by
[Ashutosh0x/smartcontract-analyzer](https://github.com/Ashutosh0x/smartcontract-analyzer)
(whose Sentinel README describes the same `scan` / `list-detectors` /
`print` CLI shape, SARIF output, and `sentinel.toml` config target)
and by the detector-registry design of Aderyn and Slither. "Inspired
by" means design influence only; no claim is made about shared code.

## Install from source

Requires a stable Rust toolchain (`rust-toolchain.toml` pins stable
with `rustfmt` + `clippy`).

```sh
git clone https://github.com/ArExi0n/smart-contract-analyzer.git
cd smart-contract-analyzer
cargo build --release
./target/release/sentinel --help
```

The binary is named **`sentinel`**. Optionally copy or symlink it
onto your `PATH`:

```sh
cp target/release/sentinel ~/.local/bin/sentinel   # directory must exist
```

## Quickstart

```sh
# Terminal report (default format)
sentinel scan ./contracts

# JSON to a file
sentinel scan ./contracts --format json --output report.json

# SARIF to a file (GitHub code scanning)
sentinel scan ./contracts --format sarif --output sentinel.sarif

# Markdown report (e.g. for PR comments)
sentinel scan ./contracts --format markdown --output report.md

# Only high-severity-and-above findings
sentinel scan ./contracts --severity high

# CI gate: exit 1 if any high+ finding survives filtering/baseline
sentinel scan ./contracts --fail-on high

# Baseline: record current findings, then report only new ones
sentinel scan ./contracts --write-baseline --baseline .sentinel-baseline.json
sentinel scan ./contracts --baseline .sentinel-baseline.json --fail-on high

# What detectors does this build have?
sentinel list-detectors
sentinel list-detectors --format json
```

Exit codes: `0` = pass / no gated findings, `1` = `--fail-on`
triggered, `2` = usage/config error, `3` = runtime error.
Details: [docs/USAGE.md](docs/USAGE.md).

### Inline suppressions

```solidity
// sentinel-disable-next-line REENT-01
externalCall();

target.call{value: amount}("");   // sentinel-disable-line UNCHECKED-01
```

`// sentinel-disable-next-line <ID>` suppresses the next line and
`// sentinel-disable-line <ID>` the line the comment sits on, for that
detector ID only — the ID is required. Baseline fingerprints exclude
line numbers, so moving code within a function does not resurrect a
baselined finding. See
[docs/USAGE.md](docs/USAGE.md#inline-suppressions).

## Commands

| Command | Purpose |
|---|---|
| `sentinel scan [PATH]` | Analyze Solidity sources under `PATH` (default `.`); see flags below. |
| `sentinel list-detectors` | Print registered detectors (ID, title, severity, confidence) — source of truth for the count. |
| `sentinel print inheritance [PATH]` | Mermaid inheritance graph. |
| `sentinel print functions [PATH]` | Function summary table (visibility, mutability, modifiers). |
| `sentinel print state-variables [PATH]` | State variable table (type, visibility, constant/immutable/initialized). |
| `sentinel print summary [PATH]` | Combined structural summary. |

Key `scan` flags: `--format terminal|json|sarif|markdown`,
`--output <FILE>`, `--severity <level>`, `--fail-on <level>`,
`--config <FILE>`, `--detector <ID,...>`, `--exclude-detector
<ID,...>`, `--baseline <FILE>`, `--write-baseline` (alias
`--update-baseline`), `--exclude <PATH,...>`, `-q`, `--color`. Every
flag is documented in [docs/USAGE.md](docs/USAGE.md).

## Configuration

`sentinel.toml` in the project root (a legacy `arex.toml` with the
same fields is also recognised when no `sentinel.toml` exists — the
file already in this repository root is such an example):

```toml
[project]
name = "example"
exclude = ["test/", "script/"]
src = ["src/"]

[compiler]
optimizer = true
optimizer_runs = 200
solc_version = "auto"
via_ir = false
remappings = []

[analysis]
timeout = 300
mode = "fast"
threads = 0

[detectors]
disable = []
severity_threshold = "low"
enable_all = true

[reporting]
format = "terminal"
show_remediation = true
output = "sentinel-report"
show_evidence = true
verbosity = "normal"

[baseline]
path = ".sentinel-baseline.json"

[ci]
new_findings_only = false
fail_on = "high"
```

Field-by-field reference: [docs/CONFIGURATION.md](docs/CONFIGURATION.md).
CLI flags override config values.

## Detectors

Summary by tier — 50 catalog IDs (full catalog with per-detector file,
severity, and suppression syntax: [docs/DETECTORS.md](docs/DETECTORS.md)).
Of these, 31 (Tiers 1–3) are registered in the current build; verify
against `sentinel list-detectors`, which is the source of truth:

| Group | IDs | Count |
|---|---|---:|
| Tier 1 — classic vulnerabilities | REENT-01, UNCHECKED-01/02, TXORIGIN-01, DESTRUCT-01, DELEGATECALL-01, TRANSFER-01, UNINIT-01, SHADOW-01, MSGVAL-01 | 10 |
| Tier 2 — logic/deployment hazards | LOOP-01, PRECISION-01, ZERO-01, LOCKED-01, RAND-01, BALANCE-01, PRAGMA-01, CAST-01, GAP-01, VIS-01 | 10 |
| Tier 3 — quality/footguns | RETURN-01, ENCODE-01, STRUCT-01, PAYABLE-01, UNICODE-01, UNARY-01, ASM-01, SHIFT-01, CTOR-01, ENUM-01, QUALITY-01 | 11 |
| Oracle | ORACLE-01..03 | 3 |
| Proxy/upgradeability | PROXY-01..05 | 5 |
| Token | TOKEN-01, TOKEN-02 | 2 |
| DeFi | DEFI-01..03 | 3 |
| Crypto/signatures | CRYPTO-01, CRYPTO-02 | 2 |
| EVM | EVM-01, EVM-02 | 2 |
| Gas | GAS-01, GAS-02 (QUALITY-01 cross-listed from Tier 3, counted once) | 2 |
| **Total** | | **50** |

## How it works

```text
 *.sol sources
      |
      v
 ingestion          project-type discovery (Foundry/Hardhat/bare),
      |             src/exclude dirs from sentinel.toml
      v
 ast::parse         solang-parser parse tree + pragmas/imports
      |
      v
 context            WorkspaceContext { contracts, functions,
      |             state_vars, sources }  (body_source is the
      |             primary detector signal)
      +----------------------------+-------------------+
      v                            v
 detectors                    printers
 DetectorRegistry             inheritance / functions /
 detect(ctx) -> Finding[]     state-variables summaries
      |                            |
      +-------------+--------------+
                    v
 reporting          severity filter, config disable, inline
                    suppressions, baseline (fingerprint =
                    id+contract+function+snippet, no line)
                    -> terminal | json | sarif | markdown
                    -> exit 0 pass | 1 fail-on | 2 usage | 3 runtime
```

Details: [ARCHITECTURE.md](ARCHITECTURE.md).

## Limitations

Parse-tree pattern matching only — no type resolution, CFG, IR,
symbolic execution, fuzzing, or bytecode analysis. Read
[KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) before relying on a
clean run.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the pull request template
in `.github/PULL_REQUEST_TEMPLATE.md`. Architecture and how to add a
detector: [ARCHITECTURE.md](ARCHITECTURE.md).

## Security policy

See [SECURITY.md](SECURITY.md). Sentinel is an advisory analyzer,
not a security guarantee.

## License

MIT — see [LICENSE](LICENSE) (copyright smartcontract-analyzer
contributors).
