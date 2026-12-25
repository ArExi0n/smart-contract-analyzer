# Usage

`sentinel` is a static analyzer for Solidity source. It parses source
with `solang-parser`, builds a `WorkspaceContext` of contracts,
functions, and state variables, runs registered detectors over it, and
prints findings. It does **not** compile to bytecode, execute code, or
resolve types — see [../KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).

## Commands

| Command | Purpose |
|---|---|
| `sentinel scan [PATH]` | Analyze Solidity sources under `PATH` (default `.`). Prefer the explicit subcommand in scripts. |
| `sentinel list-detectors` | Print every registered detector: ID, title, severity, confidence. This is the source of truth for the detector count. |
| `sentinel print <PRINTER>` | Print structural summaries of the scanned project (see below). |

### `scan`

```sh
sentinel scan ./contracts
sentinel scan ./contracts --format json --output report.json
sentinel scan ./contracts --format sarif --output sentinel.sarif
sentinel scan ./contracts --format markdown --output report.md
sentinel scan ./contracts --severity high          # only high and above
sentinel scan ./contracts --fail-on high           # exit 1 if any high+ finding
sentinel scan ./contracts --detector REENT-01,UNCHECKED-01
sentinel scan ./contracts --exclude-detector PRAGMA-01,VIS-01
sentinel scan ./contracts --exclude vendor/
sentinel scan ./contracts --config sentinel.toml
sentinel scan ./contracts --baseline .sentinel-baseline.json
sentinel scan ./contracts --write-baseline
```

#### Flags

| Flag | Default | Meaning |
|---|---|---|
| `PATH` (positional) | `.` | File or directory to scan. Directories are walked for `*.sol`, honouring project-type exclusions (`test/`, `script/`, `lib/`, `node_modules/`, `artifacts/`, `cache/` — per detected Foundry/Hardhat/bare layout), `[project] exclude` from config, and `--exclude`. |
| `--format <terminal\|json\|sarif\|markdown>` | `terminal` (or `[reporting] format`) | Output format. `sarif` emits SARIF 2.1.0 for code-scanning upload; `json` emits the machine-readable findings array; `markdown` emits a GitHub-flavoured report. An invalid value is a usage error (exit 2). |
| `--output <FILE>` | stdout (or `[reporting] output` for file formats) | Write the report to `FILE` instead of stdout. A write failure is a runtime error (exit 3). |
| `--severity <informational\|low\|medium\|high\|critical>` | `low` (or `[detectors] severity_threshold`) | Minimum severity to report. Findings below the threshold are dropped before baselining/output. An invalid value is a usage error (exit 2). |
| `--fail-on <SEVERITY>` | `[analysis] fail_on`, else `[ci] fail_on`, else `high` | Exit `1` if any (post-baseline, post-threshold) finding is at or above this severity. Intended for CI gates. An invalid value is a usage error (exit 2). |
| `--config <FILE>` | `./sentinel.toml` if present, else `./arex.toml` if present, else defaults | Config file (see [CONFIGURATION.md](CONFIGURATION.md)). A file explicitly named here that is missing or fails to parse is a usage/config error (exit 2). |
| `--detector <ID,ID,...>` | all detectors | Run only the listed detector IDs. An unknown ID is a usage error (exit 2). |
| `--exclude-detector <ID,ID,...>` | none | Skip the listed detector IDs (in addition to `[detectors] disable`). An unknown ID is a usage error (exit 2). |
| `--baseline <FILE>` | `[baseline] path` (`.sentinel-baseline.json`) | Load a baseline; findings whose fingerprint is in it are suppressed from output and from `--fail-on`. A baseline that cannot be read is a runtime error (exit 3). |
| `--write-baseline` | off | Write/update the baseline file (`--baseline` path if given, else `[baseline] path`) with the current findings' fingerprints, then report only findings that are *not* in the updated baseline (normally none). `--update-baseline` is an accepted alias. Use once when adopting Sentinel on a legacy codebase. Conflicting baseline flag combinations are a usage error (exit 2). |
| `--exclude <PATH-FRAGMENT,...>` | none | Additional path fragments/directories skipped during discovery, on top of the project-type defaults and `[project] exclude`. |
| `-q` | off | Quiet: suppress progress/summary output; findings are still reported normally. |
| `--color <auto\|always\|never>` | `auto` | Terminal colour control. |

### `list-detectors`

```sh
sentinel list-detectors
sentinel list-detectors --format json   # machine-readable registry dump
```

Prints one row per **registered** detector. Do not hard-code a detector
count in scripts; parse this output. (The catalog in
[DETECTORS.md](DETECTORS.md) documents 50 detector IDs — all registered
in the current build — and defers to this command as the source of
truth.)

### `print`

Structural summaries over the same parse/workspace, useful for
orientation before reading findings:

| Printer | Output |
|---|---|
| `sentinel print inheritance [PATH]` | Mermaid `graph TD` of contract → base-contract edges. |
| `sentinel print functions [PATH]` | Markdown table: contract, function, visibility, mutability, modifiers. |
| `sentinel print state-variables [PATH]` | Markdown table: contract, variable, type, visibility, constant/immutable/initialized. |
| `sentinel print summary [PATH]` | Combined summary of the above. |

`print` accepts the same `--config` flag as `scan`. Unknown printer
names are a usage error (exit 2).

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | Success. If `--fail-on` was set, no finding at or above that severity remained after severity filtering, inline suppressions, config disables, and baseline filtering. |
| `1` | Findings gate failed: at least one remaining finding is at or above the `--fail-on` severity. The report is still written/printed. |
| `2` | Usage/config error: invalid flag value, unknown detector or printer ID, a config file that fails to parse/validate (including a missing explicitly-named `--config` file), or conflicting baseline flags. |
| `3` | Runtime error: scan path missing, no `.sol` files discovered, zero files parsed successfully, baseline file unreadable, or report output write failure. No trustworthy report was produced. |

Scripts should treat `1` as "findings gate failed", `2` as "invocation
is wrong", and `3` as "could not analyze" — they need different fixes.

## Output formats

- **terminal** — human-readable, grouped findings with file/line,
  severity, detector ID, snippet, and remediation (unless
  `[reporting] show_remediation = false`).
- **json** — array of finding objects (`detector_id`, `title`,
  `description`, `severity`, `confidence`, `file`, `line`,
  `contract_name`, `function_name`, `snippet`, `remediation`, `cwe`,
  `swc`), plus run metadata. Suitable for piping into `jq`.
- **sarif** — SARIF 2.1.0 log; each finding is a `result` whose
  `ruleId` is the detector ID. Upload with GitHub code scanning (below).
- **markdown** — tables grouped by severity, suitable for PR comments.

All formats apply the same severity threshold, inline suppressions,
config disables, and baseline filtering before emitting anything.

## Severity filtering

`--severity` (or `[detectors] severity_threshold`) drops findings
below the threshold. Order: `informational < low < medium < high <
critical`. `--fail-on` is evaluated on what remains, so
`--severity high --fail-on critical` fails only on criticals.

## Inline suppressions

```solidity
// sentinel-disable-next-line REENT-01
externalCall();            // suppressed: REENT-01 on the next line only

balance -= amount;         // sentinel-disable-line UNCHECKED-02
                           // suppressed: UNCHECKED-02 on this line only
```

| Directive | Scope |
|---|---|
| `// sentinel-disable-next-line <ID>` | The following line, for that detector ID only. |
| `// sentinel-disable-line <ID>` | The line the comment is on (and, for a trailing comment, that statement), for that detector ID only. |

The detector ID is **required**: a `sentinel-disable-*` comment without
an ID is not a recognised directive and suppresses nothing. Unknown
IDs in a suppression are ignored (with the finding still reported if
nothing else suppresses it). Suppressions never apply to findings in
other files.

Baseline fingerprints are computed from detector ID + contract +
function + a normalized snippet hash and **exclude line numbers**, so
inserting/removing lines above a finding does not resurrect it. Moving
a finding to a different function, or changing the flagged code, does
change the fingerprint and will re-report it — that is intentional.

## Baseline workflow (adopting on a legacy codebase)

```sh
# 1. Record today's findings; commit the baseline file.
sentinel scan . --write-baseline --baseline .sentinel-baseline.json

# 2. In CI thereafter: only new findings fail the gate.
sentinel scan . --baseline .sentinel-baseline.json --fail-on high
```

Regenerate the baseline deliberately (re-run step 1 in a reviewed PR)
when findings are fixed or accepted. Do not regenerate it to make a
failing PR pass without reviewing the diff of the baseline file.

## CI: GitHub Actions with SARIF upload

```yaml
name: sentinel
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # required for SARIF upload

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo build --release
      - name: Scan (SARIF)
        run: |
          ./target/release/sentinel scan . \
            --format sarif --output sentinel.sarif \
            --baseline .sentinel-baseline.json \
            --fail-on high
        # exit 1 (findings >= high) fails the job after upload below;
        # use `continue-on-error: true` on this step if you want the
        # upload to happen even when the gate triggers.
      - name: Upload SARIF to code scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always() && hashFiles('sentinel.sarif') != ''
        with:
          sarif_file: sentinel.sarif
          category: sentinel
```

Notes:

- Keep the artifact upload on `if: always()` so results are visible
  even when the `--fail-on` gate fails the scan step.
- Commit `.sentinel-baseline.json` so findings accepted before
  adoption do not fail the gate; new findings still will.
- Exit `2` (usage/config) or `3` (runtime) in CI means the scan itself
  is broken — treat it as a red build, not as "no findings".
