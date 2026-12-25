# Usage

`sentinel` is a static analyzer for Solidity source. It parses source
with `solang-parser`, builds a `WorkspaceContext` of contracts,
functions, and state variables, runs registered detectors over it, and
prints findings. It does **not** compile to bytecode, execute code, or
resolve types — see [../KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).

## Commands

| Command | Purpose |
|---|---|
| `sentinel scan [PATH]...` | Analyze Solidity sources (default command when a path is given without a subcommand is also `scan` in target builds; prefer the explicit subcommand in scripts). |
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
sentinel scan ./contracts --only REENT-01,UNCHECKED-01
sentinel scan ./contracts --exclude PRAGMA-01,VIS-01
sentinel scan ./contracts --config sentinel.toml
sentinel scan ./contracts --baseline .sentinel-baseline.json
sentinel scan ./contracts --update-baseline
```

#### Flags

| Flag | Default | Meaning |
|---|---|---|
| `PATH...` (positional) | `.` | Files or directories to scan. Directories are walked for `*.sol`, honouring project-type exclusions (`test/`, `script/`, `lib/`, `node_modules/`, `artifacts/`, `cache/` — per detected Foundry/Hardhat/bare layout) and `[project] exclude` from config. |
| `--format <terminal\|json\|sarif\|markdown>` | `terminal` (or `[reporting] format`) | Output format. `sarif` emits SARIF 2.1.0 for code-scanning upload; `json` emits the machine-readable findings array; `markdown` emits a GitHub-flavoured report. |
| `--output <FILE>` / `-o <FILE>` | stdout (or `[reporting] output` for file formats) | Write the report to `FILE` instead of stdout. |
| `--severity <informational\|low\|medium\|high\|critical>` | `low` (or `[detectors] severity_threshold`) | Minimum severity to report. Findings below the threshold are dropped before baselining/output. |
| `--fail-on <SEVERITY>` | `[ci] fail_on` if set, else none | Exit `1` if any (post-baseline, post-threshold) finding is at or above this severity. Intended for CI gates. |
| `--only <ID,ID,...>` | all detectors | Run only the listed detector IDs. |
| `--exclude <ID,ID,...>` | none | Skip the listed detector IDs (in addition to `[detectors] disable`). |
| `--config <FILE>` | `./sentinel.toml` if present, else `./arex.toml` if present, else defaults | Config file (see [CONFIGURATION.md](CONFIGURATION.md)). A file explicitly named here that does not exist is an error (exit 3). |
| `--baseline <FILE>` | `[baseline] path` (` .sentinel-baseline.json`) | Load a baseline; findings whose fingerprint is in it are suppressed from output and from `--fail-on`. |
| `--update-baseline` | off | Write/update the baseline file with the current findings' fingerprints, then report only findings that are *not* in the updated baseline (normally none). Use once when adopting Sentinel on a legacy codebase. |
| `--threads <N>` | `[analysis] threads`, else auto (`0` = auto) | Worker threads for analysis. |
| `--timeout <SECONDS>` | `[analysis] timeout` (`300`) | Per-run wall-clock budget; exceeding it is an error (exit 2). |
| `-h`, `--help` / `-V`, `--version` | — | Standard clap help/version output. |

### `list-detectors`

```sh
sentinel list-detectors
sentinel list-detectors --format json   # machine-readable registry dump
```

Prints one row per **registered** detector. Do not hard-code a detector
count in scripts; parse this output. (The catalog in
[DETECTORS.md](DETECTORS.md) lists 50 registered detectors at the time
of writing and defers to this command as the source of truth.)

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
names are a usage error (exit 3).

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | Success. If `--fail-on` was set, no finding at or above that severity remained after severity filtering, inline suppressions, config disables, and baseline filtering. |
| `1` | `--fail-on` triggered: at least one remaining finding is at or above the fail-on severity. The report is still written/printed. |
| `2` | Runtime error: I/O failure, parse failure, timeout, or an internal analysis error. No trustworthy report was produced. |
| `3` | Usage/config error: unknown flag or printer, invalid `--format`/`--severity`/`--fail-on` value, missing explicitly-named `--config` file, or an config file that fails to parse/validate. |

Scripts should treat `1` as "findings gate failed", `2` as "could not
analyze", and `3` as "invocation is wrong" — they need different fixes.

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

// sentinel-disable REENT-01
externalCall();            // suppressed: REENT-01 on this line
balance -= amount;         // (same-line / enclosing statement)

// sentinel-disable-file REENT-01
// ...rest of file: REENT-01 suppressed file-wide
```

| Directive | Scope |
|---|---|
| `sentinel-disable-next-line [ID]` | The following line. With an ID, only that detector; without, all detectors on that line. |
| `sentinel-disable [ID]` | The line the comment is on (and, for a trailing comment, that statement). With an ID, only that detector; without, all on that line. |
| `sentinel-disable-file [ID]` | Whole file. With an ID, only that detector file-wide; without, all detectors file-wide. Intended for generated/test fixtures — review uses carefully. |

Unknown IDs in a suppression are ignored (with the finding still
reported if nothing else suppresses it). Suppressions never apply to
findings in other files.

Baseline fingerprints are computed from detector ID + contract +
function + a normalized snippet hash and **exclude line numbers**, so
inserting/removing lines above a finding does not resurrect it. Moving
a finding to a different function, or changing the flagged code, does
change the fingerprint and will re-report it — that is intentional.

## Baseline workflow (adopting on a legacy codebase)

```sh
# 1. Record today's findings; commit the baseline file.
sentinel scan . --update-baseline --baseline .sentinel-baseline.json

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
- Exit `2`/`3` in CI means the scan itself is broken (parse/config) —
  treat it as a red build, not as "no findings".
