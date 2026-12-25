# Configuration

Sentinel reads `sentinel.toml` from the project root (override with
`--config <FILE>`). For backward compatibility a legacy `arex.toml` in
the root is also recognised when no `sentinel.toml` exists — the
section/field names below are shared by both files; the example config
already present in this repository root (`arex.toml`) uses exactly
these fields. Example:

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
fail_on = "high"          # severity threshold to fail CI
```

Missing sections/keys fall back to the defaults shown. Unknown keys
are ignored. An explicitly named `--config` file that is missing or
fails to parse is a usage/config error (exit 2) — see
[USAGE.md](USAGE.md#exit-codes).

## Sections

### `[project]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | project directory name | Display name used in report headers. |
| `src` | array of strings | per project type (Foundry `src/`, Hardhat `contracts/`, bare `.`) | Directories walked for `*.sol` files. |
| `exclude` | array of strings | project-type defaults | Path fragments/directories skipped during discovery (e.g. `test/`, `script/`, `lib/`). |

### `[compiler]`

Recorded compiler intent. Sentinel parses source directly and does
not invoke `solc`, so these fields describe the target project rather
than controlling a compilation Sentinel performs; remappings are
carried into discovery for import resolution context.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `optimizer` | bool | `true` | Whether the target project builds with the optimizer enabled. |
| `optimizer_runs` | integer | `200` | Optimizer runs setting of the target project. |
| `solc_version` | string | `"auto"` | Target compiler version (`"auto"` = infer from pragmas). Affects version-sensitive detectors (e.g. EVM-01). |
| `via_ir` | bool | `false` | Whether the target project compiles via IR. Informational for current detectors. |
| `remappings` | array of strings | `[]` | Import remappings (`"name/=path/"` style) carried from `foundry.toml`/Hardhat config when discovered. |

### `[analysis]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `timeout` | integer (seconds) | `300` | Wall-clock budget for a scan; expiry is a runtime error (exit 3). No CLI flag overrides it. |
| `mode` | string | `"fast"` | Analysis mode label (`"fast"` today; reserved for future deeper passes). |
| `threads` | integer | `0` (auto) | Worker threads; `0` means auto-detect. No CLI flag overrides it. |

### `[detectors]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `disable` | array of detector IDs | `[]` | Detectors never run (e.g. `disable = ["PRAGMA-01"]`). CLI equivalent: `--exclude-detector`. |
| `severity_threshold` | string | `"low"` | Minimum reported severity: `informational\|low\|medium\|high\|critical`. CLI: `--severity`. |
| `enable_all` | bool | `true` | When `false`, only detectors named via `--detector` (or an explicit enable list in future versions) run. |

### `[reporting]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `format` | string | `"terminal"` | `terminal\|json\|sarif\|markdown`. CLI: `--format`. |
| `output` | string | `"sentinel-report"` | Default output file base name for file formats. CLI: `--output` overrides it. |
| `show_remediation` | bool | `true` | Include each finding's remediation advice. |
| `show_evidence` | bool | `true` | Include source snippets/evidence in terminal/markdown output. |
| `verbosity` | string | `"normal"` | `quiet\|normal\|verbose` terminal verbosity. |

### `[baseline]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `path` | string | `".sentinel-baseline.json"` | Baseline file loaded by default and written by `--write-baseline` (`--update-baseline` alias). CLI: `--baseline`. |

### `[ci]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `new_findings_only` | bool | `false` | When `true` (with a baseline configured), `--fail-on` is evaluated only against findings not in the baseline. |
| `fail_on` | string | _unset_ | Severity at/above which CI fails (exit 1). CLI: `--fail-on` overrides it. |

## Precedence

CLI flag > `sentinel.toml`/`arex.toml` value > built-in default.
Inline `sentinel-disable-next-line`/`sentinel-disable-line` comments
and the baseline are applied after config-based disabling and severity
thresholding.
