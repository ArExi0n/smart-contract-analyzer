# Known limitations

Sentinel is a **pattern-matching static analyzer over the parse tree**.
Being explicit about what it does not do is part of the product:
several related tools cover the techniques below, and Sentinel is
meant to complement them, not replace them. If a claim elsewhere
contradicts this file, this file wins — please open an issue.

## What Sentinel is

- Parses Solidity source with `solang-parser` into a parse tree.
- Indexes contracts, functions, and state variables into a
  `WorkspaceContext`. The main signal detectors use is each
  function's raw body text (`FunctionInfo.body_source`) plus that
  metadata (visibility, mutability, is-constructor, extracted
  external calls / state writes / reads / emits, loop/assembly
  presence).
- Runs registered `Detector`s (`sentinel list-detectors` is the
  source of truth for which detectors exist in a given build) and
  emits findings with severity, confidence, location, and remediation.

## What Sentinel does NOT do

| Technique | Status | Use instead |
|---|---|---|
| Symbolic execution | **Not implemented.** No path exploration, no SMT solving, no invariant proving. | [Halmos](https://github.com/a16z/halmos) |
| Fuzzing (property/unit/stateful) | **Not implemented.** No corpus, no shrinking, no coverage feedback. | Foundry fuzzing, [Echidna](https://github.com/crytic/echidna) |
| Bytecode analysis | **Not implemented.** Source-only; no EVM bytecode, deployed-contract, or ABI-only analysis. | Slither (compiled IR), dedicated bytecode tools |
| Type resolution | **Not implemented.** No resolved type environment, overload resolution, or implicit-conversion tracking. Patterns that depend on the *resolved* type of an expression will be missed or approximated. | Slither / solc AST with type bindings |
| CFG / data-flow / IR | **No control-flow graph, no SlithIR-style IR, no taint or points-to analysis.** "Before/after the external call", "guarded by a check", and similar notions are approximated with body-text heuristics (see below). | Slither, Aderyn (nearest design relatives) |

## Consequences of body-text pattern matching

- **Heuristic false positives and false negatives are expected.**
  Detectors look for textual/metastructural patterns in
  `body_source` and in extracted metadata. Safe code that happens to
  contain a flagged pattern, and unsafe code expressed so the pattern
  is split across statements/helpers, can be misjudged in either
  direction. Treat every finding as "review this", not as a proof.
- **Guards in other functions are invisible.** A check performed in a
  modifier, internal helper, or an `if` in a caller is only seen if
  the detector explicitly encodes that exception. Conversely, guard
  *names* are text — a modifier named `onlyOwner` that does nothing
  still looks like a guard to a pattern.
- **No aliasing / inheritance reasoning beyond names.** Shadowing,
  override, and library-linking semantics are approximated from
  declarations, not from a resolved inheritance/type graph.
- **Comments and strings** can, in principle, contain pattern text;
  detectors should (and where noted, do) restrict themselves to body
  source extracted from the parse tree, but a commented-out pattern
  inside a body is extracted text too. Keep flagged dead code deleted
  rather than commented.

Detector-specific guard rules that *are* encoded (shared across
detectors): `ContractKind::Interface` contracts are skipped for body
detectors (`Abstract`/`Lib` only when a detector targets them);
an authorization modifier never suppresses reentrancy,
unchecked-call, or delegatecall-target findings; and
`internal`/`private` visibility downgrades attack-surface findings
instead of suppressing them. These reduce, but do not eliminate, the
heuristic errors above. No precision/recall figures are claimed for
the detector set; if you need measured numbers, run the detectors
against a labelled corpus and publish your methodology.

## Solidity version caveats

- Parsing follows `solang-parser` (0.3.x): very recent or very old
  Solidity syntax may fail to parse (exit 2) or parse with degraded
  locations. Pinning `solc_version` in config mainly affects
  version-sensitive pattern detectors; it does not make the parser a
  specific solc version.
- Pre-0.8 semantics (unchecked arithmetic, default visibility,
  `var`, etc.) are pattern-detectable, but behaviour that depends on
  the exact compiler version's semantics (e.g. `PUSH0`/Shanghai
  availability, `selfdestruct` post-Cancun semantics) is flagged
  heuristically, not simulated.
- Generated code, Yul-only files, and `.sol` files that only parse as
  part of a full multi-file compilation with imports Sentinel does
  not resolve may be skipped or mis-scoped.

## Scope boundaries

- **Source only.** No deployed-bytecode diffing, no on-chain state,
  no fork testing, no deployment-script audit.
- **No economic/mechanism audit.** Oracle *usage* patterns are
  flagged (single source, staleness, deprecated APIs); whether a
  price feed is economically sound for a given protocol is out of
  scope.
- **Findings are advisory.** A clean Sentinel run does not mean a
  contract is safe, and a finding does not mean it is exploitable.
  Combine with the tools in the table above and human review for
  anything holding value.
