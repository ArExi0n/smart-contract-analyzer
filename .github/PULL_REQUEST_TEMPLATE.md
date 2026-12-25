## What this changes

<!-- One paragraph. Link the issue / design context if there is one. -->

## Type of change

- [ ] Detector (new or changed rule)
- [ ] CLI / config / reporting
- [ ] Docs
- [ ] CI / build
- [ ] Bug fix
- [ ] Refactor (no behavior change intended)

## Detector changes (delete if N/A)

- Detector ID(s):
- Severity / confidence:
- What it flags, and known false-positive / false-negative patterns:
- Aggressive-pattern guard checked? (an auth modifier such as `onlyOwner` /
  `nonReentrant` must never suppress reentrancy, unchecked-call, or
  delegatecall-target findings; `internal`/`private` downgrade
  attack-surface findings; `ContractKind::Interface` is skipped by
  body detectors)
- Built findings with `common::finding()` (not hand-built `Finding { .. }`)?
- Fixture(s) added/updated and expected finding IDs:

## Verification

<!-- Paste actual commands and results, not summaries. -->

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --all-targets --all-features -- -D warnings`
- [ ] `cargo test`
- [ ] `sentinel list-detectors` output matches `docs/DETECTORS.md` if IDs changed

## Docs

- [ ] README / USAGE / CONFIGURATION / DETECTORS updated if behavior changed
- [ ] No claim added that the code does not support (see KNOWN_LIMITATIONS.md)

## Notes / risks

<!-- Breaking changes, config migrations, anything reviewers should re-check. -->
