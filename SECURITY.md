# Security policy

## What Sentinel is (and is not)

Sentinel is an advisory, pattern-matching static analyzer. A clean
run is not a security guarantee, and a finding is not proof of
exploitability — see [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md).
Do not rely on Sentinel alone for contracts holding significant
value; combine it with symbolic execution (e.g. Halmos), fuzzing
(Foundry/Echidna), and independent human audit.

## Reporting a vulnerability in Sentinel itself

Please do **not** open a public issue for a vulnerability in this
tool (e.g. a parser panic reachable by untrusted source, command
injection via config paths, or a report-format injection into
SARIF/JSON consumers). Instead:

1. Email the maintainers via the repository owner's GitHub profile
   contact (ArExi0n) with subject `Security report: smartcontract-analyzer`,
   or use GitHub's private vulnerability reporting
   ("Report a vulnerability" under the repository's Security tab)
   if enabled.
2. Include: affected version/commit, a minimal reproducer (a `.sol`
   file or config that triggers the issue counts as a reproducer —
   no need to weaponize it), impact, and suggested fix if you have one.
3. Give maintainers a reasonable window to fix before disclosure.
   We will credit reporters in the fix commit/PR unless they ask
   not to be.

## Reporting a vulnerable contract pattern Sentinel misses

A missed detection in a *pattern* (false negative) is a quality bug,
not a vulnerability in Sentinel: open a normal issue with a minimal
`.sol` example and the expected detector ID, per
[CONTRIBUTING.md](CONTRIBUTING.md). If the example is taken from a
real, still-exploitable deployed contract holding funds, contact the
project behind that contract first and redact identifiers before
posting publicly.

## Scope notes

- Sentinel parses untrusted Solidity source. Treat source files and
  `sentinel.toml`/`arex.toml` configs as untyped input: a malicious
  config could point `--output`/baseline paths at arbitrary files,
  so do not run Sentinel with a third-party config you have not read.
- Reports (SARIF/JSON/Markdown) embed source snippets; if source is
  private, treat generated reports as private too, and do not upload
  them to third-party code-scanning services without checking their
  data handling.
- Sentinel does not execute contracts, talk to nodes, or hold keys,
  and needs no network access or secrets to run.
