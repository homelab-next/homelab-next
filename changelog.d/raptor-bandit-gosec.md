---
group: Added
---
Module `raptor` 0.2.0: a repository run also starts Bandit and gosec over the same checkout, each with its own time limit, writes their SARIF beside the combined report (Bandit's without its LOW findings, which the summary counts), and records per tool in `summary.json` whether it ran, why not or how far, and its findings by severity. Findings do not fail a run; a tool that crashed or timed out says so. gosec downloads nothing: a Go module the guest's toolchain cannot load is reported as not analysed. A scan in which a rule pack failed or was dropped now ends `incomplete` (non-zero exit) and names the packs, and the summary counts Semgrep's findings from `combined.sarif`.
