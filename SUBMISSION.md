# Project deliverables

**Mohammed Kabir · NetID mtk21002 · CSE 4402 SEC001 · Solo project**

| Milestone | Deliverable | Current state |
|---|---|---|
| November 22, 2026 at 11:59 p.m. EST | [Five-page project specifications and design](documents/CSE4402_TLS_ECH_Design_Nov22.pdf) | Five-page design, revised November 21. |
| December 18, 2026 | [Four-page final report](documents/CSE4402_TLS_ECH_Report.pdf) and [GitHub code link](https://github.com/mtkabir7443/cse4402-browser-tls-ech) | Report reviewed and ready for submission. |

The November assessment asks for the design document. The ZIP bundles the complete project for reference.

## Published GitHub repository

**Code link:** https://github.com/mtkabir7443/cse4402-browser-tls-ech

The public repository's default branch is `codex/prepare-submission`. The [package manifest](MANIFEST.sha256) lists the SHA-256 hashes for its source, documentation, PDFs, study results and supplemental evidence.

For the December milestone, use the final report and the GitHub code link above. The report links separately to the archived study and the [guide for a new run](REPRODUCE.md).

## What the grader can review immediately

- Written design and report PDFs in `documents/`.
- Complete browser comparison on the [public dashboard](https://mtkabir7443.github.io/cse4402-browser-tls-ech/) or in the [offline dashboard](results/comparison.html).
- All 252 observations in CSV, JSONL and JSON, plus documented evidence summaries.
- [Four Firefox packet captures and a frame-by-frame guide](examples/handshakes/README.md) for TLS 1.2, the TLS 1.3 baseline, valid ECH and stale-key recovery.
- Source and tests, setup/cleanup instructions and the requirement map.

Private raw experiment evidence is retained separately. Its omission from public source is explicit; the package contains sanitized summaries, not a claim of publicly replayable raw-log verification.
