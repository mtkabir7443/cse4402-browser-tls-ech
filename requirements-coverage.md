# Requirements coverage

Requirements source: [approved scope](scope.md), course handout and supplied professor correspondence. This maps completed local work and verified GitHub publication; submission and the eventual grade are separate.

| Requirement | Included implementation / evidence | Status |
|---|---|---|
| Solo website testing TLS, cipher suites and ECH | `web/`, `main.go`, `clienthello.go`, `scripts/suite-fixtures.cjs`; design sections 1–3 | Complete locally |
| More browsers, including older Chrome and Firefox | Seven builds in `results/comparison-data.json`; 36 observations each, all 252 retained | Complete |
| Webpage generates individual results | `web/app.js` runs real browser requests and renders normalized results; `results.go` persists registration/completion | Complete; recorded runs originated in real browsers |
| Persistent log identifies client IP | `results.go`, tests in `results_test.go`; fresh runs create `evidence/runs.jsonl`; packaged `results/results.jsonl` retains observed 127.0.0.1 | Complete |
| Overall results for all browsers | Offline `results/comparison.html`, CSV/JSONL and report section 4 | Complete |
| Local demo and external access | [Demo guide](DEMO.md), [reproduction guide](REPRODUCE.md) and [public results dashboard](https://mtkabir7443.github.io/cse4402-browser-tls-ech/) | The TLS/DNS tests run locally. Readers can explore the recorded study online. |
| Written report with motivation, results and conclusions | [Final report](documents/CSE4402_TLS_ECH_Report.pdf) and [source](report.md) cover all twelve measurements and compare expected and observed outcomes across all seven builds. | Reviewed |
| Documentation and reproducibility | Setup/cleanup, pinned archive acquisition, fresh profiles, trust/policy handling, tests, result verification, limitations | Included; exact installed Edge build may change on a new host |
| Representative TLS and ECH packet captures | [Four Firefox traces and frame guide](examples/handshakes/README.md) document TLS 1.2, the TLS 1.3 baseline, valid ECH and stale-key recovery. | Four supplemental runs on December 1, independent of the November measurements |
| Project specifications and design, November 22 | [Five-page design](documents/CSE4402_TLS_ECH_Design_Nov22.pdf) and [source](design.md) cover goals, languages, libraries, modules, functions, class methods, and the experimental protocol | Revised November 21. |
| Final ZIP due December 18, 2026 at 11:59 p.m. EST | [Source code on GitHub](https://github.com/mtkabir7443/cse4402-browser-tls-ech), [report](documents/CSE4402_TLS_ECH_Report.pdf) and [submission guide](SUBMISSION.md) | Code, repository URL and report included together |

All three repetitions agree in every cell. Totals: 42 protocol rejections, 147 modern version/suite connections, 21 valid-ECH acceptances, 21 non-ECH baselines, 21 stale-key recoveries. See the report for configured-settings, loopback, shared-engine and limited-sample caveats.

`results/evidence-summary.json` contains selected observations and provenance from the completed private raw-evidence audit. `verify-public-results.cjs` checks the sanitized package's internal consistency and complete coverage; it does not replay omitted private logs. New controls run from a checkout are fixture/software tests, not a new 252-run browser study.
