# Browser TLS and ECH Compatibility Testbed

**Mohammed Kabir · mtk21002 · CSE 4402 SEC001 · Solo project**

**GitHub**  https://github.com/mtkabir7443/cse4402-browser-tls-ech

This is the December 18, 2026 final submission (due 11:59 p.m. EST). The ZIP contains the source code, the GitHub link above, the [four-page report](documents/CSE4402_TLS_ECH_Report.pdf) and the evidence behind its results.

## Where to start

| Material | Location |
|---|---|
| Motivation, background and methods | Report pp. 1–2 |
| Expected and observed results, conclusions and limitations | Report pp. 3–4 |
| All 252 runs | [Interactive dashboard](https://mtkabir7443.github.io/cse4402-browser-tls-ech/) or extract the ZIP and open [results/comparison.html](results/comparison.html) offline |
| Implementation | [Browser interface](web/app.js), [TLS and DNS services](main.go), [ClientHello parser](clienthello.go), [IP logging and results](results.go), [TLS 1.3 suite tests](scripts/suite-fixtures.cjs) and [browser runner](scripts/run-matrix.cjs) |
| Setup and controls | [Reproduction guide](REPRODUCE.md) and [demo instructions](DEMO.md) |

## Three checks behind the conclusions

**1. Negotiation and capability.** Compare V4 with C4. Every TLS 1.3 version-only run selected AES-128-GCM. When the server offered only AES-256-GCM, all 21 connections succeeded. The choice in one handshake tells us which suite won. It leaves the alternatives untested.

**2. An extension and actual ECH use.** In the [21 baseline runs](https://mtkabir7443.github.io/cse4402-browser-tls-ech/#ech-baseline), compare Chrome 157 and Firefox 115 ESR. Chrome sent the extension in all three repetitions. Firefox 115 sent it in none. Both loaded the page without ECH. Across all seven builds, counting the extension alone would have produced 18 false positives. The [offline data](examples/ech-baseline.json) pair each run ID with the extension and acceptance flags.

**3. Recovery after a stale key.** In the [supplemental Firefox capture](examples/handshakes/E3.pcap), frame 4 offers configuration 16 and frame 13 offers configuration 17 on a new connection. The [server observations](examples/handshakes/observations.json) identify which connection used ECH and carried the successful request. The [frame guide](examples/handshakes/README.md) explains what the encrypted traffic alone cannot reveal. These four supplemental sessions are separate from the 252 study runs.

## Verify the data

From the extracted project directory, run `node scripts/verify-public-results.cjs results`. The check uses only Node.js. It verifies the exported study and its 567 evidence summaries without installing a certificate or starting a browser. It cannot replay the private logs.

The [November design](documents/CSE4402_TLS_ECH_Design_Nov22.pdf), [requirements map](requirements-coverage.md) and [file checksums](MANIFEST.sha256) are included for reference.
