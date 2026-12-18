# Browser TLS and ECH Compatibility Testbed

**Mohammed Kabir · mtk21002 · UConn CSE 4402 · Fall 2026 · Solo project**

A browser-driven website that measures controlled TLS versions, cipher suites, and Encrypted Client Hello (ECH), logs each result with the server-observed client IP, and compares all tested browser builds.

**Completed local study:** 252 measurements = 7 browser builds × 12 configurations × 3 fresh-state repetitions. All builds rejected TLS 1.0/1.1, negotiated the tested modern suites, accepted valid ECH, and recovered from a stale ECH key under the documented settings. See the [written report](documents/CSE4402_TLS_ECH_Report.pdf) for motivation, methods, results and limitations.

## Start here

1. Read the [four-page report](documents/CSE4402_TLS_ECH_Report.pdf). Page 3 compares the expected and observed outcomes for every browser build.
2. Open the [21-run ECH comparison](https://mtkabir7443.github.io/cse4402-browser-tls-ech/#ech-baseline). Compare the extension and acceptance columns, then inspect the [four packet captures](examples/handshakes/README.md). The [full dashboard](https://mtkabir7443.github.io/cse4402-browser-tls-ech/) displays the 252 recorded runs. For offline use, open `results/comparison.html` in a browser.
3. Run `node scripts/verify-public-results.cjs results` from the repository root to check the dataset. This step needs only Node.js. It does not install certificates or launch browsers.
4. Follow [REPRODUCE.md](REPRODUCE.md) to build, validate and run a new local experiment. See [DEMO.md](DEMO.md) for the shortest demonstration.

The website is in `web/`; Go provides TLS/ECH/DoH and persistent result logging; Node provides exact TLS 1.3 suite fixtures and browser automation. No npm dependencies are needed for measurements. Browser binaries, generated keys and profiles are acquired or generated locally and are not shipped.

| Browser build | Runs |
|---|---:|
| Chrome for Testing 157.0.8103.78 | 36 |
| Firefox 160.0 | 36 |
| Microsoft Edge 157.0.4341.60 | 36 |
| Brave 1.99.57 / Chromium 157.0.8103.79 | 36 |
| Opera 140.0.6074.18 / Chromium 157.0.8103.39 | 36 |
| Chrome for Testing 116.0.5845.96 | 36 |
| Firefox 115.0.3 ESR | 36 |

These are measured builds, not a claim about the latest releases. Edge's underlying Chromium patch version is unknown. Several builds share Chromium. The study used Windows 11, loopback, headless execution, explicitly configured DoH/ECH, normal certificate verification and fresh profiles; it does not establish untouched browser defaults or overall security rankings.

## Did the browser actually use ECH?

In case E2, DNS advertised no ECH configuration. All 21 TLS connections succeeded. Six builds sent an ECH-shaped ClientHello extension in all three repetitions (18 of 21 connections overall). Firefox 115 ESR omitted it in all three. The server accepted ECH in **0 of 21** connections. The observed extension is consistent with GREASE. Counting its presence alone would have produced 18 false positives.

Each row pairs a successful HTTP probe with the server handshake on the same connection. [Inspect the 21-run example](https://mtkabir7443.github.io/cse4402-browser-tls-ech/#ech-baseline) or open the [per-run JSON offline](examples/ech-baseline.json).

Four supplemental packet captures show later repetitions of TLS 1.2 (V3), the TLS 1.3 baseline without an advertised ECH configuration (E2), valid ECH (E1), and stale ECH (E3). The capture notes pair the visible handshake fields with the endpoint’s observations. [Read the captures and their interpretation](examples/handshakes/README.md).

In a fresh E3 run, the live dashboard reports recovery when the server sees a rejected offer of stale ID 16 followed by acceptance of current ID 17 on the connection that served the browser's tagged request. If the final connection used ECH but the preceding offer cannot be verified, the dashboard reports that uncertainty. The report identifies the archived study revision separately from the current setup instructions.

## Reading the evidence

In [evidence-summary.json](results/evidence-summary.json), `name_role` describes the hostname recorded by the server. The label `inner_requested` means it matched the requested hostname. All 210 HTTP results have that label, including 168 with `ech_accepted=false`. The other 42 have `ech_accepted=true` and cover the valid-key and recovery cases. Use the acceptance flag to decide whether the server actually used ECH. A missing hostname is labeled `not_recorded`, and the public cover name is labeled `outer_public`.

The historical dataset contains 252 observations, exact build identities, negotiated parameters, ECH summaries and loopback client IPs. The four supplemental captures live separately under `examples/handshakes/` and contain only traffic for their respective lab cases. The original browser profiles, diagnostic logs, machine paths, private keys and correspondence remain in the private workspace. The [results documentation](results/README.md) explains which fields the historical export contains and what the portable checks verify.

The live program creates private append-only logs in `evidence/`; the packaged historical study is in `results/`. A fresh experiment uses a new batch and generated `browsers.json`. Do not replace the fixed historical results with a different cohort under the same study label.

[Requirements coverage](requirements-coverage.md) maps every professor requirement to code, evidence or documentation. The [submission guide](SUBMISSION.md) connects three findings in the report to the original measurements and captures. GitHub Pages serves the recorded results. The TLS and DNS measurement services run locally.

The [report source](report.md) and [five-page design](documents/CSE4402_TLS_ECH_Design_Nov22.pdf) document the experiment and its original plan.
