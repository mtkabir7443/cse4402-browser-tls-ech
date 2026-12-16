# Browser TLS and ECH Compatibility Testbed

**Mohammed Kabir | mtk21002 | CSE 4402, SEC001 | Solo project**

Final report · December 18, 2026  |  [github.com/mtkabir7443/cse4402-browser-tls-ech](https://github.com/mtkabir7443/cse4402-browser-tls-ech)  |  [Interactive results](https://mtkabir7443.github.io/cse4402-browser-tls-ech/)

## 1. Research question and findings

A successful HTTPS request tells us little about which TLS versions and cipher suites a browser supports or whether it encrypted the requested hostname. I built a website that compares what the browser reports with what the server negotiated. I tested seven Windows browser builds, including older releases of Chrome and Firefox, under 12 conditions with three repetitions each.

All seven rejected TLS 1.0 and 1.1, negotiated all five selected cipher suites and recovered from a stale Encrypted Client Hello (ECH) key. The clearest difference appeared when DNS advertised no ECH key. The server saw an ECH extension in 18 of 21 connections but accepted ECH in none.

## 2. Measurements and motivation

| Case | Controlled condition | Why measure it? |
|---|---|---|
| V1 | TLS 1.0 only | Check rejection of a deprecated protocol. |
| V2 | TLS 1.1 only | Determine whether the browser also rejects TLS 1.1. |
| V3 | TLS 1.2 only | Establish a modern compatibility baseline. |
| V4 | TLS 1.3 only | Identify the suite selected with multiple choices. |
| C1 | TLS 1.2, ECDHE-RSA, AES-128-GCM/SHA-256 | Establish support for this exact authenticated-encryption combination. |
| C2 | TLS 1.2, ECDHE-RSA, ChaCha20-Poly1305/SHA-256 | Change the encryption algorithm while retaining key exchange and authentication type. |
| C3 | TLS 1.3, AES-128-GCM/SHA-256 | Check the suite required by the base TLS 1.3 specification. |
| C4 | TLS 1.3, AES-256-GCM/SHA-384 | Compare a different AES key size and hash. |
| C5 | TLS 1.3, ChaCha20-Poly1305/SHA-256 | Compare a non-AES authenticated-encryption option. |
| E1 | Valid advertised ECH configuration | Verify that the server can read the protected hostname. |
| E2 | No advertised ECH configuration | Test whether extension presence alone implies ECH use. |
| E3 | Stale advertised ECH key, replacement available | Check for recovery after the initial key is rejected. |

TLS authenticates a server and protects traffic. RFC 8996 rules out TLS 1.0 and 1.1. A handshake selects only one cipher suite, so I tested each suite in isolation. TLS 1.3 suite names specify authenticated encryption and a hash. Key exchange and certificate authentication are negotiated separately. [1, 2]

Even when HTTPS protects the page content, the server name in the TLS ClientHello can reveal which site a browser visits. ECH encrypts the inner ClientHello and exposes a cover name. A browser can send a dummy extension (GREASE) to keep networks compatible with ECH. Server acceptance confirms actual use. [3]

<!-- PAGEBREAK -->

## 3. Browsers and experimental method

| Table code | Browser build |
|---|---|
| Ch | Chrome for Testing 157.0.8103.78 |
| FF | Firefox 160.0 |
| Ed | Microsoft Edge 157.0.4341.60 |
| Br | Brave 1.99.57, Chromium 157.0.8103.79 |
| Op | Opera 140.0.6074.18, Chromium 157.0.8103.39 |
| Ch116 | Chrome for Testing 116.0.5845.96 |
| FF115 | Firefox 115.0.3 ESR |

On November 15, I ran 36 tests per build on one Windows 11 host (build 26300). Five builds use Chromium and two use Gecko. All seven used fresh headless profiles, DNS over HTTPS (DoH), explicitly enabled ECH and normal certificate checks.

<!-- ARCHITECTURE -->

**Endpoints.** Go 1.27.4 served the website, local DoH, TLS version tests, TLS 1.2 suite tests and ECH. Go lets the server select suites through TLS 1.2. For C3-C5 I used Node.js 26.13.0 with OpenSSL 3.5.9 to restrict each TLS 1.3 endpoint to one suite. DNS HTTPS records identified the service target and port and, for E1 and E3, supplied the ECH configuration. The local certificate authority signed the certificate covering the control and test names. [4-7]

**One run.** I disabled QUIC to keep HTTPS on TCP. Before the browser contacted a test endpoint, the control page registered the run. The server logged the run ID and client IP observed on the socket. Its append-only JSONL log therefore includes connections that failed before HTTP. The site displayed each result and an overall comparison.

**Controls.** An independent OpenSSL 3.5.0 client produced the expected results in 14 version and suite checks. Three Go controls exercised the valid, absent and stale ECH cases. The persistent Node endpoints passed three positive and three negative suite checks and a resumption test. These checks are separate from the 252 browser runs.

**How I checked the outcome.** I ran one test at a time. For a successful connection, I matched the HTTP request’s run ID to the handshake on that connection. For a rejection, I checked the server error, endpoint name and versions offered. A failed page load alone was inconclusive. For ECH recovery, I required evidence of the stale configuration (ID 16) before the successful request on a connection using the replacement (ID 17).

<!-- PAGEBREAK -->

## 4. Expected and observed results

Each browser cell shows the observed outcome and how often it occurred in three runs. R = protocol rejected, OK = intended version or suite negotiated, E = ECH accepted, N = connected without ECH, REC = recovered from stale ECH. Page 2 lists the browser codes.

| Case | Expected | Ch | FF | Ed | Br | Op | Ch116 | FF115 |
|---|---|---|---|---|---|---|---|---|
| V1 | R | R 3/3 | R 3/3 | R 3/3 | R 3/3 | R 3/3 | R 3/3 | R 3/3 |
| V2 | R | R 3/3 | R 3/3 | R 3/3 | R 3/3 | R 3/3 | R 3/3 | R 3/3 |
| V3 | OK | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 |
| V4 | OK | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 |
| C1 | OK | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 |
| C2 | OK | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 |
| C3 | OK | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 |
| C4 | OK | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 |
| C5 | OK | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 | OK 3/3 |
| E1 | E | E 3/3 | E 3/3 | E 3/3 | E 3/3 | E 3/3 | E 3/3 | E 3/3 |
| E2 | N | N 3/3 | N 3/3 | N 3/3 | N 3/3 | N 3/3 | N 3/3 | N 3/3 |
| E3 | REC | REC 3/3 | REC 3/3 | REC 3/3 | REC 3/3 | REC 3/3 | REC 3/3 | REC 3/3 |

**Versions and suites.** All 42 legacy attempts ended in a protocol rejection before HTTP. The other 147 version and suite tests completed as expected. V4 selected AES-128-GCM/SHA-256 in 21 of 21 runs. With only AES-256-GCM/SHA-384 available in C4, all 21 runs succeeded. V4 alone would have missed that capability.

**ECH.** The server accepted ECH in all 21 valid-key runs. In all 21 stale-key runs it did not accept the first observed offer with configuration 16. A second connection using configuration 17 carried the successful request with ECH accepted. A separate Chrome trace recorded a restart with the replacement configuration. Parallel connections make an exact retry count unreliable. [3]

**What would an extension-only check get wrong?** I matched each E2 request to its handshake. With no ECH key advertised, every request succeeded, yet the server accepted ECH zero times.

| E2 browser group | HTTP 200 | ECH extension present | ECH accepted |
|---|---|---|---|
| Firefox 115 ESR | 3/3 | 0/3 | 0/3 |
| Other six builds | 18/18 | 18/18 | 0/18 |
| All seven builds | 21/21 | 18/21 | 0/21 |

The extension pattern is consistent with GREASE. Counting it as proof would have produced **18 false positives**. [Compare the 21 individual connections](https://mtkabir7443.github.io/cse4402-browser-tls-ech/#ech-baseline).

<!-- PAGEBREAK -->

## 5. Interpretation and reproducibility

**Conclusion.** All 84 browser and configuration pairs matched the expected outcome in all three repetitions. A page-load test would have missed the difference between ECH acceptance, a connection without ECH and recovery after a stale key. The opposite problem arose with TLS 1.0. Chrome 157 reported only a fetch error in its first V1 run. The server supplied the reason by recording an unsupported protocol version.

**Limits.** These measurements establish capability under the stated settings on one machine. The server recorded the loopback address 127.0.0.1 for every run. Fresh profiles, an explicitly enabled ECH setting, local DNS, a trusted local CA and shared browser engines limit generalization to default installations. Three repetitions cannot estimate a population failure rate. ECH still exposes the destination IP. [3]

**Evidence check.** The November 15 audit matched all 252 observations to their records. On December 16, the only discrepancies were 36 checks of the installed Edge executable, which had updated to version 159. The November 21 check of Edge 157.0.4341.60 and all 36 recorded executable hashes match the original SHA-256.

**Packet captures.** I repeated four cases with Firefox 160 on December 1, separately from the 252 runs. V3 shows TLS 1.2. E2 and E1 both contain the ECH extension. Only E1 hides the requested name and has server-confirmed acceptance. In E3, frames 4 and 13 show IDs 16 and 17 on different connections. The server accepted ECH on the second, which carried the successful request. [Inspect the four traces](https://github.com/mtkabir7443/cse4402-browser-tls-ech/tree/f9c67a7d65711411ad09b5f28e5711fcc298e51f/examples/handshakes).

**Reproduce or inspect.** The [current repository](https://github.com/mtkabir7443/cse4402-browser-tls-ech) contains the [setup guide for new runs](https://github.com/mtkabir7443/cse4402-browser-tls-ech/blob/f44663470e38601770d0a611c1240fc7c3d740f0/REPRODUCE.md) and the offline comparison. The [archived study revision](https://github.com/mtkabir7443/cse4402-browser-tls-ech/tree/5e1e7350317645291c707c28d9433307d585eaa7) preserves the earlier code and dataset. The [public dashboard](https://mtkabir7443.github.io/cse4402-browser-tls-ech/) displays recorded results. The TLS and DNS services run locally.

Run `node scripts/verify-public-results.cjs results` from the repository root to check the exported data against the published summaries. In the [21-run baseline dataset](https://mtkabir7443.github.io/cse4402-browser-tls-ech/ech-baseline.json), compare the first Chrome 157 and Firefox 115 runs. Both have `ech_accepted=false`, but only Chrome has `extension_present=true`. The public files omit private logs, browser profiles and keys. For offline use, open `results/comparison.html` and `examples/ech-baseline.json`.

## References

[1] IETF. [RFC 8996, Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996.html), §§4-5.

[2] IETF. [RFC 8446, The Transport Layer Security Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446.html), §9.1 and Appendix B.4.

[3] IETF. [RFC 9849, TLS Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html), §§6.1.6 and 6.2.

[4] IETF. [RFC 9460, Service Binding and Parameter Specification via the DNS](https://www.rfc-editor.org/rfc/rfc9460.html).

[5] Go. [crypto/tls configuration and connection state](https://pkg.go.dev/crypto/tls#Config).

[6] Node.js. [TLS cipher-suite configuration and session resumption](https://nodejs.org/api/tls.html).

[7] IETF. [RFC 9848, Bootstrapping TLS Encrypted ClientHello with DNS Service Bindings](https://www.rfc-editor.org/rfc/rfc9848.html).
