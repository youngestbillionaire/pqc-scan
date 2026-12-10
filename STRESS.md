# Stress tests and self-attack log

Everything here attacks the instrument, not the internet. The goal is to know
which results are the wire and which are the load on the probe machine.

## 1. Parser unit tests - `bun selftest.js`

| Test | Result |
|---|---|
| Known-answer ServerHello for each group id | pass |
| Built ClientHello record and handshake lengths | pass |
| Truncation at every byte length (0 to full) | pass, never claims success |
| 20,000 random buffers | pass, 0 throws, 0 false positives |
| Declared length 0xffffff with 9 bytes present | pass, rejected |
| Alert record | pass, decodes `handshake_failure` |
| Two records, ServerHello in the second | pass |
| HelloRetryRequest random magic | pass |

Total: **40 passed, 0 failed**.

## 2. Real-world controls

| Host | Expected | Scan result |
|---|---|---|
| cloudflare.com | hybrid | X25519MLKEM768 |
| google.com | hybrid | X25519MLKEM768 |
| amazon.com | TLS 1.3 | X25519 (classic only) |
| expired.badssl.com | refuse | handshake_failure |
| tls-v1-2.badssl.com | TLS 1.2 only | connection reset |

## 3. Independent implementation cross-check

OpenSSL 3.5+ offers X25519MLKEM768 by default. For a sample of hosts,
`openssl s_client -tls1_3 -groups X25519MLKEM768 -brief` forces the hybrid
group and prints the negotiated group.

Run 1, the first 40 reached hosts of the 200-host list: agreement on **39 of
40**. The one disagreement was transient, not a wrong answer.
`ocsp.digicert.com` was `refused` in the scan and `X25519MLKEM768` in OpenSSL;
five re-probes of that host then gave `hybrid` 5 of 5.

Run 2, a stratified sample of 60 hosts from the 10,000-host run: 30 that scanned
as hybrid and 30 that scanned as classic only. Agreement on **60 of 60 (100%)**.
This is the stronger test, because half the sample is a negative, and OpenSSL
with `-groups X25519MLKEM768` fails on exactly those 30.

## 4. Repeatability

The 200-host list was scanned twice at different concurrency (48 and 8).

- Same answer: **196 of 200 (98.0%)**.
- All 4 flips were a timeout or a refusal in one run and a real answer in the
  other. No flip changed `hybrid` to `classic_only` or the reverse.

## 5. Ablation: does the offer cause the answer?

Same list, `--mode classic`, which offers only X25519 and no hybrid share:
**0 hybrid, 38 X25519, 62 no answer** out of 100 hosts.

So the hybrid answer follows the hybrid offer. The scan is not reading a
global setting.

## 6. Load test: the instrument broke first

This is the most important result of the whole exercise.

The first 10,000-host run used `--concurrency 64`. It reported 9,784 timeouts
and only 94 reached hosts. That looked like a fact about the internet. It was
a fact about the local load.

| Run | Hosts | Concurrency | Reached | Timeouts | Hybrid |
|---|---|---|---|---|---|
| large-run1 | 10,000 | 64 | 94 (0.9%) | 9,784 | 81 |
| slice 1001-1300 | 300 | 8 | 200 (66.7%) | 13 | 141 |
| slice 1001-1300 | 300 | 16 | 183 (61.0%) | 29 | 131 |

The same 300 hosts reach 61% to 67% at low concurrency and about 1% at 64.
The difference is socket pressure and DNS load on the probe machine, not server
behaviour.

**Rule:** use `--concurrency 12` or less. Above about 16, the timeout count
measures the scanner.

## 6b. DNS throttle: the second self-inflicted failure

The first large run reported 1,253 reached hosts and 8,399 `ENOTFOUND`. Every
host above rank 2,000 failed to resolve. DNS worked for the same names minutes
later.

Cause: 27 lookups a second, no cache, no limit. The local resolver throttled,
and each fast failure raised the lookup rate, so the throttle fed itself.

Fix: a DNS cache, `--dns-rate 20`, spaced lookup starts, a guard timer on each
lookup, resolve once and connect to the address, and a separate `dns_error`
status. Ranks 2,001 to 2,300 then reached 222 of 300 hosts instead of 0, and
throughput went to about 15 names a second.

**Rule:** never let a name-resolution failure be counted as a server refusal,
and never run a list at more than about 20 new lookups a second.

## 7. Failure modes that are not the server

| Symptom | Cause seen here |
|---|---|
| `ENOTFOUND` in under 1 ms | host does not resolve (list junk, or `.arpa` entries) |
| `ECONNRESET` | middlebox or edge drop; not evidence of no support |
| `timeout` | often local concurrency (see 6) |
| `handshake_failure` | server refuses the offered groups, or wants a group that was not sent |
| `hello_retry` | server wants a different group; the run counts it as no hybrid, which is conservative |

## 8. Known blind spots, not fixed

- One probe per host. A CDN edge can differ from the next edge.
- IPv4 or IPv6, whichever DNS returns first. No fallback probe for the other.
- No second attempt after a failure inside a run. Use `retry.js` after the run.
- Port 443 only.
- SNI is the host name. A default virtual host may behave differently.
- `mixed_v4_v6` undercounts: it needs a hybrid row and a failing row on the
  same name, and a name whose best row is classic is not counted.
- The probe stops after ServerHello. It says nothing about certificates,
  ciphers, or the data that follows. Use `certscan.js` for the chain.
