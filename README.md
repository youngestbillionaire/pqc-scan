# pqc-scan

Measures whether a public TLS endpoint negotiates the hybrid post-quantum key
exchange **X25519MLKEM768** (IANA group `0x11ec`).

It does not trust a library to report the choice. It writes the TLS 1.3
ClientHello bytes by hand, sends a real ML-KEM-768 encapsulation key stacked
with a real X25519 public key, and reads the group the server selects in its
ServerHello.

## Why this method

A server can advertise post-quantum support in a blog post and still pick a
classic group. The only proof is the ServerHello `key_share` group. Three
outcomes are possible from one probe:

| ServerHello group | Meaning |
|---|---|
| `0x11ec` X25519MLKEM768 | Server picked the hybrid group. Traffic is hybrid-protected. |
| `0x001d` X25519 | Server speaks TLS 1.3 but picked a classic group. |
| alert `handshake_failure`, or no reply | Server rejected the offer or is not reachable. |

The probe sends the hybrid share **first** and the X25519 share **second**.
A server that supports hybrid takes the first. A server that does not skips
the unknown share and answers with X25519. One connection separates the two
cases.

## Run

```bash
bun install
bun scan.js --list lists/small.txt --out results/small --concurrency 12
bun analyze.js results/small.jsonl
bun certscan.js --list lists/small.txt --out results/cert-small
bun verify-openssl.js results/small.jsonl --limit 40   # independent check
bun selftest.js                                        # parser tests
```

Flags: `--list`, `--out`, `--concurrency` (default 12), `--timeout` ms
(default 6000), `--limit` (first N hosts), `--mode` (`hybrid`, `classic`,
`mlkem`), `--family` (`0`, `4` or `6`), `--dns-rate`, `--dns-parallel`,
`--dns-timeout`.

`--mode classic` is the ablation. It offers only X25519. If hybrid results
vanish in that mode, the detection depends on the offer, as it should.

## Tools

| Path | Purpose |
|---|---|
| `scan.js` | Probe loop, DNS queue, concurrency, CSV and JSONL output, summary |
| `certscan.js` | Read the leaf certificate signature algorithm for each host |
| `ipv6.js` | Probe A and AAAA separately, report where v4 and v6 disagree |
| `retry.js` | Re-probe the hosts a run failed on, and report flips |
| `combine.js` | Merge runs, count a host once, keep the best answer |
| `compare-lists.js` | Compare two runs on the hosts they share |
| `breakdown.js` | Rank band and TLD breakdown for a run |
| `rebuild-v4.js` | Rebuild a summary from one address family only |
| `analyze.js` | Rates, 95% Wilson intervals, failure breakdown, run agreement |
| `verify-openssl.js` | Cross-check with OpenSSL 3.5 `s_client -groups X25519MLKEM768` |
| `selftest.js` | Known-answer, truncation, fuzz and adversarial parser tests |
| `lib/tls.js` | ClientHello builder, ServerHello parser, group names |
| `lib/host.js` | Host rollup, reached vs answered, status order |
| `lib/cert.js` | X.509 signature OID reader (ML-DSA, SLH-DSA, RSA, ECDSA, EdDSA) |

## Output

`--out prefix` writes four files:

- `prefix.jsonl` — one row per (host, address): status, group, cipher, ms, error
- `prefix.hosts.jsonl` — one row per host: best status, address count, families
- `prefix.csv` — the same probe rows as CSV
- `prefix.summary.json` — counts, hybrid shares, timings, status breakdown

Two headline numbers, and they are not the same:

- **reached** — the name sent any TLS reply, including an alert or a refusal
- **ServerHello hosts** — the server named a group, so a hybrid share is meaningful

Always report the share against the second one, and say which one you used.

## Limits

- One probe per host, port 443, IPv4 or IPv6 as DNS returns. No CDN edge
  pinning, so a large site can answer from a different edge per run.
- The probe stops after ServerHello. It does not complete the handshake, so
  it says nothing about certificates, ciphers, or data protection. Use
  `certscan.js` for the chain, and read `STRESS.md` for what is not measured.
- A `hybrid` result means "this edge, at this moment, picked the hybrid
  group". It is not a statement about the whole domain.
- Countries with middleboxes can block or rewrite the offer. `ECONNRESET`
  is not proof of anything.
- Free scanner, no rate limit control beyond concurrency. **Use 12, and never
  above 16.** `scan.js` refuses a higher value. At 64 the scanner times out
  against itself and reports about 1% reach instead of 60%. See `STRESS.md`
  section 6.

## Reading

- `PLAIN ENGLISH - what this measures.md` — the same method with padlocks.
- `STRESS.md` — the self-attack log: fuzzing, ablation, cross-check, and the
  two failures the instrument caused.
