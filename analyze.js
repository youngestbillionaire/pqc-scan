// Analysis for pqc-scan runs.
// Usage: bun analyze.js results/a.jsonl [results/b.jsonl ...]
// Prints a report and writes results/analysis.md

import { readFileSync, writeFileSync } from "node:fs";
import { dedupeHosts, reached as isReached, answered as isAnswered } from "./lib/host.js";

const files = process.argv.slice(2);
if (files.length === 0) {
  console.error("need at least one .jsonl");
  process.exit(2);
}

// One row per host. A host with both A and AAAA has two rows in the run file,
// so keep the best answer and never count a host twice.
const load = (f) =>
  dedupeHosts(
    readFileSync(f, "utf8")
      .split("\n")
      .filter(Boolean)
      .map((l) => JSON.parse(l))
  );

const pct = (n, d) => (d ? ((100 * n) / d).toFixed(1) + "%" : "n/a");

// Wilson score interval, 95%. Honest error bars for a proportion.
function wilson(k, n, z = 1.96) {
  if (!n) return [0, 0];
  const p = k / n;
  const denom = 1 + (z * z) / n;
  const centre = (p + (z * z) / (2 * n)) / denom;
  const half = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / denom;
  return [Math.max(0, centre - half), Math.min(1, centre + half)];
}

const lines = [];
const say = (s = "") => {
  lines.push(s);
  console.log(s);
};

for (const f of files) {
  const rows = load(f);
  const reached = rows.filter((r) => isReached(r.status));
  const serverHello = rows.filter((r) => isAnswered(r.status));
  const hybrid = rows.filter((r) => r.status === "hybrid");
  const draft = rows.filter((r) => r.status === "hybrid_draft");
  const mlkem = rows.filter((r) => r.status === "mlkem_only");
  const classic = rows.filter((r) => r.status === "classic_only");
  const tls13 = rows.filter((r) => r.tls_version === "TLS1.3");

  const [lo, hi] = wilson(hybrid.length, reached.length);
  const [lo2, hi2] = wilson(hybrid.length, rows.length);

  const errors = {};
  for (const r of rows) {
    if (!isReached(r.status)) {
      const k = r.error ?? r.status;
      errors[k] = (errors[k] ?? 0) + 1;
    }
  }

  say(`\n## ${f}\n`);
  say(`| Measure | Value |`);
  say(`|---|---|`);
  say(`| Hosts in list | ${rows.length} |`);
  say(`| Reached (name sent a TLS reply) | ${reached.length} (${pct(reached.length, rows.length)}) |`);
  say(`| ServerHello returned (group named) | ${serverHello.length} (${pct(serverHello.length, rows.length)}) |`);
  say(`| TLS 1.3 negotiated | ${tls13.length} |`);
  say(`| **X25519MLKEM768 selected** | **${hybrid.length}** |`);
  say(`| X25519Kyber768Draft00 selected | ${draft.length} |`);
  say(`| MLKEM768 only selected | ${mlkem.length} |`);
  say(`| TLS 1.3 but classic only | ${classic.length} |`);
  say(`| Hybrid share of reached | ${pct(hybrid.length, reached.length)} (95% CI ${(lo * 100).toFixed(1)} to ${(hi * 100).toFixed(1)}) |`);
  say(`| Hybrid share of ServerHello | ${pct(hybrid.length, serverHello.length)} |`);
  say(`| Hybrid share of all scanned | ${pct(hybrid.length, rows.length)} (95% CI ${(lo2 * 100).toFixed(1)} to ${(hi2 * 100).toFixed(1)}) |`);
  say(`| Median probe time (reached) | ${median(reached.map((r) => r.ms))} ms |`);

  say(`\nFailures: ${Object.entries(errors).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} ${v}`).join(", ")}`);

  const outliers = classic;
  if (outliers.length) {
    say(`\nTLS 1.3 hosts that did not pick hybrid (${outliers.length}):\n`);
    for (const r of outliers.slice(0, 25)) say(`- ${r.host} (${r.group_name}, ${r.cipher})`);
  }
}

function median(xs) {
  if (!xs.length) return "n/a";
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : Math.round((s[m - 1] + s[m]) / 2);
}

// Agreement between two runs, if two files are given.
if (files.length === 2) {
  const a = new Map(load(files[0]).map((r) => [r.host, r]));
  const b = new Map(load(files[1]).map((r) => [r.host, r]));
  const shared = [...a.keys()].filter((h) => b.has(h));
  let same = 0;
  const flips = [];
  for (const h of shared) {
    const x = a.get(h);
    const y = b.get(h);
    // Compare only the binary question: did the server pick hybrid?
    const bx = x.status === "hybrid";
    const by = y.status === "hybrid";
    if (bx === by) same += 1;
    else flips.push(`${h}: ${x.status}/${x.group_name} -> ${y.status}/${y.group_name}`);
  }
  say(`\n## Agreement between ${files[0]} and ${files[1]}\n`);
  say(`Shared hosts: ${shared.length}. Same answer: ${same} (${pct(same, shared.length)}).`);
  say(`Flips: ${flips.length}`);
  for (const f of flips) say(`- ${f}`);
}

writeFileSync("results/analysis.md", lines.join("\n") + "\n");
console.log("\nwritten to results/analysis.md");
