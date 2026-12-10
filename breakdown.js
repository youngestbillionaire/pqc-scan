// Rank and TLD breakdown for a pqc-scan run.
// Usage: bun breakdown.js results/large-run1.jsonl lists/umbrella-top-1m.csv

import { readFileSync, writeFileSync } from "node:fs";
import { dedupeHosts, reached } from "./lib/host.js";

const [, , runFile, listFile] = process.argv;
if (!runFile || !listFile) {
  console.error("usage: bun breakdown.js <run.jsonl> <list.csv>");
  process.exit(2);
}

// One row per host. A host with both A and AAAA has two rows in the run file.
// Keep the best answer, so a host is never counted twice.
const loadHosts = (f) =>
  dedupeHosts(readFileSync(f, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)));
const rows = loadHosts(runFile);
const rank = new Map();
for (const line of readFileSync(listFile, "utf8").split("\n")) {
  if (!line) continue;
  const [n, host] = line.split(",");
  if (host) rank.set(host.trim().toLowerCase(), Number(n));
}

const BUCKET = 1000;
const buckets = new Map();
const tlDs = new Map();

const pct = (a, b) => (b ? ((100 * a) / b).toFixed(1) : "n/a");

for (const r of rows) {
  const k = Math.min(Math.floor((rank.get(r.host) ?? 0) / BUCKET) * BUCKET + 1, 999001);
  const b = buckets.get(k) ?? { k, scanned: 0, reached: 0, hybrid: 0, classic: 0 };
  b.scanned += 1;
  const up = reached(r.status);
  if (up) b.reached += 1;
  if (r.status === "hybrid") b.hybrid += 1;
  if (r.status === "classic_only") b.classic += 1;
  buckets.set(k, b);

  const parts = r.host.split(".");
  const tld = parts.length >= 2 ? parts.slice(-2).join(".") : r.host;
  const t = tlDs.get(tld) ?? { tld, scanned: 0, reached: 0, hybrid: 0 };
  t.scanned += 1;
  if (up) t.reached += 1;
  if (r.status === "hybrid") t.hybrid += 1;
  tlDs.set(tld, t);
}

const lines = ["# Breakdown", "", `Source: \`${runFile}\` with ranks from \`${listFile}\``, ""];

lines.push("## Hybrid rate by rank bucket", "");
lines.push("| Rank range | Scanned | Reached | Hybrid | Hybrid of reached | TLS 1.3 classic only |");
lines.push("|---|---|---|---|---|---|");
for (const b of [...buckets.values()].sort((a, b) => a.k - b.k)) {
  lines.push(
    `| ${b.k} to ${b.k + BUCKET - 1} | ${b.scanned} | ${b.reached} | ${b.hybrid} | ${pct(b.hybrid, b.reached)}% | ${b.classic} |`
  );
}

const top = [...tlDs.values()].filter((t) => t.reached >= 15).sort((a, b) => b.reached - a.reached).slice(0, 25);
lines.push("", "## Hybrid rate by top-level domain (at least 15 reached)", "");
lines.push("| TLD | Scanned | Reached | Hybrid | Hybrid of reached |");
lines.push("|---|---|---|---|---|");
for (const t of top) {
  lines.push(`| ${t.tld} | ${t.scanned} | ${t.reached} | ${t.hybrid} | ${pct(t.hybrid, t.reached)}% |`);
}

const text = lines.join("\n") + "\n";
writeFileSync("results/breakdown.md", text);
console.log(text.slice(0, 4000));
