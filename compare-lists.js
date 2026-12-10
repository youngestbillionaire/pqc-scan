// Compare two runs on the hosts they share.
// Usage: bun compare-lists.js results/large-run2.jsonl results/tranco-run1.jsonl

import { readFileSync } from "node:fs";
import { dedupeHosts, answered } from "./lib/host.js";

const [, , aFile, bFile] = process.argv;
// One row per host: a host with both A and AAAA has two rows. Keep the best.
const load = (f) =>
  dedupeHosts(readFileSync(f, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)));

const a = new Map(load(aFile).map((r) => [r.host, r]));
const b = new Map(load(bFile).map((r) => [r.host, r]));
const shared = [...a.keys()].filter((h) => b.has(h));

let bothAnswered = 0;
let same = 0;
let hybridA = 0;
let hybridB = 0;
const flips = [];

for (const h of shared) {
  const x = a.get(h);
  const y = b.get(h);
  if (!answered(x.status) || !answered(y.status)) continue;
  bothAnswered += 1;
  const hx = x.status === "hybrid";
  const hy = y.status === "hybrid";
  if (hx) hybridA += 1;
  if (hy) hybridB += 1;
  if (hx === hy) same += 1;
  else flips.push(`${h}: ${x.status} -> ${y.status}`);
}

const pct = (n, d) => (d ? ((100 * n) / d).toFixed(1) + "%" : "n/a");

console.log(
  JSON.stringify(
    {
      file_a: aFile,
      file_b: bFile,
      shared_hosts: shared.length,
      both_answered: bothAnswered,
      same_answer: same,
      agreement_rate: pct(same, bothAnswered),
      hybrid_in_a: hybridA,
      hybrid_in_b: hybridB,
      hybrid_rate_a: pct(hybridA, bothAnswered),
      hybrid_rate_b: pct(hybridB, bothAnswered),
      flips: flips.slice(0, 40),
      flip_count: flips.length,
    },
    null,
    2
  )
);
