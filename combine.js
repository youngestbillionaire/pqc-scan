// Merge several runs into one total.
// Usage: bun combine.js results/a.jsonl results/b.jsonl [--out results/combined] [--family 4]
//
// Hosts that appear in more than one run are counted once, with the best answer.
// --family 4 or 6 keeps only one address family, for runs made on a network
// that has no route for the other one.

import { readFileSync, writeFileSync } from "node:fs";
import { rollupHosts, reached, countBy } from "./lib/host.js";

const args = process.argv.slice(2);
const opt = (n, d) => {
  const i = args.indexOf(`--${n}`);
  return i >= 0 && args[i + 1] ? args[i + 1] : d;
};
const FAMILY = Number(opt("family", 0));
const OUT = opt("out", "");
// A positional argument is a run file. Skip flags and the value after each.
const files = args.filter((a, i) => !a.startsWith("--") && !(i > 0 && args[i - 1].startsWith("--")));

if (!files.length) {
  console.error("usage: bun combine.js <run.jsonl> [run.jsonl ...] [--family 4|6] [--out prefix]");
  process.exit(2);
}

const rows = [];
for (const f of files) {
  for (const line of readFileSync(f, "utf8").split("\n")) {
    if (!line) continue;
    const r = JSON.parse(line);
    if (FAMILY && r.ip_family !== FAMILY) continue;
    rows.push(r);
  }
}

const hosts = rollupHosts(rows);
const up = hosts.filter((h) => reached(h.best_status));
const hybrid = hosts.filter((h) => h.best_status === "hybrid");
const classic = hosts.filter((h) => h.best_status === "classic_only");

const pct = (n, d) => (d ? Number(((100 * n) / d).toFixed(2)) : 0);

const summary = {
  files,
  family: FAMILY || "both",
  probes: rows.length,
  unique_hosts: hosts.length,
  hosts_reached: up.length,
  reached_share: pct(up.length, hosts.length),
  hybrid_hosts: hybrid.length,
  classic_only_hosts: classic.length,
  hybrid_share_of_reached: pct(hybrid.length, up.length),
  hybrid_share_of_all: pct(hybrid.length, hosts.length),
  mixed_v4_v6_hosts: hosts.filter((h) => h.mixed_v4_v6).length,
  host_status_counts: countBy(hosts.map((h) => ({ best_status: h.best_status })), "best_status"),
};

if (OUT) writeFileSync(`${OUT}.summary.json`, JSON.stringify(summary, null, 2));
console.log(JSON.stringify(summary, null, 2));
