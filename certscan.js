// Certificate signature pass, separate from the handshake scan.
// Usage: bun certscan.js --list lists/small.txt --out results/cert-small [--concurrency 8]
//
// Writes <out>.cert.jsonl (one row per host) and <out>.cert.summary.json.
// It never touches a scan result file.

import { readFileSync, writeFileSync } from "node:fs";
import { readCertSignature, isPqSignature } from "./lib/cert.js";

const args = process.argv.slice(2);
const opt = (n, d) => {
  const i = args.indexOf(`--${n}`);
  return i >= 0 && args[i + 1] ? args[i + 1] : d;
};

const LIST = opt("list");
const OUT = opt("out", "results/cert-run");
const CONC = Math.min(Number(opt("concurrency", 8)), 16);
const LIMIT = Number(opt("limit", 0));
const FAMILY = Number(opt("family", 0)); // 0 = let the system choose, 4 = IPv4 only

if (!LIST) {
  console.error("need --list <file>");
  process.exit(2);
}

const hosts = readFileSync(LIST, "utf8")
  .split("\n")
  .map((l) => l.trim())
  .filter(Boolean)
  .filter((l) => !l.startsWith("#"))
  .map((l) => l.split(",").pop().trim().toLowerCase())
  .filter((h) => /^[a-z0-9.*_-]+\.[a-z0-9._-]+$/.test(h));

const todo = LIMIT > 0 ? hosts.slice(0, LIMIT) : hosts;

let i = 0;
let done = 0;
const rows = [];
async function worker() {
  while (true) {
    const k = i++;
    if (k >= todo.length) return;
    const r = await readCertSignature(todo[k], 443, FAMILY);
    rows[k] = { ...r, pq_sig: isPqSignature(r.sig_name) };
    done += 1;
    if (done % 100 === 0) process.stderr.write(`  ${done}/${todo.length}\n`);
  }
}

await Promise.all(Array.from({ length: Math.min(CONC, todo.length) }, worker));

const clean = rows.filter(Boolean);
const algorithms = {};
for (const r of clean) {
  const k = r.sig_name ?? r.status;
  algorithms[k] = (algorithms[k] ?? 0) + 1;
}

const summary = {
  list: LIST,
  address_family: FAMILY || "both",
  hosts: clean.length,
  ok: clean.filter((r) => r.status === "ok").length,
  pq_signature: clean.filter((r) => r.pq_sig).length,
  algorithms: Object.fromEntries(Object.entries(algorithms).sort((a, b) => b[1] - a[1])),
  key_types: [...new Set(clean.map((r) => r.key_type))].filter(Boolean),
  finished_at: new Date().toISOString(),
};

writeFileSync(`${OUT}.cert.jsonl`, clean.map((r) => JSON.stringify(r)).join("\n") + "\n");
writeFileSync(`${OUT}.cert.summary.json`, JSON.stringify(summary, null, 2));
console.log(JSON.stringify(summary, null, 2));
