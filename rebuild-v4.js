// Rebuild a stored run summary, hosts file and CSV from one address family only.
// Usage: bun rebuild-v4.js results/majestic-run2 [--family 4|6]
//
// Use this when a run mixed a good stack with a broken one. The probes file
// keeps every row; this tool keeps only the rows of one family and rewrites
// <prefix>.hosts.jsonl, <prefix>.summary.json and <prefix>.csv in the shape
// scan.js writes. Run timing and list metadata come from the old summary.

import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { rollupHosts, reached, countBy } from "./lib/host.js";

const args = process.argv.slice(2);
const opt = (n, d) => {
  const i = args.indexOf(`--${n}`);
  return i >= 0 && args[i + 1] ? args[i + 1] : d;
};

const PREFIX = args.find((a, i) => !a.startsWith("--") && !(i > 0 && args[i - 1].startsWith("--")));
const FAMILY = Number(opt("family", 4));
const ROWS = opt("rows", `${PREFIX}.v4.jsonl`);

if (!PREFIX) {
  console.error("usage: bun rebuild-v4.js <run prefix> [--family 4|6] [--rows file.jsonl]");
  process.exit(2);
}
if (!existsSync(ROWS)) {
  console.error(`no probe file at ${ROWS}`);
  process.exit(2);
}

const old = existsSync(`${PREFIX}.summary.json`)
  ? JSON.parse(readFileSync(`${PREFIX}.summary.json`, "utf8"))
  : {};

const rows = readFileSync(ROWS, "utf8")
  .split("\n")
  .filter(Boolean)
  .map((l) => JSON.parse(l))
  .filter((r) => r.ip_family === FAMILY);

if (!rows.length) {
  console.error(`no rows with ip_family ${FAMILY} in ${ROWS}`);
  process.exit(2);
}

const hostRows = rollupHosts(rows).map((h) => ({
  host: h.host,
  addresses: h.addresses,
  best_status: h.best_status,
  mixed_v4_v6: h.mixed_v4_v6,
  families: h.families,
}));

const reachedHosts = hostRows.filter((h) => reached(h.best_status));
const hybridHosts = hostRows.filter((h) => h.best_status === "hybrid");
const classicHosts = hostRows.filter((h) => h.best_status === "classic_only");

const pct = (n, d) => (d ? Number(((100 * n) / d).toFixed(2)) : 0);

const summary = {
  started_at: old.started_at ?? null,
  finished_at: old.finished_at ?? null,
  list: old.list ?? null,
  mode: old.mode ?? "hybrid",
  hosts_in_list: old.hosts_in_list ?? hostRows.length,
  unique_hosts: hostRows.length,
  probes: rows.length,
  hosts_reached: reachedHosts.length,
  reached_share: pct(reachedHosts.length, hostRows.length),
  hybrid_hosts: hybridHosts.length,
  classic_only_hosts: classicHosts.length,
  hybrid_share_of_reached: pct(hybridHosts.length, reachedHosts.length),
  hybrid_share_of_all: pct(hybridHosts.length, hostRows.length),
  mixed_v4_v6_hosts: hostRows.filter((h) => h.mixed_v4_v6).length,
  elapsed_seconds: old.elapsed_seconds ?? null,
  hosts_per_second: old.hosts_per_second ?? null,
  status_counts: countBy(rows, "status"),
  host_status_counts: countBy(hostRows.map((h) => ({ best_status: h.best_status })), "best_status"),
  group_counts: countBy(rows, "group_name"),
  tls_version_counts: countBy(rows, "tls_version"),
  address_family: FAMILY,
  probes_v4: rows.filter((r) => r.ip_family === 4).length,
  probes_v6: rows.filter((r) => r.ip_family === 6).length,
  hybrid_v4: rows.filter((r) => r.ip_family === 4 && r.status === "hybrid").length,
  hybrid_v6: rows.filter((r) => r.ip_family === 6 && r.status === "hybrid").length,
};

// CSV in the same columns scan.js writes, so the file matches the summary.
const cols = ["host", "ip", "ip_family", "status", "group_name", "tls_version", "cipher", "ms", "alert", "error"];
const csv = [
  cols.join(","),
  ...rows.map((r) =>
    cols
      .map((c) => {
        const v = r[c] ?? "";
        return /[",\n]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : v;
      })
      .join(",")
  ),
].join("\n");

writeFileSync(`${PREFIX}.hosts.jsonl`, hostRows.map((r) => JSON.stringify(r)).join("\n") + "\n");
writeFileSync(`${PREFIX}.summary.json`, JSON.stringify(summary, null, 2));
writeFileSync(`${PREFIX}.csv`, csv + "\n");
console.log(JSON.stringify(summary, null, 2));
