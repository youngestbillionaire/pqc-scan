// IPv4 vs IPv6 disagreement report.
// Resolves A and AAAA separately, probes each address with a TLS 1.3 ClientHello
// (hybrid), and reports hosts where v4 and v6 disagree on PQC support.
// Writes results/<out>.v6.jsonl (one row per address) and results/<out>.v6.summary.json.
//
// Usage: bun ipv6.js --list lists/small.txt --out results/v6-small [--concurrency 8]

import { lookup } from "node:dns";
import { connect } from "node:net";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { buildClientHello, parseServerHello } from "./lib/tls.js";
import { rollupHosts, isHybrid, countBy } from "./lib/host.js";

const args = process.argv.slice(2);
const opt = (n, d) => {
  const i = args.indexOf(`--${n}`);
  return i >= 0 && args[i + 1] ? args[i + 1] : d;
};

const LIST = opt("list");
const OUT = opt("out", "results/v6-run");
const CONC = Math.min(Number(opt("concurrency", 8)), 16);
const TIMEOUT = Number(opt("timeout", 6000));
const LIMIT = Number(opt("limit", 0));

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

// DNS lookup for both families. The local resolver sometimes never calls back,
// and one stuck lookup then holds a worker for the rest of the run. Each lookup
// gets a guard, the same way scan.js does it.
const DNS_TIMEOUT = 8000;
const dnsCache = new Map();
function resolveHost(host) {
  if (dnsCache.has(host)) return dnsCache.get(host);
  const p = new Promise((resolve) => {
    const results = { 4: null, 6: null };
    let done = 0;
    const finish = () => {
      done++;
      if (done === 2) resolve(results);
    };
    const guarded = (family) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        finish();
      }, DNS_TIMEOUT);
      lookup(host, { all: true, family }, (err, addrs) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (!err && addrs?.length) results[family] = addrs[0].address;
        finish();
      });
    };
    guarded(4);
    guarded(6);
  });
  dnsCache.set(host, p);
  return p;
}

// Probe one address
function probeAddress(host, address, family) {
  return new Promise((resolve) => {
    const started = Date.now();
    let done = false;
    let sock;
    let buf = Buffer.alloc(0);
    const result = {
      host, address, family, status: "error", group_name: null,
      tls_version: null, ms: 0, error: null,
    };
    const finish = (patch) => {
      if (done) return;
      done = true;
      Object.assign(result, patch);
      result.ms = Date.now() - started;
      try { sock?.destroy(); } catch {}
      resolve(result);
    };
    const timer = setTimeout(() => finish({ status: "timeout", error: "timeout" }), TIMEOUT);
    try {
      sock = connect({ host: address, port: 443, family });
    } catch (e) {
      clearTimeout(timer);
      return finish({ status: "error", error: String(e?.code ?? e) });
    }
    sock.setNoDelay(true);
    sock.on("connect", () => { sock.write(buildClientHello(host, { mode: "hybrid" })); });
    sock.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const parsed = parseServerHello(buf);
      if (parsed.kind === "incomplete") return;
      clearTimeout(timer);
      if (parsed.kind === "alert") {
        return finish({ status: "alert", error: parsed.alert_name });
      }
      if (parsed.kind === "hello_retry_request") {
        return finish({ status: "hello_retry", group_name: parsed.group_name });
      }
      if (parsed.kind !== "server_hello") {
        return finish({ status: "unexpected", error: parsed.kind });
      }
      const v = parsed.version === 0x0304 ? "TLS1.3" : parsed.version ? `0x${parsed.version.toString(16)}` : "none";
      return finish({
        status: parsed.group === 0x11ec ? "hybrid"
              : parsed.group === 0x6399 ? "hybrid_draft"
              : parsed.group === 0x0768 ? "mlkem_only"
              : "classic_only",
        group_name: parsed.group_name,
        tls_version: v,
      });
    });
    sock.on("error", (e) => { clearTimeout(timer); finish({ status: "error", error: String(e?.code ?? e?.message ?? e) }); });
    sock.on("close", () => { clearTimeout(timer); finish({ status: "closed", error: "closed_before_server_hello" }); });
  });
}

// One host: resolve, probe all addresses
async function probeHost(host) {
  const dns = await resolveHost(host);
  const rows = [];
  if (dns[4]) rows.push(await probeAddress(host, dns[4], 4));
  if (dns[6]) rows.push(await probeAddress(host, dns[6], 6));
  if (!rows.length) {
    rows.push({ host, address: null, family: null, status: "dns_error", group_name: null, tls_version: null, ms: 0, error: "ENOTFOUND" });
  }
  return rows;
}

// Pool
async function pool(items, n, fn) {
  const out = new Array(items.length);
  let i = 0;
  const workers = Array.from({ length: Math.min(n, items.length) }, async () => {
    while (true) {
      const k = i++;
      if (k >= items.length) return;
      out[k] = await fn(items[k], k);
    }
  });
  await Promise.all(workers);
  return out;
}

const t0 = Date.now();
let done = 0;
const perHost = await pool(todo, CONC, async (h) => {
  const rows = await probeHost(h);
  done++;
  if (done % 100 === 0) process.stderr.write(`  ${done}/${todo.length}\n`);
  return rows;
});

const rows = perHost.flat();
const elapsed = (Date.now() - t0) / 1000;

// Per-host rollup, shared with scan.js and the other reports.
const hostRollup = rollupHosts(rows);
let hostsAAAA = 0;
let hostsBoth = 0;
const disagree = [];
for (const h of hostRollup) {
  const v4Row = h.rows.find((r) => (r.ip_family ?? r.family) === 4);
  const v6Row = h.rows.find((r) => (r.ip_family ?? r.family) === 6);
  if (v6Row) hostsAAAA++;
  if (v4Row && v6Row) hostsBoth++;
  if (v4Row && v6Row) {
    if (isHybrid(v4Row.status) !== isHybrid(v6Row.status)) {
      disagree.push({
        host: h.host,
        v4_status: v4Row.status,
        v6_status: v6Row.status,
        v4_group: v4Row.group_name,
        v6_group: v6Row.group_name,
      });
    }
  }
}
const hostsScanned = hostRollup.length;
const statusCounts = countBy(rows, "status");

const summary = {
  list: LIST,
  hosts_scanned: hostsScanned,
  hosts_with_aaaa: hostsAAAA,
  hosts_with_both: hostsBoth,
  disagreements: disagree.length,
  disagreeing_hosts: disagree.map((d) => d.host),
  status_counts: statusCounts,
  probes_v4: rows.filter((r) => r.family === 4).length,
  probes_v6: rows.filter((r) => r.family === 6).length,
  hybrid_v4: rows.filter((r) => r.family === 4 && isHybrid(r.status)).length,
  hybrid_v6: rows.filter((r) => r.family === 6 && isHybrid(r.status)).length,
  elapsed_seconds: Number(elapsed.toFixed(1)),
  finished_at: new Date().toISOString(),
};

// Write outputs
const parent = dirname(OUT);
if (parent && parent !== ".") mkdirSync(parent, { recursive: true });

writeFileSync(`${OUT}.v6.jsonl`, rows.map((r) => JSON.stringify(r)).join("\n") + "\n");
writeFileSync(`${OUT}.v6.summary.json`, JSON.stringify(summary, null, 2));
console.log(JSON.stringify(summary, null, 2));
