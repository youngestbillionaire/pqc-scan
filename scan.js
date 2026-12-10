// Scan a host list for X25519MLKEM768 support, on IPv4 and IPv6.
// Usage: bun scan.js --list lists/small.txt --out results/small [--concurrency 12] [--dns-rate 20]
//        [--dns-timeout 8000] [--family 0|4|6]
//
// --family 4 runs only IPv4. Use it when the local network has no IPv6 route:
// otherwise every IPv6 probe fails with ECONNREFUSED and the run looks bad.
//
// One row per (host, address). A host with both A and AAAA gives two rows.
// A name that does not resolve gives one row with status dns_error.
// This file does handshakes only. Certificate inspection lives in certscan.js.

import { connect } from "node:net";
import { resolve4, resolve6 } from "node:dns";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { buildClientHello, parseServerHello } from "./lib/tls.js";
import { rollupHosts, reached, answered, countBy } from "./lib/host.js";

const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};

const LIST = opt("list");
const OUT = opt("out", "results/run");
const CONC = Number(opt("concurrency", 12));
const TIMEOUT = Number(opt("timeout", 6000));
const LIMIT = Number(opt("limit", 0));
const MODE = opt("mode", "hybrid");
const DNS_RATE = Number(opt("dns-rate", 20)); // new lookups started per second
const DNS_PARALLEL = Number(opt("dns-parallel", 8)); // lookups in flight; starts stay spaced
const DNS_TIMEOUT = Number(opt("dns-timeout", 8000)); // a lookup that hangs must not stall a worker
const FAMILY = Number(opt("family", 0)); // 0 = both stacks, 4 or 6 = one stack only

if (!LIST) {
  console.error("need --list <file>");
  process.exit(2);
}
if (CONC > 16) {
  console.error(`concurrency ${CONC} is above the safe limit of 16. Refusing.`);
  process.exit(2);
}

// --- DNS: cache, rate limit, both families --------------------------------
// A burst of lookups makes the local resolver throttle, and then every host
// looks dead. Resolve slowly, once, and connect to the address.
//
// One queue and one scheduler. Starts are spaced by 1000/DNS_RATE ms, so the
// opening burst cannot happen. Up to DNS_PARALLEL lookups are in flight at
// once, because one slow lookup must not hold up every other worker.
const dnsCache = new Map();
const dnsQueue = [];
let dnsInFlight = 0;
let dnsLoopRunning = false;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function oneQuery(fn, host) {
  return new Promise((resolve) => {
    try {
      fn(host, (err, addresses) => {
        if (err || !addresses || !addresses.length) return resolve(null);
        resolve(addresses[0]);
      });
    } catch {
      resolve(null);
    }
  });
}

// One lookup. The guard starts here, when the lookup starts, not when queued.
function startLookup(job) {
  let settled = false;
  let guard = null;
  const done = (v) => {
    if (settled) return;
    settled = true;
    if (guard) clearTimeout(guard);
    dnsInFlight -= 1;
    job.resolve(v);
  };

  // The local resolver sometimes never calls back. Without this guard one
  // stuck lookup holds a worker forever, and the whole run stops.
  guard = setTimeout(() => done({ error: "DNS_TIMEOUT" }), DNS_TIMEOUT);

  Promise.all([oneQuery(resolve4, job.host), oneQuery(resolve6, job.host)])
    .then(([v4, v6]) => {
      const found = [];
      if (v4) found.push({ address: v4, family: 4 });
      if (v6) found.push({ address: v6, family: 6 });
      done(found.length ? found : { error: "ENOTFOUND" });
    })
    .catch(() => done({ error: "ENOTFOUND" }));
}

// Space the starts. Do not wait for a lookup to finish before starting the next.
async function dnsLoop() {
  if (dnsLoopRunning) return;
  dnsLoopRunning = true;
  while (dnsQueue.length) {
    while (dnsInFlight >= DNS_PARALLEL) await sleep(10);
    const job = dnsQueue.shift();
    if (!job) break;
    dnsInFlight += 1;
    startLookup(job);
    await sleep(1000 / DNS_RATE);
  }
  dnsLoopRunning = false;
}

function resolveHost(host) {
  if (dnsCache.has(host)) return dnsCache.get(host);
  const p = new Promise((resolve) => {
    dnsQueue.push({ host, resolve });
    dnsLoop();
  });
  dnsCache.set(host, p);
  return p;
}

const hosts = readFileSync(LIST, "utf8")
  .split("\n")
  .map((l) => l.trim())
  .filter(Boolean)
  .filter((l) => !l.startsWith("#"))
  .map((l) => l.split(",").pop().trim().toLowerCase())
  .filter((h) => /^[a-z0-9.*_-]+\.[a-z0-9._-]+$/.test(h));

const todo = LIMIT > 0 ? hosts.slice(0, LIMIT) : hosts;

// --- One probe against one address ---------------------------------------
function probeAddress(host, address, family, { mode = MODE, port = 443 } = {}) {
  return new Promise((resolve) => {
    const started = Date.now();
    const result = {
      host,
      port,
      mode,
      status: "error",
      group: null,
      group_name: null,
      tls_version: null,
      cipher: null,
      alert: null,
      error: null,
      ms: 0,
      hello_retry: false,
      ip: address,
      ip_family: family,
    };

    let done = false;
    let buf = Buffer.alloc(0);
    let sock;

    const finish = (patch) => {
      if (done) return;
      done = true;
      Object.assign(result, patch ?? {});
      result.ms = Date.now() - started;
      try {
        sock?.destroy();
      } catch {}
      resolve(result);
    };

    const timer = setTimeout(
      () => finish({ status: "timeout", error: "timeout" }),
      TIMEOUT
    );

    try {
      sock = connect({ host: address, port, family });
    } catch (e) {
      clearTimeout(timer);
      return finish({ status: "error", error: String(e?.code ?? e) });
    }

    sock.setNoDelay(true);
    sock.on("connect", () => {
      result.ip = sock.remoteAddress ?? address;
      sock.write(buildClientHello(host, { mode }));
    });
    sock.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const parsed = parseServerHello(buf);
      if (parsed.kind === "incomplete") return;
      clearTimeout(timer);
      if (parsed.kind === "alert") {
        return finish({
          status: parsed.alert === 40 ? "refused" : "alert",
          alert: parsed.alert_name,
          error: parsed.alert_name,
        });
      }
      if (parsed.kind === "hello_retry_request") {
        return finish({
          status: "hello_retry",
          hello_retry: true,
          group: parsed.group,
          group_name: parsed.group_name,
        });
      }
      if (parsed.kind !== "server_hello") {
        return finish({ status: "unexpected", error: parsed.kind });
      }
      const v = parsed.version === 0x0304 ? "TLS1.3" : parsed.version ? `0x${parsed.version.toString(16)}` : "none";
      return finish({
        status:
          parsed.group === 0x11ec
            ? "hybrid"
            : parsed.group === 0x6399
              ? "hybrid_draft"
              : parsed.group === 0x0768
                ? "mlkem_only"
                : "classic_only",
        group: parsed.group,
        group_name: parsed.group_name,
        tls_version: v,
        cipher: parsed.cipher ? `0x${parsed.cipher.toString(16)}` : null,
        hello_retry: parsed.hello_retry ?? false,
      });
    });
    sock.on("error", (e) => {
      clearTimeout(timer);
      finish({ status: "error", error: String(e?.code ?? e?.message ?? e) });
    });
    sock.on("close", () => {
      clearTimeout(timer);
      finish({ status: "closed", error: "closed_before_server_hello" });
    });
  });
}

// --- One host: resolve, then probe every address -------------------------
async function probeHost(host, { mode = MODE, port = 443 } = {}) {
  const dns = await resolveHost(host);
  if (dns.error) {
    return [
      {
        host,
        port,
        mode,
        status: "dns_error",
        group: null,
        group_name: null,
        tls_version: null,
        cipher: null,
        alert: null,
        error: dns.error,
        ms: 0,
        hello_retry: false,
        ip: null,
        ip_family: null,
      },
    ];
  }
  const addrs = FAMILY ? dns.filter((d) => d.family === FAMILY) : dns;
  if (!addrs.length) {
    return [
      {
        host,
        port,
        mode,
        status: "dns_error",
        group: null,
        group_name: null,
        tls_version: null,
        cipher: null,
        alert: null,
        error: FAMILY === 4 ? "NO_A" : "NO_AAAA",
        ms: 0,
        hello_retry: false,
        ip: null,
        ip_family: null,
      },
    ];
  }
  const rows = [];
  for (const d of addrs) rows.push(await probeAddress(host, d.address, d.family, { mode, port }));
  return rows;
}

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

const startedAt = new Date().toISOString();
const t0 = Date.now();
let done = 0;

const perHost = await pool(todo, CONC, async (h) => {
  const rows = await probeHost(h);
  done += 1;
  if (done % 100 === 0) process.stderr.write(`  ${done}/${todo.length}\n`);
  return rows;
});

const rows = perHost.flat();
const elapsed = (Date.now() - t0) / 1000;

// --- Per-host rollup ------------------------------------------------------
// A host counts as hybrid if any address answered hybrid. If one address
// answers hybrid and another answers classic, the host is listed as mixed.
const hostRows = rollupHosts(rows).map((h) => ({
  host: h.host,
  addresses: h.addresses,
  best_status: h.best_status,
  mixed_v4_v6: h.mixed_v4_v6,
  families: h.families,
}));

const count = countBy;

const reachedHosts = hostRows.filter((h) => reached(h.best_status));
// A ServerHello came back and named a group. This is the honest denominator
// for a hybrid share, because reached also counts alerts and refusals.
const serverHelloHosts = hostRows.filter((h) => answered(h.best_status));
const hybridHosts = hostRows.filter((h) => h.best_status === "hybrid");
const classicHosts = hostRows.filter((h) => h.best_status === "classic_only");

const pct = (n, d) => (d ? Number(((100 * n) / d).toFixed(2)) : 0);

const summary = {
  started_at: startedAt,
  finished_at: new Date().toISOString(),
  list: LIST,
  mode: MODE,
  hosts_in_list: todo.length,
  unique_hosts: hostRows.length,
  probes: rows.length,
  hosts_reached: reachedHosts.length,
  reached_share: pct(reachedHosts.length, hostRows.length),
  server_hello_hosts: serverHelloHosts.length,
  hybrid_hosts: hybridHosts.length,
  classic_only_hosts: classicHosts.length,
  hybrid_share_of_reached: pct(hybridHosts.length, reachedHosts.length),
  hybrid_share_of_server_hello: pct(hybridHosts.length, serverHelloHosts.length),
  hybrid_share_of_all: pct(hybridHosts.length, hostRows.length),
  mixed_v4_v6_hosts: hostRows.filter((h) => h.mixed_v4_v6).length,
  elapsed_seconds: Number(elapsed.toFixed(1)),
  hosts_per_second: Number((hostRows.length / elapsed).toFixed(1)),
  status_counts: count(rows, "status"),
  host_status_counts: count(hostRows, "best_status"),
  group_counts: count(rows, "group_name"),
  tls_version_counts: count(rows, "tls_version"),
  probes_v4: rows.filter((r) => r.ip_family === 4).length,
  probes_v6: rows.filter((r) => r.ip_family === 6).length,
  hybrid_v4: rows.filter((r) => r.ip_family === 4 && r.status === "hybrid").length,
  hybrid_v6: rows.filter((r) => r.ip_family === 6 && r.status === "hybrid").length,
};

// --- Write --------------------------------------------------------------
const parent = dirname(OUT);
if (parent && parent !== ".") mkdirSync(parent, { recursive: true });

writeFileSync(`${OUT}.jsonl`, rows.map((r) => JSON.stringify(r)).join("\n") + "\n");
writeFileSync(`${OUT}.hosts.jsonl`, hostRows.map((r) => JSON.stringify(r)).join("\n") + "\n");
writeFileSync(`${OUT}.summary.json`, JSON.stringify(summary, null, 2));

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
writeFileSync(`${OUT}.csv`, csv + "\n");

console.log(JSON.stringify(summary, null, 2));
