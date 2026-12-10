// Rescue pass: re-probe the hosts a run failed on, twice, and report flips.
// Usage: bun retry.js results/large-run2.jsonl [--concurrency 8] [--attempts 2]

import { readFileSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { buildClientHello, parseServerHello } from "./lib/tls.js";
import { dedupeHosts } from "./lib/host.js";

const file = process.argv[2];
const opt = (n, d) => {
  const i = process.argv.indexOf(`--${n}`);
  return i > 0 && process.argv[i + 1] ? process.argv[i + 1] : d;
};
const CONC = Number(opt("concurrency", 8));
const ATTEMPTS = Number(opt("attempts", 2));
const TIMEOUT = Number(opt("timeout", 8000));

const SAMPLE = Number(opt("sample", 0));

const rows = readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
// One entry per host. A host with both A and AAAA has two rows, and both may
// have failed, so collapse first and keep the best failure for each name.
const FAILED = ["error", "timeout", "closed", "refused", "alert", "dns_error"];
let failed = dedupeHosts(rows).filter((r) => FAILED.includes(r.status));
if (SAMPLE > 0 && failed.length > SAMPLE) {
  // Deterministic sample: every nth failure, so the run can be repeated.
  const step = failed.length / SAMPLE;
  failed = Array.from({ length: SAMPLE }, (_, k) => failed[Math.floor(k * step)]);
}

function probe(host) {
  return new Promise((resolve) => {
    let done = false;
    let buf = Buffer.alloc(0);
    const started = Date.now();
    const s = connect({ host, port: 443 });
    const finish = (o) => {
      if (done) return;
      done = true;
      s.destroy();
      resolve({ host, ms: Date.now() - started, ...o });
    };
    const t = setTimeout(() => finish({ status: "timeout" }), TIMEOUT);
    s.on("connect", () => s.write(buildClientHello(host)));
    s.on("data", (c) => {
      buf = Buffer.concat([buf, c]);
      const p = parseServerHello(buf);
      if (p.kind === "incomplete") return;
      clearTimeout(t);
      if (p.kind === "server_hello") {
        finish({
          status: p.group === 0x11ec ? "hybrid" : p.group === 0x0768 ? "mlkem_only" : "classic_only",
          group_name: p.group_name,
          tls_version: p.version === 0x0304 ? "TLS1.3" : null,
        });
      } else if (p.kind === "alert") {
        finish({ status: p.alert === 40 ? "refused" : "alert", alert: p.alert_name });
      } else {
        finish({ status: p.kind });
      }
    });
    s.on("error", (e) => {
      clearTimeout(t);
      finish({ status: "error", error: e.code });
    });
    s.on("close", () => {
      clearTimeout(t);
      finish({ status: "closed" });
    });
  });
}

let i = 0;
const out = [];
async function worker() {
  while (true) {
    const k = i++;
    if (k >= failed.length) return;
    const host = failed[k].host;
    let last = null;
    for (let a = 0; a < ATTEMPTS; a += 1) {
      last = await probe(host);
      if (["hybrid", "classic_only", "mlkem_only"].includes(last.status)) break;
    }
    out.push({ host, before: failed[k].status, after: last.status, group: last.group_name ?? null, ms: last.ms });
    if (out.length % 100 === 0) process.stderr.write(`  rescued ${out.length}/${failed.length}\n`);
  }
}

await Promise.all(Array.from({ length: Math.min(CONC, Math.max(1, failed.length)) }, worker));

const fixed = out.filter((r) => ["hybrid", "classic_only", "mlkem_only"].includes(r.after));
const stillBad = out.filter((r) => !["hybrid", "classic_only", "mlkem_only"].includes(r.after));
const summary = {
  source: file,
  failed_hosts: failed.length,
  attempts_each: ATTEMPTS,
  recovered: fixed.length,
  recovered_hybrid: fixed.filter((r) => r.after === "hybrid").length,
  still_failing: stillBad.length,
  recovery_rate: failed.length ? Number(((100 * fixed.length) / failed.length).toFixed(1)) : 0,
  flips_of_concern: out.filter((r) => r.before === "hybrid" && r.after !== "hybrid"),
};

writeFileSync(file.replace(/\.jsonl$/, ".retry.json"), JSON.stringify({ summary, rows: out }, null, 2));
console.log(JSON.stringify(summary, null, 2));
