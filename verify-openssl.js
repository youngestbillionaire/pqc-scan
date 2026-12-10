// Independent cross-check of pqc-scan using OpenSSL 3.5+.
// OpenSSL 3.5 offers X25519MLKEM768 by default. Here it is forced with
// `-groups X25519MLKEM768`, so a success proves the server picks hybrid.
// Usage: bun verify-openssl.js results/small-run1.jsonl [--limit 60]

import { execFile } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";

const file = process.argv[2];
const limitArg = process.argv.indexOf("--limit");
const LIMIT = limitArg > 0 ? Number(process.argv[limitArg + 1]) : 60;

const rows = readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
const reached = rows.filter((r) => !["error", "timeout", "closed"].includes(r.status)).slice(0, LIMIT);

function opensslProbe(host) {
  return new Promise((resolve) => {
    execFile(
      "openssl",
      ["s_client", "-connect", `${host}:443`, "-tls1_3", "-groups", "X25519MLKEM768", "-brief", "-servername", host],
      { timeout: 15000, input: "" },
      (err, stdout, stderr) => {
        const text = `${stdout}\n${stderr}`;
        const m = text.match(/Negotiated TLS1\.3 group:\s*(\S+)/i);
        if (m) return resolve({ host, openssl: m[1], ok: true });
        if (/no peer certificate|alert|error|timeout/i.test(text)) {
          const line = text.split("\n").find((l) => /alert|error|timeout/i.test(l)) ?? "failed";
          return resolve({ host, openssl: "none", ok: false, note: line.trim().slice(0, 120) });
        }
        return resolve({ host, openssl: "unknown", ok: false, note: text.slice(0, 120) });
      }
    );
  });
}

const out = [];
for (const r of reached) {
  const o = await opensslProbe(r.host);
  const mine = r.status === "hybrid";
  const theirs = o.ok;
  out.push({
    host: r.host,
    scan_status: r.status,
    scan_group: r.group_name,
    openssl_group: o.openssl,
    agree: mine === theirs,
    note: o.note ?? null,
  });
  process.stderr.write(`  ${r.host}: scan=${mine ? "hybrid" : r.status} openssl=${o.openssl}\n`);
}

const agree = out.filter((x) => x.agree).length;
const summary = {
  file,
  hosts_checked: out.length,
  agree,
  disagree: out.length - agree,
  agreement_rate: out.length ? Number(((100 * agree) / out.length).toFixed(1)) : 0,
  disagreeing_hosts: out.filter((x) => !x.agree),
};
writeFileSync(file.replace(/\.jsonl$/, ".openssl.json"), JSON.stringify({ summary, rows: out }, null, 2));
console.log(JSON.stringify(summary, null, 2));
