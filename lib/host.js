// Shared host grouping and status order.
// A run file has one row per (host, address). A host with both A and AAAA has
// two rows. Every report collapses to one row per host, and keeps the best
// answer, so a host is never counted twice.

// Best first. A host takes the rank of its best address.
export const RANK = [
  "hybrid",
  "hybrid_draft",
  "mlkem_only",
  "classic_only",
  "hello_retry",
  "alert",
  "refused",
  "closed",
  "timeout",
  "error",
  "unexpected",
  "dns_error",
];

// Statuses where the server completed a handshake and named a group.
export const ANSWERED = ["hybrid", "hybrid_draft", "mlkem_only", "classic_only"];

export function rankOf(status) {
  const i = RANK.indexOf(status);
  return i < 0 ? RANK.length : i;
}

// The server completed a handshake and named a group.
export const answered = (status) => ANSWERED.includes(status);

// The server sent something back. A refusal or an alert counts as reached,
// because the host is alive and its TLS stack answered.
const NOT_REACHED = ["error", "timeout", "closed", "dns_error"];
export const reached = (status) => !NOT_REACHED.includes(status);

export const isHybrid = (status) =>
  status === "hybrid" || status === "hybrid_draft" || status === "mlkem_only";

// The row with the best status wins. Ties keep the first one seen.
export function pickBest(list) {
  let best = list[0];
  for (const r of list) if (rankOf(r.status) < rankOf(best.status)) best = r;
  return best;
}

// Map of host name to all its rows, in file order.
export function groupByHost(rows) {
  const m = new Map();
  for (const r of rows) {
    const cur = m.get(r.host);
    if (cur) cur.push(r);
    else m.set(r.host, [r]);
  }
  return m;
}

// One entry per host with the rollup a report needs.
// `ip_family` (scan.js) and `family` (ipv6.js) are both read.
export function rollupHosts(rows) {
  const out = [];
  for (const [host, list] of groupByHost(rows)) {
    const best = pickBest(list);
    const statuses = list.map((r) => r.status);
    const families = [
      ...new Set(list.map((r) => r.ip_family ?? r.family).filter((f) => f !== null && f !== undefined)),
    ].sort();
    out.push({
      host,
      rows: list,
      best,
      best_status: best.status,
      addresses: list.length,
      families,
      // Hybrid on one stack and classic or dead on the other.
      mixed_v4_v6:
        statuses.includes("hybrid") &&
        (statuses.includes("classic_only") || statuses.includes("timeout") || statuses.includes("error")),
    });
  }
  return out;
}

// One row per host: the best one. For tools that only need the answer.
export function dedupeHosts(rows) {
  return rollupHosts(rows).map((h) => h.best);
}

// Count rows by one field, largest first.
export function countBy(arr, key) {
  const m = {};
  for (const r of arr) {
    const k = r[key] ?? "none";
    m[k] = (m[k] ?? 0) + 1;
  }
  return Object.fromEntries(Object.entries(m).sort((a, b) => b[1] - a[1]));
}
