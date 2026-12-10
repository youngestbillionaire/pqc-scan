// Self-test for the ClientHello builder and the ServerHello parser.
// Run: bun selftest.js
// Checks: known answers, every truncation, random fuzzing, nested garbage.

import {
  buildClientHello,
  parseServerHello,
  makeServerHello,
  GROUP,
} from "./lib/tls.js";

let pass = 0;
let fail = 0;

function check(name, cond, extra = "") {
  if (cond) {
    pass += 1;
  } else {
    fail += 1;
    console.log(`FAIL ${name} ${extra}`);
  }
}

// --- 1. Known answers: a synthetic ServerHello for each group -------------
for (const [name, id] of Object.entries(GROUP)) {
  const parsed = parseServerHello(makeServerHello(id));
  check(`known_answer_${name}`, parsed.kind === "server_hello", JSON.stringify(parsed));
  check(`known_answer_group_${name}`, parsed.group === id, `${parsed.group} != ${id}`);
  check(`known_answer_name_${name}`, parsed.group_name === name, parsed.group_name);
  check(`known_answer_version_${name}`, parsed.version === 0x0304, parsed.version);
}

// --- 2. ClientHello structure --------------------------------------------
const ch = buildClientHello("example.com", { mode: "hybrid" });
check("clienthello_record_type", ch[0] === 22, ch[0]);
check("clienthello_legacy_version", ch.readUInt16BE(1) === 0x0301, ch.readUInt16BE(1));
check("clienthello_handshake_type", ch[5] === 1, ch[5]);
check("clienthello_length_matches", ch.readUInt16BE(3) === ch.length - 5, `${ch.readUInt16BE(3)} vs ${ch.length - 5}`);
check("clienthello_has_group_11ec", ch.includes(Buffer.from([0x11, 0xec])), "group missing");
check("clienthello_has_sni", ch.includes(Buffer.from("example.com", "ascii")), "sni missing");

const classic = buildClientHello("example.com", { mode: "classic" });
check("classic_has_no_hybrid_group", !classic.includes(Buffer.from([0x11, 0xec])), "leaked group");

// --- 3. Truncation at every length ---------------------------------------
const sh = makeServerHello(GROUP.X25519MLKEM768);
let truncationBad = 0;
for (let i = 0; i < sh.length; i += 1) {
  try {
    const r = parseServerHello(sh.subarray(0, i));
    if (i < sh.length && r.kind === "server_hello") truncationBad += 1;
  } catch {
    truncationBad += 1;
  }
}
check("truncation_never_throws_or_claims_success", truncationBad === 0, `${truncationBad} bad`);

// --- 4. Random fuzzing ---------------------------------------------------
let fuzzThrows = 0;
let falsePositives = 0;
for (let i = 0; i < 20000; i += 1) {
  const n = 1 + Math.floor(Math.random() * 600);
  const b = Buffer.from(Array.from({ length: n }, () => Math.floor(Math.random() * 256)));
  try {
    const r = parseServerHello(b);
    if (r.kind === "server_hello" && r.group === GROUP.X25519MLKEM768 && n < 40) falsePositives += 1;
  } catch {
    fuzzThrows += 1;
  }
}
check("fuzz_20000_never_throws", fuzzThrows === 0, `${fuzzThrows} throws`);
check("fuzz_no_false_positive", falsePositives === 0, `${falsePositives} false`);

// --- 5. Adversarial: huge declared lengths -------------------------------
const evil = Buffer.from([22, 3, 3, 0xff, 0xff, 2, 0xff, 0xff, 0xff]);
check("huge_declared_length_safe", parseServerHello(evil).kind !== "server_hello", "accepted");

// --- 6. Alert handling ----------------------------------------------------
const alert = Buffer.from([21, 3, 3, 0, 2, 2, 40]);
const ar = parseServerHello(alert);
check("alert_handshake_failure", ar.kind === "alert" && ar.alert_name === "handshake_failure", JSON.stringify(ar));

// --- 7. Two records, ServerHello second ----------------------------------
const two = Buffer.concat([Buffer.from([20, 3, 3, 0, 1, 0]), makeServerHello(GROUP.X25519)]);
check("two_records", parseServerHello(two).group === GROUP.X25519, JSON.stringify(parseServerHello(two)));

// --- 8. HelloRetryRequest detection --------------------------------------
function makeHrr(group) {
  // Not byte-exact, but exercises the random-magic branch.
  const base = makeServerHello(group);
  const magic = Buffer.from(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c",
    "hex"
  );
  magic.copy(base, 5 + 4 + 2);
  return base;
}
check("hrr_detected", parseServerHello(makeHrr(GROUP.X25519)).kind === "hello_retry_request", "not detected");

// --- 9. Empty and tiny inputs --------------------------------------------
for (const n of [0, 1, 2, 3, 4, 5]) {
  check(`safe_len_${n}`, parseServerHello(Buffer.alloc(n)).kind === "incomplete", "not incomplete");
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
