// TLS 1.3 ClientHello builder and ServerHello parser.
// No TLS library is used. The bytes are written and read by hand, so the
// result comes from the wire, not from a library that may hide the choice.

import { generateKeyPairSync } from "node:crypto";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

export { ml_kem768 };

export const GROUP = {
  X25519MLKEM768: 0x11ec,
  X25519KYBER768DRAFT00: 0x6399,
  MLKEM768: 0x0768,
  X25519: 0x001d,
  SECP256R1: 0x0017,
};

export const GROUP_NAME = Object.fromEntries(
  Object.entries(GROUP).map(([k, v]) => [v, k])
);

const HRR_RANDOM = Buffer.from(
  "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c",
  "hex"
);

const u16 = (n) => {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n >>> 0);
  return b;
};
const u24 = (n) => Buffer.from([(n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const vec8 = (buf) => Buffer.concat([Buffer.from([buf.length & 255]), buf]);
const vec16 = (buf) => Buffer.concat([u16(buf.length), buf]);
const ext = (type, body) => Buffer.concat([u16(type), vec16(body)]);

// A real X25519 public key, so strict servers do not reject the share.
function x25519PublicKey() {
  const { publicKey } = generateKeyPairSync("x25519");
  const der = publicKey.export({ type: "spki", format: "der" });
  return Buffer.from(der.subarray(der.length - 32));
}

// A real ML-KEM-768 encapsulation key, so the hybrid share is well formed.
export function hybridKeyShare() {
  const { publicKey } = ml_kem768.keygen();
  return Buffer.concat([Buffer.from(publicKey), x25519PublicKey()]); // 1184 + 32
}

export function mlkemKeyShare() {
  const { publicKey } = ml_kem768.keygen();
  return Buffer.from(publicKey); // 1184
}

/**
 * Build a TLS 1.3 ClientHello.
 * mode:
 *   "hybrid"  - offer X25519MLKEM768 first, then x25519 (default)
 *   "classic" - offer only x25519 (control probe)
 *   "mlkem"   - offer bare MLKEM768 first, then x25519
 */
export function buildClientHello(host, { mode = "hybrid" } = {}) {
  const groups = [];
  const shares = [];

  if (mode === "hybrid") {
    groups.push(GROUP.X25519MLKEM768, GROUP.X25519);
    shares.push([GROUP.X25519MLKEM768, hybridKeyShare()]);
    shares.push([GROUP.X25519, x25519PublicKey()]);
  } else if (mode === "mlkem") {
    groups.push(GROUP.MLKEM768, GROUP.X25519);
    shares.push([GROUP.MLKEM768, mlkemKeyShare()]);
    shares.push([GROUP.X25519, x25519PublicKey()]);
  } else {
    groups.push(GROUP.X25519);
    shares.push([GROUP.X25519, x25519PublicKey()]);
  }

  const sni = Buffer.concat([
    u16(host.length + 3),
    Buffer.from([0]),
    u16(host.length),
    Buffer.from(host, "ascii"),
  ]);

  const supportedGroups = Buffer.concat(groups.map(u16));

  // ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256,
  // ecdsa_secp384r1_sha384, rsa_pss_rsae_sha384, rsa_pkcs1_sha384,
  // rsa_pss_rsae_sha512, rsa_pkcs1_sha512, ed25519
  const sigAlgs = Buffer.from([
    0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
    0x08, 0x06, 0x06, 0x01, 0x08, 0x07,
  ]);

  const keyShare = Buffer.concat(
    shares.map(([g, key]) => Buffer.concat([u16(g), vec16(key)]))
  );

  const extensions = Buffer.concat([
    ext(0x0000, sni), // server_name
    ext(0x000a, vec16(supportedGroups)), // supported_groups
    ext(0x000d, vec16(sigAlgs)), // signature_algorithms
    ext(0x002b, vec8(Buffer.from([0x03, 0x04]))), // supported_versions: TLS 1.3
    ext(0x0033, vec16(keyShare)), // key_share
    // ALPN: 2-byte list length, then each protocol as 1-byte length + name.
    ext(
      0x0010,
      vec16(
        Buffer.concat([
          Buffer.from([2]),
          Buffer.from("h2", "ascii"),
          Buffer.from([8]),
          Buffer.from("http/1.1", "ascii"),
        ])
      )
    )
  ]);

  const suites = Buffer.from([0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);

  const body = Buffer.concat([
    u16(0x0303), // legacy_version
    Buffer.from(Array.from({ length: 32 }, () => Math.floor(Math.random() * 256))),
    vec8(Buffer.alloc(32, 7)), // legacy_session_id, 32 bytes
    vec16(suites),
    vec8(Buffer.from([0])), // null compression
    vec16(extensions),
  ]);

  const handshake = Buffer.concat([Buffer.from([1]), u24(body.length), body]);
  return Buffer.concat([
    Buffer.from([22, 0x03, 0x01]),
    u16(handshake.length),
    handshake,
  ]);
}

export const ALERT_NAME = {
  0: "close_notify",
  10: "unexpected_message",
  20: "bad_record_mac",
  22: "record_overflow",
  40: "handshake_failure",
  42: "bad_certificate",
  43: "unsupported_certificate",
  47: "illegal_parameter",
  50: "decode_error",
  51: "decrypt_error",
  70: "protocol_version",
  71: "insufficient_security",
  80: "internal_error",
  109: "missing_extension",
  110: "unsupported_extension",
  112: "unrecognized_name",
  116: "certificate_required",
  120: "no_application_protocol",
};

/**
 * Parse a TLS ServerHello (or an alert) from raw bytes.
 * Returns a plain object and never throws.
 */
export function parseServerHello(buf) {
  const out = {
    kind: "incomplete",
    version: null,
    group: null,
    group_name: null,
    cipher: null,
    alert: null,
    alert_name: null,
    bytes: buf.length,
  };

  try {
    let off = 0;
    let handshakeBytes = Buffer.alloc(0);

    while (off + 5 <= buf.length) {
      const recType = buf[off];
      const recLen = buf.readUInt16BE(off + 3);
      if (off + 5 + recLen > buf.length) break; // partial record
      const rec = buf.subarray(off + 5, off + 5 + recLen);
      off += 5 + recLen;

      if (recType === 21) {
        out.kind = "alert";
        out.alert = rec.length >= 2 ? rec[1] : null;
        out.alert_name = ALERT_NAME[out.alert] ?? `alert_${out.alert}`;
        return out;
      }
      if (recType === 22) {
        handshakeBytes = Buffer.concat([handshakeBytes, rec]);
      }
    }

    if (handshakeBytes.length < 4) return out;
    const msgType = handshakeBytes[0];
    if (msgType !== 2) {
      out.kind = msgType === 8 ? "encrypted_extensions" : `handshake_${msgType}`;
      return out;
    }

    const len = handshakeBytes.readUIntBE(1, 3);
    if (handshakeBytes.length < 4 + len) return out;
    const body = handshakeBytes.subarray(4, 4 + len);

    let p = 0;
    p += 2; // legacy_version
    const random = body.subarray(p, p + 32);
    p += 32;
    out.hello_retry = random.equals(HRR_RANDOM);

    const sidLen = body[p];
    p += 1 + sidLen;
    out.cipher = body.readUInt16BE(p);
    p += 2;
    p += 1; // compression

    out.kind = out.hello_retry ? "hello_retry_request" : "server_hello";
    if (p + 2 > body.length) return out;
    const extLen = body.readUInt16BE(p);
    p += 2;

    const end = Math.min(body.length, p + extLen);
    while (p + 4 <= end) {
      const type = body.readUInt16BE(p);
      const elen = body.readUInt16BE(p + 2);
      const ebody = body.subarray(p + 4, p + 4 + elen);
      p += 4 + elen;

      if (type === 0x002b && ebody.length >= 2) {
        out.version = ebody.readUInt16BE(0);
      } else if (type === 0x0033 && ebody.length >= 2) {
        out.group = ebody.readUInt16BE(0);
        out.group_name = GROUP_NAME[out.group] ?? `group_0x${out.group.toString(16)}`;
      }
    }
    return out;
  } catch {
    return out;
  }
}

/** Build a synthetic ServerHello, for the self-test only. */
export function makeServerHello(group, { version = 0x0304 } = {}) {
  const exts = Buffer.concat([
    ext(0x002b, u16(version)),
    ext(0x0033, Buffer.concat([u16(group), vec16(Buffer.alloc(32, 1))])),
  ]);
  const body = Buffer.concat([
    u16(0x0303),
    Buffer.alloc(32, 9),
    Buffer.from([0]),
    u16(0x1301),
    Buffer.from([0]),
    vec16(exts),
  ]);
  const hs = Buffer.concat([Buffer.from([2]), u24(body.length), body]);
  return Buffer.concat([Buffer.from([22, 0x03, 0x03]), u16(hs.length), hs]);
}
