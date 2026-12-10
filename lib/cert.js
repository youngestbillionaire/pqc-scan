// Read the signature algorithm of the certificate a server sends.
// The OID is parsed from the DER by hand, because Node reports a human name
// that changes between versions. No certificate validation happens here: we
// only read what the server presented.
//
// OIDs from RFC 9881 (ML-DSA, June 2025), RFC 9909 (SLH-DSA, June 2025)
// and the NIST CSOR register.

import tls from "node:tls";
import { X509Certificate } from "node:crypto";

export const SIG_OID = {
  // ML-DSA (FIPS 204)
  "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
  "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
  "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
  // SLH-DSA (FIPS 205). Numbering is RFC 9909, not RFC 9881.
  "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
  "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
  "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
  "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
  "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
  "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
  "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
  "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
  "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
  "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
  "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
  "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
  // Hybrid pilot OIDs seen in the wild before FIPS 204 was final
  "1.3.6.1.4.1.22554.5.6.1": "draft-ML-DSA-44",
  // RSA
  "1.2.840.113549.1.1.11": "RSA-PKCS1-SHA256",
  "1.2.840.113549.1.1.12": "RSA-PKCS1-SHA384",
  "1.2.840.113549.1.1.13": "RSA-PKCS1-SHA512",
  "1.2.840.113549.1.1.10": "RSA-PSS",
  "1.2.840.113549.1.1.5": "RSA-PKCS1-SHA1",
  // ECDSA
  "1.2.840.10045.4.3.2": "ECDSA-P256-SHA256",
  "1.2.840.10045.4.3.3": "ECDSA-P384-SHA384",
  "1.2.840.10045.4.3.4": "ECDSA-P521-SHA512",
  // EdDSA
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
};

const PQ_PREFIXES = ["ML-DSA", "draft-ML-DSA", "SLH-DSA"];

// --- Tiny DER reader ------------------------------------------------------
function readTLV(buf, off) {
  const tag = buf[off];
  let len = buf[off + 1];
  let head = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i += 1) len = len * 256 + buf[off + 2 + i];
    head += n;
  }
  return { tag, len, head, start: off + head, end: off + head + len };
}

function decodeOID(buf) {
  const parts = [];
  let v = 0;
  for (const b of buf) {
    v = v * 128 + (b & 0x7f);
    if (!(b & 0x80)) {
      parts.push(v);
      v = 0;
    }
  }
  const first = Math.min(2, Math.floor(parts[0] / 40));
  const second = parts[0] - first * 40;
  return [first, second, ...parts.slice(1)].join(".");
}

/**
 * The certificate is SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }.
 * Walk to the second element and read its first OID.
 */
export function parseSignatureOID(der) {
  try {
    const cert = readTLV(der, 0);
    if (cert.tag !== 0x30) return null;
    let p = cert.start;
    const tbs = readTLV(der, p);
    p = tbs.end;
    const alg = readTLV(der, p);
    if (alg.tag !== 0x30) return null;
    const oid = readTLV(der, alg.start);
    if (oid.tag !== 0x06) return null;
    return decodeOID(der.subarray(oid.start, oid.end));
  } catch {
    return null;
  }
}

/**
 * Read the certificate chain leaf and report its signature algorithm.
 */
export function readCertSignature(host, port = 443, family = 0) {
  return new Promise((resolve) => {
    const out = { host, port, sig_oid: null, sig_name: null, key_type: null, issuer: null, status: "error", error: null };
    let done = false;
    const finish = (patch) => {
      if (done) return;
      done = true;
      Object.assign(out, patch ?? {});
      try {
        sock?.destroy();
      } catch {}
      resolve(out);
    };

    let sock;
    try {
      sock = tls.connect({
        host,
        port,
        servername: host,
        rejectUnauthorized: false,
        timeout: 10000,
        // A machine with no IPv6 route must not try IPv6 first, or every
        // dual-stack host looks like a failure.
        ...(family ? { family } : {}),
      });
    } catch (e) {
      return finish({ error: String(e?.message ?? e) });
    }

    sock.on("secureConnect", () => {
      try {
        const peer = sock.getPeerCertificate();
        if (!peer || !peer.raw) return finish({ status: "no_cert" });
        const der = Buffer.from(peer.raw);
        const oid = parseSignatureOID(der);
        let keyType = null;
        let issuer = null;
        try {
          const x = new X509Certificate(der);
          keyType = x.publicKey?.asymmetricKeyType ?? null;
          issuer = x.issuer?.split("\n").find((l) => l.startsWith("CN=")) ?? null;
        } catch {}
        const name = oid ? SIG_OID[oid] ?? `unknown-${oid}` : null;
        finish({
          sig_oid: oid,
          sig_name: name,
          key_type: keyType,
          issuer,
          status: oid ? "ok" : "no_cert",
        });
      } catch (e) {
        finish({ status: "tls_error", error: String(e?.message ?? e) });
      }
    });
    sock.on("timeout", () => finish({ status: "timeout", error: "timeout" }));
    sock.on("error", (e) => finish({ status: "tls_error", error: String(e?.code ?? e?.message ?? e) }));
  });
}

export function isPqSignature(name) {
  return Boolean(name) && PQ_PREFIXES.some((p) => name.startsWith(p));
}
