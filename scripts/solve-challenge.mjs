// Altcha proof-of-work solver for POST /api/index/bot-challenge.
// Live challenges are altcha v3 native: {parameters:{algorithm, nonce(hex), salt(hex),
// cost, keyLength, keyPrefix(hex), expiresAt, data}, signature}.
// Solve (workers/altcha-pbkdf2-v3.2.1.js + widget in chunk-vendors):
//   password = hex(nonce) bytes || uint32BE(counter), counter from 0
//   derived  = PBKDF2-HMAC(password, hex(salt), cost, keyLength, digest(algorithm))
//              (or plain hash for SHA-* algorithms)
//   until derived starts with keyPrefix bytes.
// Payload (botProof) = standard-base64(JSON {challenge:{parameters,signature},
//   solution:{counter, derivedKey(hex), time}}).
// Legacy v1/v2 shape {algorithm,challenge,maxnumber,salt,signature} also supported:
//   hash(salt+number)==challenge, payload = base64(JSON {algorithm,challenge,number,salt,signature,took}).
// CLI: node scripts/solve-challenge.mjs '<challengeJson>' | echo json | node scripts/solve-challenge.mjs
import { createHash, pbkdf2Sync } from "node:crypto";
import { readFileSync } from "node:fs";
import { fromBase64Url } from "../src/sign.mjs";

export function parseChallenge(input) {
  if (input && typeof input === "object") return input;
  const s = String(input || "").trim();
  if (!s) throw new Error("empty challenge");
  try { return JSON.parse(s); } catch { /* base64url JSON */ }
  return JSON.parse(fromBase64Url(s).toString("utf8"));
}

function digestName(algorithm) {
  const a = String(algorithm || "");
  if (a.includes("512")) return "sha512";
  if (a.includes("384")) return "sha384";
  return "sha256";
}

function solveV3(ch, startedAt) {
  const p = ch.parameters;
  if (!p?.nonce || !p?.salt || p.keyPrefix === undefined || !p.algorithm) {
    throw new Error(`v3 challenge missing parameters: ${JSON.stringify(Object.keys(p || {}))}`);
  }
  const nonceBuf = Buffer.from(String(p.nonce), "hex");
  const saltBuf = Buffer.from(String(p.salt), "hex");
  const prefixIsEvenHex = String(p.keyPrefix).length % 2 === 0 && /^[0-9a-fA-F]*$/.test(String(p.keyPrefix));
  const prefixBuf = prefixIsEvenHex ? Buffer.from(String(p.keyPrefix), "hex") : null;
  const isPbkdf2 = String(p.algorithm).startsWith("PBKDF2");
  const cost = Number(p.cost || 1000);
  const keyLength = Number(p.keyLength || 32);
  const digest = digestName(p.algorithm);
  const counterBuf = Buffer.alloc(4);
  const MAX_COUNTER = 5_000_000;
  for (let counter = 0; counter <= MAX_COUNTER; counter++) {
    counterBuf.writeUInt32BE(counter, 0);
    const password = Buffer.concat([nonceBuf, counterBuf]);
    const derived = isPbkdf2
      ? pbkdf2Sync(password, saltBuf, cost, keyLength, digest)
      : createHash(digest).update(password).digest();
    const ok = prefixBuf ? derived.subarray(0, prefixBuf.length).equals(prefixBuf) : derived.toString("hex").startsWith(String(p.keyPrefix));
    if (ok) {
      const time = Math.floor((performance.now() - startedAt) * 10) / 10;
      const solution = { counter, derivedKey: derived.toString("hex"), time };
      const payloadObj = { challenge: { parameters: p, signature: ch.signature }, solution };
      return Buffer.from(JSON.stringify(payloadObj), "utf8").toString("base64");
    }
  }
  throw new Error(`v3 challenge unsolved after ${MAX_COUNTER} counters`);
}

function solveLegacy(ch, startedAt) {
  const { algorithm, challenge, maxnumber, salt, signature } = ch;
  if (!algorithm || !challenge || !salt || signature === undefined) {
    throw new Error(`challenge missing fields: ${JSON.stringify(Object.keys(ch))}`);
  }
  const max = Number(maxnumber ?? 1000000);
  const target = String(challenge).toLowerCase();
  const digest = digestName(algorithm);
  for (let n = 0; n <= max; n++) {
    if (createHash(digest).update(`${salt}${n}`, "utf8").digest("hex") === target) {
      const took = Math.floor((performance.now() - startedAt) * 10) / 10;
      const obj = { algorithm, challenge, number: n, salt, signature, took };
      return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
    }
  }
  throw new Error(`legacy challenge unsolved in [0,${max}] algorithm=${algorithm}`);
}

export function solveChallenge(input) {
  const startedAt = performance.now();
  const ch = parseChallenge(input);
  if (ch && typeof ch === "object" && ch.parameters && typeof ch.parameters === "object") return solveV3(ch, startedAt);
  return solveLegacy(ch, startedAt);
}

const isMain = (() => {
  try {
    const entry = process.argv[1];
    if (!entry) return false;
    const norm = (p) => p.replace(/\\/g, "/").toLowerCase().replace(/^\/+/, "");
    const self = decodeURIComponent(new URL(import.meta.url).pathname).replace(/\\/g, "/").toLowerCase().replace(/^\/+/, "");
    return norm(entry).endsWith("solve-challenge.mjs") && self.endsWith("solve-challenge.mjs") && norm(entry) === self;
  } catch { return false; }
})();
if (isMain) {
  const arg = process.argv[2];
  const input = arg || readFileSync(0, "utf8");
  process.stdout.write(solveChallenge(input) + "\n");
}
