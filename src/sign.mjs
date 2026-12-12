// Signing primitives. Exports BOTH canonical forms:
//  - buildCanonicalTask: task-spec §2/§4 vector (unit test only, NOT on wire)
//  - buildCanonicalLive: 9-field canonical used by the live site
//    (bundle Pt() fallback === dynamic security module v1 buildCanonical)
//  - buildDeviceProofCanonical: 11-field nt() string signed with ECDSA.
import { createHash, createHmac, randomBytes, createCipheriv, createDecipheriv } from "node:crypto";

export function sha256Hex(data) {
  return createHash("sha256").update(data ?? "").digest("hex");
}
export function hmacSha256Raw(key, message) {
  return createHmac("sha256", String(key)).update(String(message), "utf8").digest();
}
export function toBase64Url(buf) {
  return Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function fromBase64Url(str) {
  const b64 = String(str || "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4));
  return Buffer.from(b64 + pad, "base64");
}
export function randomBase64Url(nBytes) {
  return toBase64Url(randomBytes(nBytes));
}
export function signSignature(canonical, signKey) {
  return toBase64Url(hmacSha256Raw(signKey, canonical));
}

// Task-spec §4 canonical vector (11 lines in the §4 block: an extra empty
// field sits between query and bodySha — §2's list has 10 fields, §4's
// literal block has 11 lines). Used ONLY for the §4 unit vector; the vector
// block is authoritative for check 4, so this reproduces it byte-for-byte.
export function buildCanonicalTask({ method, host, pathname, query, bodySha256, accessKey, signKey, secModVer, deviceId, requestId }) {
  return [
    String(method || "GET").toUpperCase(),
    String(host || "").toLowerCase(),
    String(pathname || "/"),
    String(query || ""),
    "",
    String(bodySha256 || ""),
    String(accessKey || ""),
    String(signKey || ""),
    String(secModVer || ""),
    String(deviceId || ""),
    String(requestId || ""),
  ].join("\n");
}

// Live canonical (9 lines): bundle Pt() / security module buildCanonical.
export function buildCanonicalLive({ method, host, path, query, timestamp, nonce, bodySha256, accessKey, secModVer }) {
  return [
    String(method || "GET").toUpperCase(),
    String(host || "").toLowerCase(),
    String(path || "/"),
    String(query || ""),
    String(timestamp || ""),
    String(nonce || ""),
    String(bodySha256 || ""),
    String(accessKey || ""),
    String(secModVer || ""),
  ].join("\n");
}

// Device-proof canonical (11 lines): bundle nt().
export function buildDeviceProofCanonical({ method, host, path, query, timestamp, nonce, bodySha256, accessKey, secModVer, deviceId, requestId }) {
  return [
    String(method || "GET").toUpperCase(),
    String(host || "").toLowerCase(),
    String(path || "/"),
    String(query || ""),
    String(timestamp || ""),
    String(nonce || ""),
    String(bodySha256 || ""),
    String(accessKey || ""),
    String(secModVer || ""),
    String(deviceId || ""),
    String(requestId || ""),
  ].join("\n");
}

let counter = 0;
export function makeNonce() {
  counter = (counter + 1) % 1e6;
  const ms = Math.floor(performance.now() * 1000);
  const raw = `${Date.now()}-${ms}-${counter}-${randomBase64Url(12)}`;
  return sha256Hex(raw).slice(0, 24);
}
export function makeRequestId(bytes = 12) {
  return `rid_${randomBase64Url(bytes)}`;
}

// GET query builder matching bundle Me(): sorted keys, encodeURIComponent with %20.
export function buildSortedQuery(params) {
  if (!params || typeof params !== "object") return "";
  const pairs = [];
  for (const k of Object.keys(params)) {
    const v = params[k];
    if (v === undefined || v === null) continue;
    if (Array.isArray(v)) v.forEach((e) => pairs.push([String(k), String(e)]));
    else pairs.push([String(k), String(v)]);
  }
  pairs.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
  const enc = (s) => encodeURIComponent(s).replace(/\+/g, "%20");
  return pairs.map(([k, v]) => `${enc(k)}=${enc(v)}`).join("&");
}

// Strip "/api" urlPrefix like bundle We().
export function canonicalPath(apiPath) {
  const p = String(apiPath || "/").split("?")[0];
  const withSlash = p.startsWith("/") ? p : `/${p}`;
  const prefix = "/api";
  if (withSlash.toLowerCase().startsWith(prefix)) {
    const rest = withSlash.substring(prefix.length);
    return rest.startsWith("/") ? rest : `/${rest}`;
  }
  return withSlash || "/";
}

function payloadKey(signKey, nonce, timestamp, path, purpose) {
  const p = purpose ? String(purpose) : "";
  const material = p
    ? `${nonce}\n${timestamp}\n${path}\n${p}`
    : `${nonce}\n${timestamp}\n${path}`;
  return hmacSha256Raw(signKey, material);
}

export function encryptPayloadV2(plain, signKey, nonce, timestamp, path, purpose = "") {
  const key = payloadKey(signKey, nonce, timestamp, path, purpose);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([cipher.update(String(plain || ""), "utf8"), cipher.final(), cipher.getAuthTag()]);
  return { enc: toBase64Url(enc), iv: toBase64Url(iv) };
}

export function decryptPayloadV2(encB64Url, ivB64Url, signKey, nonce, timestamp, path, purpose = "") {
  const key = payloadKey(signKey, nonce, timestamp, path, purpose);
  const iv = fromBase64Url(ivB64Url);
  const data = fromBase64Url(encB64Url);
  const tag = data.subarray(data.length - 16);
  const body = data.subarray(0, data.length - 16);
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(body), decipher.final()]).toString("utf8");
}
