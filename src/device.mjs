// Persistent ECDSA P-256 device key. Mirrors bundle et(): WebCrypto generateKey
// (non-extractable in browser, IndexedDB-persisted). In Node we persist PKCS8/SPKI
// DER (base64url) to a gitignored local file. Public key wire format = base64url(SPKI),
// signature = raw ieee-p1363 r||s base64url (WebCrypto subtle.sign output).
import { generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify, createPublicKey, createPrivateKey } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { toBase64Url, fromBase64Url } from "./sign.mjs";

const KEY_FILE = new URL("../.device-key.json", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");

let cached = null;

export function loadOrCreateDeviceKey(keyFile = KEY_FILE) {
  if (cached?.keyFile === keyFile) return cached;
  if (existsSync(keyFile)) {
    try {
      const j = JSON.parse(readFileSync(keyFile, "utf8"));
      if (j?.privatePkcs8B64Url && j?.publicSpkiB64Url) {
        const privateKey = createPrivateKey({ key: fromBase64Url(j.privatePkcs8B64Url), format: "der", type: "pkcs8" });
        const publicKey = createPublicKey({ key: fromBase64Url(j.publicSpkiB64Url), format: "der", type: "spki" });
        cached = { keyFile, privateKey, publicKey, publicKeyB64Url: j.publicSpkiB64Url };
        return cached;
      }
    } catch { /* regenerate */ }
  }
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spki = publicKey.export({ format: "der", type: "spki" });
  const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" });
  const publicKeyB64Url = toBase64Url(spki);
  try {
    writeFileSync(keyFile, JSON.stringify({ privatePkcs8B64Url: toBase64Url(pkcs8), publicSpkiB64Url: publicKeyB64Url }, null, 2));
  } catch { /* ephemeral if unwritable */ }
  cached = { keyFile, privateKey, publicKey, publicKeyB64Url };
  return cached;
}

export function signDeviceProof(canonical, device = loadOrCreateDeviceKey()) {
  return toBase64Url(cryptoSign("sha256", Buffer.from(String(canonical), "utf8"), { key: device.privateKey, dsaEncoding: "ieee-p1363" }));
}

export function verifyDeviceProof(canonical, signatureB64Url, publicKeyB64Url) {
  try {
    const pub = createPublicKey({ key: fromBase64Url(publicKeyB64Url), format: "der", type: "spki" });
    return cryptoVerify("sha256", Buffer.from(String(canonical), "utf8"), { key: pub, dsaEncoding: "ieee-p1363" }, fromBase64Url(signatureB64Url));
  } catch {
    return false;
  }
}

export { KEY_FILE, dirname };
