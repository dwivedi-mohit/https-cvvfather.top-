// Signed fetch wrapper for https://cvvfather.top
// Live flow (from /js/index.598dd13e.js + security module v1):
//   1. GET  /api/auth/security-js-manifest (X-Device-Id) -> verify + exec module, secModVer=version
//   2. POST /api/auth/guest-sign-key {deviceId} -> guest {accessKey, signKey, expireAt}
//   3. signed calls (guest keys pre-login, authed keys post-login via refresh-sign-key)
//   4. POST /api/auth/refresh-sign-key (x-ygy-token) -> authed keys
//   5. POST /api/auth/device-proof/register (signed+encrypted, authed) -> {registered:true}
//   6. POST /api/userInfo/doLogin {loginName,password,ggAuthCode,botProof} (guest keys)
import { readFileSync, writeFileSync, appendFileSync, existsSync } from "node:fs";
import { createHash, createVerify } from "node:crypto";
import vm from "node:vm";
import {
  sha256Hex, signSignature, encryptPayloadV2, decryptPayloadV2,
  buildCanonicalLive, buildDeviceProofCanonical, buildSortedQuery,
  canonicalPath, fromBase64Url, randomBase64Url, makeNonce, makeRequestId,
} from "./sign.mjs";
import { loadOrCreateDeviceKey, signDeviceProof } from "./device.mjs";

export class ApiError extends Error {
  constructor({ code, msg, status, data }) {
    super(msg || `API error ${code} (HTTP ${status})`);
    this.name = "ApiError";
    this.code = String(code ?? "");
    this.msg = msg || "";
    this.status = status;
    this.data = data;
  }
}
export class NetworkError extends Error {
  constructor(message, cause) {
    super(message);
    this.name = "NetworkError";
    this.cause = cause;
  }
}

export function loadDotEnv(path = new URL("../.env", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")) {
  try {
    if (!existsSync(path)) return {};
    const out = {};
    for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
      const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
      if (!m) continue;
      let v = m[2];
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
      out[m[1]] = v;
      if (process.env[m[1]] === undefined) process.env[m[1]] = v;
    }
    return out;
  } catch {
    return {};
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

export class CvvClient {
  constructor(opts = {}) {
    this.baseUrl = (opts.baseUrl || "https://cvvfather.top").replace(/\/$/, "");
    this.host = new URL(this.baseUrl).host.toLowerCase();
    this.envPath = opts.envPath || new URL("../.env", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
    const env = loadDotEnv(this.envPath);
    this.env = { ...env, ...process.env };
    this.deviceId = this.env.CVV_DEVICE_ID || this._genDeviceId();
    this.user = opts.user ?? this.env.CVV_USER ?? "";
    this.pass = opts.pass ?? this.env.CVV_PASS ?? "";
    this.skew = 0;
    this.secModVer = "";
    this.module = null; // {v2} runtime if dynamic module loaded
    this.guestKeys = null;
    this.authedKeys = null;
    this.prevSignKeys = []; // {accessKey, signKey, expireAt}
    this.token = "";
    this.callCount = 0;
    this.maxLiveCalls = opts.maxLiveCalls ?? 30;
    this.minDelay = opts.minDelay ?? 400;
    this.maxDelay = opts.maxDelay ?? 800;
    this.delayEnabled = opts.delayEnabled ?? true;
    this.riskHeaders = opts.riskHeaders ?? (process.env.CVV_RISK_HEADERS !== "0");
    this.lastCanonical = "";
    this._lastCallAt = 0;
    this._bootstrapped = false;
  }

  _genDeviceId() {
    const id = `dev_${randomBase64Url(18)}`;
    try {
      if (existsSync(this.envPath)) {
        const cur = readFileSync(this.envPath, "utf8");
        if (!/CVV_DEVICE_ID=/.test(cur)) appendFileSync(this.envPath, `CVV_DEVICE_ID=${id}\n`);
      } else {
        writeFileSync(this.envPath, `CVV_DEVICE_ID=${id}\n`);
      }
    } catch { /* in-memory only */ }
    return id;
  }

  now() { return Date.now() + this.skew; }

  _updateSkew(dateHeader) {
    if (!dateHeader) return;
    const t = Date.parse(dateHeader);
    if (!Number.isFinite(t)) return;
    const s = t - Date.now();
    if (Math.abs(s) > 600000) return;
    this.skew = s;
  }

  async _throttle() {
    if (!this.delayEnabled) return;
    const wait = this.minDelay + Math.random() * (this.maxDelay - this.minDelay);
    const elapsed = Date.now() - this._lastCallAt;
    if (this._lastCallAt && elapsed < wait) await sleep(wait - elapsed);
  }

  async _fetch(url, init = {}) {
    if (this.callCount >= this.maxLiveCalls) throw new NetworkError(`live call budget exhausted (${this.maxLiveCalls})`);
    await this._throttle();
    this.callCount++;
    this._lastCallAt = Date.now();
    const headers = { "User-Agent": UA, ...(init.headers || {}) };
    let resp;
    try {
      resp = await fetch(url, { ...init, headers });
    } catch (e) {
      throw new NetworkError(`fetch failed: ${e.message}`, e);
    }
    this._updateSkew(resp.headers.get("Date"));
    return resp;
  }

  async _fetch429(url, init) {
    let resp = await this._fetch(url, init);
    for (const backoff of [1000, 2000, 4000]) {
      if (resp.status !== 429) break;
      await sleep(backoff);
      resp = await this._fetch(url, init);
    }
    return resp;
  }

  _parseJson(text, status) {
    const t = String(text || "").trim();
    if (!t) return { code: "0", data: null };
    try {
      const j = JSON.parse(t);
      if (j && typeof j === "object" && "code" in j) return j;
      return { code: "0", msg: "success", data: j };
    } catch {
      throw new ApiError({ code: "NON_JSON", msg: `non-JSON response (HTTP ${status}): ${t.slice(0, 200)}`, status });
    }
  }

  // ---- bootstrap ----
  async bootstrap() {
    if (this._bootstrapped) return;
    this._bootstrapped = true;
    const manifest = await this.fetchSecurityManifest();
    await this.loadSecurityModule(manifest);
    if (!this.token && !this.guestKeys) await this.fetchGuestSignKey();
    else if (this.token && !this.authedKeys) await this.refreshSignKey();
  }

  async fetchSecurityManifest() {
    const resp = await this._fetch429(`${this.baseUrl}/api/auth/security-js-manifest`, {
      method: "GET",
      headers: { "X-Device-Id": this.deviceId },
    });
    const body = this._parseJson(await resp.text(), resp.status);
    if (String(body.code) !== "0") throw new ApiError({ code: body.code, msg: body.msg, status: resp.status, data: body.data });
    return body.data || {};
  }

  async loadSecurityModule(manifest) {
    this.secModVer = "";
    this.module = null;
    if (!manifest?.enabled || !manifest?.moduleUrl) return null;
    const url = manifest.moduleUrl.startsWith("http") ? manifest.moduleUrl : `${this.baseUrl}${manifest.moduleUrl}`;
    const resp = await this._fetch429(url, { method: "GET" });
    if (!resp.ok) throw new NetworkError(`security module fetch failed: ${resp.status}`);
    const source = await resp.text();
    const expectedSha = String(manifest.moduleSha256 || "").toLowerCase();
    if (expectedSha) {
      const actual = createHash("sha256").update(source, "utf8").digest("hex");
      if (actual !== expectedSha) throw new NetworkError(`security module sha256 mismatch: ${actual} != ${expectedSha}`);
    }
    if (manifest.moduleSigRequired) {
      if (!manifest.moduleSig || !manifest.moduleSigPubKeyPem) throw new NetworkError("security module signature data missing");
      const verifier = createVerify("RSA-SHA256");
      verifier.update(source, "utf8");
      const ok = verifier.verify(manifest.moduleSigPubKeyPem, fromBase64Url(manifest.moduleSig));
      if (!ok) throw new NetworkError("security module signature verify failed");
    }
    const sandbox = { console, TextEncoder, TextDecoder, crypto: globalThis.crypto, btoa: globalThis.btoa, atob: globalThis.atob, URL, setTimeout, clearTimeout };
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;
    vm.createContext(sandbox);
    vm.runInContext(source, sandbox, { timeout: 5000 });
    const v2 = sandbox.__SECURITY_JS_RUNTIME__?.v2;
    if (!v2 || typeof v2.signCanonical !== "function" || typeof v2.buildCanonical !== "function") {
      throw new NetworkError("security module runtime shape invalid");
    }
    this.module = v2;
    this.secModVer = String(manifest.version || "");
    return v2;
  }

  async fetchGuestSignKey() {
    const resp = await this._fetch429(`${this.baseUrl}/api/auth/guest-sign-key`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Device-Id": this.deviceId },
      body: JSON.stringify({ deviceId: this.deviceId }),
    });
    const body = this._parseJson(await resp.text(), resp.status);
    if (String(body.code) !== "0" || !body.data?.accessKey) throw new ApiError({ code: body.code, msg: body.msg || "guest-sign-key failed", status: resp.status, data: body.data });
    this.guestKeys = { accessKey: String(body.data.accessKey), signKey: String(body.data.signKey), expireAt: Number(body.data.expireAt) };
    return this.guestKeys;
  }

  async refreshSignKey() {
    if (!this.token) throw new ApiError({ code: "NO_TOKEN", msg: "refreshSignKey requires token", status: 0 });
    const resp = await this._fetch429(`${this.baseUrl}/api/auth/refresh-sign-key`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-ygy-token": this.token,
        "X-Device-Id": this.deviceId,
        "X-Request-Id": makeRequestId(18),
      },
      body: JSON.stringify(this.authedKeys?.accessKey ? { accessKey: this.authedKeys.accessKey } : {}),
    });
    const body = this._parseJson(await resp.text(), resp.status);
    if (String(body.code) !== "0" || !body.data?.accessKey) throw new ApiError({ code: body.code, msg: body.msg || "refresh-sign-key failed", status: resp.status, data: body.data });
    if (this.authedKeys) this.prevSignKeys.unshift({ ...this.authedKeys });
    this.authedKeys = { accessKey: String(body.data.accessKey), signKey: String(body.data.signKey), expireAt: Number(body.data.expireAt) };
    this.prevSignKeys = this.prevSignKeys.slice(0, 4);
    return this.authedKeys;
  }

  _keysFor(token) {
    return token ? this.authedKeys : this.guestKeys;
  }

  _rememberKey(keys) {
    if (keys) this.prevSignKeys.unshift({ ...keys });
    this.prevSignKeys = this.prevSignKeys.slice(0, 4);
  }

  async _decryptResponse(resp, body, signKeyUsed, nonce, ts, cPath) {
    const encHdr = String(resp.headers.get("X-Payload-Enc") || "").toLowerCase();
    const iv = resp.headers.get("X-Payload-Iv") || "";
    // Live shape: {code, data:{enc}} (bundle wa() reads e.data.enc).
    const encContainer = body?.data?.enc ? body.data : body?.enc ? body : null;
    if (encHdr !== "v2" || !iv || !encContainer) return body;
    const candidates = [];
    const seen = new Set();
    for (const k of [signKeyUsed, ...this.prevSignKeys.map((x) => x.signKey), this.authedKeys?.signKey, this.guestKeys?.signKey]) {
      if (k && !seen.has(k)) { seen.add(k); candidates.push(k); }
    }
    let lastErr;
    for (const k of candidates) {
      try {
        const plain = this.module?.decryptPayloadV2
          ? await this.module.decryptPayloadV2(String(encContainer.enc), String(iv), k, nonce, ts, cPath, "resp")
          : decryptPayloadV2(String(encContainer.enc), String(iv), k, nonce, ts, cPath, "resp");
        const parsed = this._parseJson(plain, resp.status);
        // Plaintext is the data payload (e.g. {challenge:{...}}); if it wraps
        // in {code,data} keep that, else splice it in as data.
        if (parsed && typeof parsed === "object" && "code" in parsed) return parsed;
        return { ...body, data: parsed };
      } catch (e) { lastErr = e; }
    }
    throw new ApiError({ code: "DECRYPT_FAILED", msg: `response decrypt failed: ${lastErr?.message || "unknown"}`, status: resp.status });
  }

  async signedRequest(method, apiPath, opts = {}) {
    const verb = String(method || "GET").toUpperCase();
    const token = opts.token !== undefined ? opts.token : this.token;
    let keys = this._keysFor(token);
    if (!keys) {
      if (token) keys = await this.refreshSignKey();
      else keys = await this.fetchGuestSignKey();
    }
    return this._signedOnce(verb, apiPath, { ...opts, token, keys, _retry: opts._retry || 0 });
  }

  async _signedOnce(verb, apiPath, opts) {
    const { keys, token } = opts;
    const cPath = canonicalPath(apiPath);
    const isGetLike = verb === "GET" || verb === "DELETE";
    let query = "";
    let params = opts.params ? { ...opts.params } : undefined;
    if (isGetLike) {
      params = { ...(params || {}), _t: Date.now() };
      query = buildSortedQuery(params);
    } else if (apiPath.includes("?")) {
      query = apiPath.split("?").slice(1).join("?");
    }
    const ts = opts.timestampOverride !== undefined ? String(opts.timestampOverride) : String(this.now());
    const nonce = makeNonce();
    const requestId = makeRequestId(12);

    let rawBody = "";
    let wireBody = "";
    let payloadEnc = "";
    let payloadIv = "";
    if (!isGetLike) {
      rawBody = opts.body === undefined || opts.body === null ? "" : typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body);
      if (rawBody) {
        const enc = this.module?.encryptPayloadV2
          ? await this.module.encryptPayloadV2(rawBody, keys.signKey, nonce, ts, cPath, "")
          : encryptPayloadV2(rawBody, keys.signKey, nonce, ts, cPath, "");
        wireBody = JSON.stringify({ enc: enc.enc });
        payloadEnc = "v2";
        payloadIv = enc.iv;
      } else {
        wireBody = "";
      }
    }
    const bodySha = sha256Hex(wireBody);
    const canonical = this.module?.buildCanonical
      ? String(await this.module.buildCanonical(verb, this.host, cPath, query, ts, nonce, bodySha, keys.accessKey, this.secModVer))
      : buildCanonicalLive({ method: verb, host: this.host, path: cPath, query, timestamp: ts, nonce, bodySha256: bodySha, accessKey: keys.accessKey, secModVer: this.secModVer });
    this.lastCanonical = canonical;
    let signature = this.module?.signCanonical
      ? String(await this.module.signCanonical(canonical, keys.signKey))
      : signSignature(canonical, keys.signKey);
    if (opts.tamperSignature) signature = (signature[0] === "A" ? "B" : "A") + signature.slice(1);

    const headers = {
      "Content-Type": "application/json",
      "X-Access-Key": keys.accessKey,
      "X-Timestamp": ts,
      "X-Nonce": nonce,
      "X-Body-SHA256": bodySha,
      "X-Signature": signature,
      "X-Request-Id": requestId,
      "X-Device-Id": this.deviceId,
      "X-Sign-Host": this.host,
      "X-Sec-Mod-Ver": this.secModVer,
    };
    if (payloadEnc) { headers["X-Payload-Enc"] = payloadEnc; headers["X-Payload-Iv"] = payloadIv; }
    if (token) headers["x-ygy-token"] = token;
    if (token) {
      const proofCanonical = buildDeviceProofCanonical({
        method: verb, host: this.host, path: cPath, query, timestamp: ts, nonce,
        bodySha256: bodySha, accessKey: keys.accessKey, secModVer: this.secModVer,
        deviceId: this.deviceId, requestId,
      });
      headers["X-Device-Proof-Signature"] = signDeviceProof(proofCanonical, loadOrCreateDeviceKey());
      headers["X-Device-Proof-Version"] = "p256-v1";
    }
    if (this.riskHeaders) {
      headers["X-Client-Risk-Flags"] = "";
      headers["X-Client-Env-Score"] = "4";
    }

    const url = `${this.baseUrl}${apiPath.startsWith("/") ? apiPath : `/${apiPath}`}${isGetLike && query ? `?${query}` : ""}`;
    const resp = await this._fetch429(url, {
      method: verb,
      headers,
      body: isGetLike ? undefined : wireBody || undefined,
    });
    const text = await resp.text();
    let body = this._parseJson(text, resp.status);
    body = await this._decryptResponse(resp, body, keys.signKey, nonce, ts, cPath);

    const code = String(body.code ?? "");
    const is401 = resp.status === 401 || /^401\d*$/.test(code);
    if (is401 && !opts._retry && token) {
      // refresh once, retry once (bundle behaviour); re-login handled by caller if still 401
      try {
        await this.refreshSignKey();
        return this._signedOnce(verb, apiPath, { ...opts, keys: this.authedKeys, _retry: 1 });
      } catch { /* fall through */ }
    }
    return { status: resp.status, code, msg: body.msg || body.message || "", data: body.data ?? null, raw: body, headers: resp.headers, canonical, signature };
  }

  async unsignedRequest(method, apiPath, opts = {}) {
    const verb = String(method || "GET").toUpperCase();
    let url = `${this.baseUrl}${apiPath.startsWith("/") ? apiPath : `/${apiPath}`}`;
    if (verb === "GET") {
      const params = { ...(opts.params || {}), _t: Date.now() };
      const q = buildSortedQuery(params);
      if (q) url += `?${q}`;
    }
    const resp = await this._fetch429(url, { method: verb, headers: { "Content-Type": "application/json" } });
    const body = this._parseJson(await resp.text(), resp.status);
    return { status: resp.status, code: String(body.code ?? ""), msg: body.msg || body.message || "", data: body.data ?? null, raw: body, headers: resp.headers };
  }

  async login(botProof) {
    const r = await this.signedRequest("POST", "/api/userInfo/doLogin", {
      token: "",
      body: { loginName: this.user, password: this.pass, ggAuthCode: "", botProof: String(botProof || "") },
    });
    if (String(r.code) === "0" && r.data?.token) {
      this.token = String(r.data.token);
      this._rememberKey(this.guestKeys);
      await this.refreshSignKey();
      try { await this.registerDeviceProof(); } catch { /* bundle only warns */ }
    }
    return r;
  }

  async registerDeviceProof() {
    if (!this.token) throw new ApiError({ code: "NO_TOKEN", msg: "registerDeviceProof requires token", status: 0 });
    const dev = loadOrCreateDeviceKey();
    return this.signedRequest("POST", "/api/auth/device-proof/register", {
      token: this.token,
      body: { deviceId: this.deviceId, publicKey: dev.publicKeyB64Url },
    });
  }

  setToken(t) { this.token = String(t || ""); }
}
