# cvvfather-client

Signed-request client + config validator for **https://cvvfather.top**.
Pure ESM Node 20+ (no transpiler, no build step). The client bootstraps a
guest signing session from the live site, solves the altcha bot challenge,
logs in, registers an ECDSA device proof, and talks to the API with
HMAC-signed, AES-GCM-encrypted requests — exactly like the web app does.

> Where things live on this machine: `C:\Users\mohit\cvvfather-client\`
> (clone/fork anywhere else and use the same relative paths).

## Quick start

Prerequisites: **Node ≥ 20**, npm. That's it.

```bash
git clone https://github.com/dwivedi-mohit/https-cvvfather.top-.git
cd https-cvvfather.top-
npm i
```

Then create your credentials file:

```bash
cp .env.example .env   # Windows PowerShell: Copy-Item .env.example .env
```

Edit `.env`:

| Variable | Required | Notes |
|---|---|---|
| `CVV_USER` | for authenticated checks | Your cvvFather username (`loginName`) |
| `CVV_PASS` | for authenticated checks | Your password |
| `CVV_DEVICE_ID` | optional | Leave blank — auto-generated (`dev_…`) and persisted to `.env` on first run |

`.env` and `.device-key.json` are gitignored — never commit them.

## Run the validation suite

```bash
npm test            # offline only: checks 1–8, no network, ~1s
npm run validate    # full suite: all 20 checks against the LIVE site
```

- `npm run validate` needs `CVV_USER`/`CVV_PASS` in `.env` for checks
  10, 12, 16, 17, 19 (login-dependent). Without credentials those rows
  report an honest `FAIL` ("missing CVV_USER/CVV_PASS") — nothing is stubbed.
- The live run sleeps 400–800 ms between calls and caps itself at 30 live
  calls (a full run uses ~11–18).
- Results are written to `reports/validate.md` as a markdown table.
  Exit code is `1` if any check fails; `ALL CHECKS PASSED` prints only on 20/20.
- Current status without credentials in `.env`: **15/20 PASS** (all
  credential-gated rows fail honestly). With valid credentials: **20/20**.

## Altcha solver (standalone)

```bash
node scripts/solve-challenge.mjs '<challenge-json>'   # or: echo '<json>' | node scripts/solve-challenge.mjs
# also: npm run solve-challenge -- '<challenge-json>'
```

Prints the `botProof` payload. Supports live altcha **v3**
(`{parameters:{algorithm:"PBKDF2/SHA-256", nonce, salt, cost, keyLength,
keyPrefix}, signature}`) and legacy v1/v2 challenges.

## Use the client in code

```js
import { CvvClient } from "./src/client.mjs";
import * as ep from "./src/endpoints.mjs";
import { solveChallenge } from "./scripts/solve-challenge.mjs";

const client = new CvvClient();          // reads .env automatically
await client.bootstrap();                // manifest → security module → guest keys

const ch = await ep.botChallenge(client, { action: "login", account: client.user });
const botProof = solveChallenge(ch.data.challenge);

const login = await ep.doLogin(client, botProof);   // sets token + authed keys + device proof
const me = await ep.getUserInfo(client);
const catalog = await ep.catalogQueryNew(client, {});
const wallet = await ep.walletAddress(client);
console.log(login.code, me.data?.userInfo?.loginName);
```

Any signed call: `client.signedRequest(method, "/api/...", { body, params })`.
Unsigned public calls (footer, route manifest): `client.unsignedRequest(...)`.

## File map

```
cvvfather.config.json          Site/signing/bootstrap/endpoint contracts + enums (source of truth)
schema/config.schema.json      JSON Schema draft 2020-12 (strict, additionalProperties:false)
src/sign.mjs                   Canonical strings (task §4 vector + live 9-field + device-proof 11-field),
                               HMAC-SHA256 signature, AES-GCM payload encrypt/decrypt, nonce/request-id
src/device.mjs                 Persistent ECDSA P-256 keypair (.device-key.json), device-proof sign/verify
src/client.mjs                 Bootstrap (security manifest + module verify/exec, guest/refresh sign keys),
                               signed fetch wrapper, response decryption, token handling, typed errors, throttling
src/endpoints.mjs              Thin wrappers: token, newsAndRules, footer, botChallenge, doLogin,
                               getUserInfo, catalogQueryNew, walletAddress, routeManifestPublic, deviceProofRegister
scripts/validate.mjs           The 20-check suite (see below); writes reports/validate.md
scripts/solve-challenge.mjs    Altcha PoW solver (v3 PBKDF2 + legacy SHA)
reports/validate.md            Last suite run (generated)
reports/diff.md                Every place live behaviour contradicts the original task spec
reports/last-canonical.txt     Canonical string of the last 40301 failure (generated, gitignored)
.env.example                   Template — copy to .env and fill in
package.json                   npm test = offline suite, npm run validate = full suite
```

## How it works (live bootstrap)

1. `GET /api/auth/security-js-manifest` (unsigned, `X-Device-Id`) → fetch the
   security module, verify its SHA-256 + RSA signature, execute it.
   `X-Sec-Mod-Ver` = manifest `version` (`v1`). Clock skew is taken from the
   `Date` response header.
2. `POST /api/auth/guest-sign-key {deviceId}` → guest `{accessKey, signKey, expireAt}`.
3. Signed calls use the **live canonical** (9 newline-joined fields):
   `METHOD`, lowercase host, path with `/api` stripped, query, timestamp,
   nonce, `hex(sha256(body))` over the encrypted body, accessKey, secModVer.
   `X-Signature = base64url(HMAC-SHA256(canonical, signKey))`.
4. POST bodies are AES-256-GCM encrypted (key = `HMAC(signKey, nonce\nts\npath)`),
   sent as `{enc}` with `X-Payload-Enc: v2` + `X-Payload-Iv`. Responses are
   decrypted the same way with an extra `\nresp` purpose suffix.
5. `POST /api/index/bot-challenge {action, account, deviceId}` (signed) →
   solve altcha → `botProof`.
6. `POST /api/userInfo/doLogin {loginName, password, ggAuthCode, botProof}`
   → `token`; then `POST /api/auth/refresh-sign-key` for authed keys, then
   `POST /api/auth/device-proof/register {deviceId, publicKey}`.
7. Authenticated signed calls also carry `X-Device-Proof-Signature`
   (ECDSA P-256 over the 11-field canonical). On 401 the client refreshes
   the sign keys once and retries once.

Full details and every deviation from the original task text: `reports/diff.md`.

## The 20 checks

1 Config parses · 2 Schema (ajv strict) · 3 Enum sanity · 4 Canonical §4 vector
(byte-equal, Python cross-checked) · 5 Signature charset (43 chars, base64url) ·
6 Nonce uniqueness (1000/1000) · 7 AES-GCM roundtrip · 8 Device proof verify ·
9 Bot challenge (signed POST → challenge + solved) · 10 Device register ·
11 Signed `POST /index/token` · 12 `POST /index/newsAndRules` ·
13 `GET /indexCommunity/footer` · 14 Tampered signature → 403/40301 ·
15 Stale timestamp (−120 s) → non-200 · 16 Login → token ·
17 Authed `getUserInfo` username match · 18 Catalog probe (never 500) ·
19 Wallet address · 20 Public route manifest.

Note: `/index/token` does not enforce signatures/timestamps live, so checks
14–15 run against `/api/bff/cardInfoDb/queryNew`, which does (probed).

## Troubleshooting

- `40301 Invalid signature` — canonical mismatch. Compare
  `reports/last-canonical.txt` char-by-char (host casing, `/api` stripping,
  query encoding, body hash over the *encrypted* body are the usual suspects).
- `40303 Timestamp expired` — clock skew beyond tolerance; check the server
  `Date` offset printed at bootstrap.
- `40306 Invalid browser device proof` — endpoint requires an authenticated
  device-proof registration; complete login first.
- `401 Invalid token` — token missing/expired; the client refreshes keys
  once, then re-login is needed.
- `429` — exponential backoff (1 s/2 s/4 s, max 3) is built in.
- Non-JSON response — logged (first 200 chars) and treated as FAIL, never blind-parsed.
- Missing credentials — checks 10/12/16/17/19 FAIL with that reason until
  `CVV_USER`/`CVV_PASS` are set in `.env`.

## Security

- Never commit `.env` or `.device-key.json` (both gitignored; the device key
  is a private ECDSA key).
- Guest sign keys are short-lived and fetched per session — nothing is hardcoded.
- Downloaded site bundles used for research (`reports/index.js` etc.) are gitignored.
