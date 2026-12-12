# Validation report

Mode: full live suite

| # | Check | Result | Detail |
|---|---|---|---|
| 1 | Config parses | PASS | JSON.parse OK |
| 2 | Schema validation | PASS | ajv strict, 0 errors |
| 3 | Enum sanity | PASS | theme=light-only locale=en_US currency=usdt within config.enums |
| 4 | Canonical vector | PASS | byte-equal to task §4; node sig ok; python(python) byte-identical |
| 5 | Signature charset | PASS | len=43 sig=qWzlKWVhdmxrF9osFBIDE2BG8hJJGmqZdsDF_OOMU74 |
| 6 | Nonce uniqueness | PASS | 1000 generated, 1000 unique |
| 7 | AES-GCM roundtrip | PASS | decrypt(encrypt(x))===x for request + resp purposes |
| 8 | Device proof | PASS | ECDSA P-256 verify OK pubkey=MFkwEwYHKoZIzj0CAQYIKoZI... |
| 9 | Bot challenge | PASS | 200 code=0 challenge present alg=PBKDF2/SHA-256 solved payload len=952 |
| 10 | Device register | FAIL | requires authenticated token (live contract); login not completed |
| 11 | Signed POST /api/index/token | PASS | HTTP 200 code=0 success |
| 12 | Signed POST /api/index/newsAndRules | FAIL | HTTP 401 code=401 Invalid token |
| 13 | GET /api/indexCommunity/footer | PASS | HTTP 200 code=0 data=object{serverTime,serverYear,zoneId,community} (live shape, see diff.md #13) |
| 14 | Tampered signature | PASS | HTTP 403 code=40301 msg=Invalid signature |
| 15 | Stale timestamp (-120s) | PASS | HTTP 403 code=40303 msg=Timestamp expired |
| 16 | Login | FAIL | missing CVV_USER/CVV_PASS in .env (check FAILs honestly, not stubbed) |
| 17 | Authed GET /api/userInfo/getUserInfo | FAIL | login not completed |
| 18 | Catalog probe /api/bff/cardInfoDb/queryNew | PASS | HTTP 403 code=40306 msg=Invalid browser device proof |
| 19 | Wallet /api/bff/userWallet/* balance | FAIL | login not completed |
| 20 | Route resolve /api/pageRoutes/public/manifest | PASS | HTTP 200 code=0 msg=success |

**15/20 PASS**
