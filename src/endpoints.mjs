// Thin endpoint wrappers. Paths are /api-prefixed; canonical path strips /api inside client.
export async function getToken(client) {
  return client.signedRequest("POST", "/api/index/token", { token: "", body: {} });
}
export async function newsAndRules(client) {
  return client.signedRequest("POST", "/api/index/newsAndRules", { token: client.token || "", body: {} });
}
export async function footer(client) {
  // Live bundle: withToken:false, withSign:false (unsigned GET).
  return client.unsignedRequest("GET", "/api/indexCommunity/footer", { params: {} });
}
export async function community(client) {
  return client.signedRequest("GET", "/api/indexCommunity/get", { token: client.token || "" });
}
export async function botChallenge(client, { action = "login", account = "" } = {}) {
  // Live: signed+encrypted POST {action, account, deviceId}; solved client-side (altcha).
  return client.signedRequest("POST", "/api/index/bot-challenge", {
    token: "",
    body: { action, account: String(account || ""), deviceId: client.deviceId },
  });
}
export async function doLogin(client, botProof) {
  return client.login(botProof);
}
export async function getUserInfo(client) {
  return client.signedRequest("GET", "/api/userInfo/getUserInfo", { token: client.token });
}
export async function catalogQueryNew(client, body = {}) {
  return client.signedRequest("POST", "/api/bff/cardInfoDb/queryNew", { token: client.token || "", body });
}
export async function walletAddress(client) {
  return client.signedRequest("POST", "/api/bff/userWallet/getMyWalletAddress", { token: client.token, body: {} });
}
export async function routeManifestPublic(client) {
  // Live bundle: withToken:false, withSign:false (unsigned GET).
  return client.unsignedRequest("GET", "/api/pageRoutes/public/manifest", { params: {} });
}
export async function deviceProofRegister(client) {
  return client.registerDeviceProof();
}
