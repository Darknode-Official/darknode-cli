"use strict";
// login-code — signs Nexus in with the one-time code from the Deck (Settings > Nexus CLI).
// The Darknode API trades the code for a five-minute token (darknode-web worker/cli-login.js),
// and Firebase trades that token for a sign-in that belongs to this computer.

const DEFAULT_API = "https://darknode-proxy.darknode-ai.workers.dev";
const WHERE = "Create one in the Deck (darknode.ai): Settings, Nexus CLI.";

// What the person pasted -> the code, or "". The Deck's copy button includes "/login ".
function cleanCode(v) {
  const c = String(v || "").trim().replace(/^\/?login\s+/i, "").replace(/[\s-]/g, "").toUpperCase();
  return /^[A-HJ-NP-Z2-9]{16}$/.test(c) ? c : "";
}

// deps: { post(url, body) -> { status, json }, apiKey, api, now }
// -> the auth.json record. Throws an Error whose message can be shown as is.
async function signInWithCode(input, deps) {
  const code = cleanCode(input);
  if (!code) throw new Error("That is not a sign-in code. " + WHERE);
  const post = async (url, body, who) => {
    try { return await deps.post(url, body); }
    catch (e) { throw new Error("Could not reach " + who + " (" + ((e && e.message) || e) + "). Check your connection and try again."); }
  };
  const r = await post((deps.api || DEFAULT_API) + "/api/account/cli-login", { code }, "Darknode");
  const a = r.json || {};
  if (r.status !== 200 || !a.token || !a.uid) throw new Error(a.error || "Darknode could not sign you in (HTTP " + r.status + "). Try again in a moment.");
  const f = await post("https://identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=" + encodeURIComponent(deps.apiKey), { token: a.token, returnSecureToken: true }, "Firebase");
  const t = f.json || {};
  if (f.status !== 200 || !t.idToken || !t.refreshToken) throw new Error("Firebase refused the sign-in (" + ((t.error && t.error.message) || "HTTP " + f.status) + "). The code is used up; create a new one and try again.");
  return { provider: "code", email: a.email || "", name: a.name || "", uid: a.uid, idToken: t.idToken, refreshToken: t.refreshToken, ts: deps.now || Date.now() };
}

module.exports = { signInWithCode, cleanCode, WHERE };
