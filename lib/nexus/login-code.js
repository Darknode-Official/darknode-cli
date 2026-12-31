"use strict";
// login-code — signs Nexus in with the one-time code from the Deck (Settings > Nexus CLI).
// The Darknode API trades the code for a key that belongs to this computer (darknode-web
// worker/nexus-key.js). The key answers two things: which plan this account is on, and the
// usage ping. It is not a Firebase sign-in and opens nothing else.
//
// The person can name this computer, so they can tell it apart in the Deck when they sign one
// out. The name goes to Darknode with the code, once they confirm it, and nowhere else: it is
// not saved here, printed, logged or put in the conversation a model reads.

const DEFAULT_API = "https://darknode-proxy.darknode-ai.workers.dev";
const WHERE = "Create one in the Deck (darknode.ai): Settings, Nexus CLI.";
const AGAIN = "Your saved Darknode sign-in no longer works, so it was removed. Sign in again with a new code from the Deck (darknode.ai): Settings, Nexus CLI. Then type /login <code>.";
const isKey = (v) => /^dnx_[A-Za-z0-9_-]{43}$/.test(String(v || ""));

// What the person pasted -> the code, or "". The Deck's copy button includes "/login ".
function cleanCode(v) {
  const c = String(v || "").trim().replace(/^\/?login\s+/i, "").replace(/[\s-]/g, "").toUpperCase();
  return /^[A-HJ-NP-Z2-9]{16}$/.test(c) ? c : "";
}

// One line of at most 40 characters, without control, invisible or text-direction characters.
// The server cleans it again (darknode-web worker/nexus-key.js).
const cleanName = (v) => Array.from(String(v == null ? "" : v).replace(/\s+/g, " ").replace(/[\p{C}\p{Zl}\p{Zp}]/gu, "").trim()).slice(0, 40).join("").trim();
const suggestName = (host) => { const n = cleanName(String(host || "").split(".")[0]); return /^localhost$/i.test(n) ? "" : n; };
const NAME_QUESTION = "Name this computer, so you can find it in the Deck when you sign one out. Change the suggestion, or clear it (Ctrl+U) for no name. Nothing is sent until you press Enter.";

// deps: { post(url, body) -> { status, json }, api, now, host, askName(suggestion) -> name, or null to cancel }
// Without askName (no terminal to ask in) no name is sent.
// -> the auth.json record. Throws an Error whose message can be shown as is.
async function signInWithCode(input, deps) {
  const code = cleanCode(input);
  if (!code) throw new Error("That is not a sign-in code. " + WHERE);
  const named = deps.askName ? await deps.askName(suggestName(deps.host)) : "";
  if (named == null) throw new Error("Sign-in cancelled. Nothing was sent.");
  const computer = cleanName(named);
  let r;
  try { r = await deps.post((deps.api || DEFAULT_API) + "/api/account/cli-login", computer ? { code, computer } : { code }); }
  catch (e) { throw new Error("Could not reach Darknode (" + ((e && e.message) || e) + "). Check your connection and try again."); }
  const a = r.json || {};
  if (r.status !== 200 || !isKey(a.key)) throw new Error(a.error || "Darknode could not sign you in (HTTP " + r.status + "). Try again in a moment.");
  return { key: a.key, email: a.email || "", name: a.name || "", ts: deps.now || Date.now() };
}

// The saved sign-in, or null. Anything saved without a Nexus key is an older sign-in that held
// Firebase tokens: it is overwritten at once with { again: true }, which carries no secret and
// makes Nexus ask for a new code (signInAgain below).
function readSignIn(read, write) {
  const a = read();
  if (a && isKey(a.key)) return a;
  if (a && !a.again) write({ again: true });
  return null;
}
const signInAgain = (read) => { const a = read(); return a && !isKey(a.key) ? AGAIN : ""; };

module.exports = { signInWithCode, cleanCode, cleanName, suggestName, NAME_QUESTION, readSignIn, signInAgain, isKey, WHERE, AGAIN, DEFAULT_API };
