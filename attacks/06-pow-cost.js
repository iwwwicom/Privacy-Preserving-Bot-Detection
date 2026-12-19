"use strict";
/**
 * ATTACK 06 — the toll: what proof of work costs at different suspicion levels
 *
 * WHAT IT SHOWS
 *   The same action (a sign-in attempt) is tried by three devices that the server trusts to different
 *   degrees. Each must solve a SHA-256 puzzle before the server even looks at the request.
 *
 *     device A  brand new, nothing suspicious   score  0   -> 14 bits   (new devices pay a small toll on sensitive routes)
 *     device B  announces a python User-Agent   score 40   -> 16 bits
 *     device C  also follows a decoy            score 100  -> 21 bits   (and is asked for its full fingerprint first)
 *
 *   Then the same solver is timed locally on 18 and 20 bits (made-up challenges, no server involved) to
 *   complete the curve. Every extra bit doubles the work, so cost grows exponentially with suspicion.
 *
 * READ THE CHART WITH CARE
 *   Times come from THIS computer and Node's SHA-256. A GPU or ASIC is far faster, which is why proof of
 *   work is never the only defence: it raises cost, and the limits and blocks do the rest.
 */
const crypto = require("crypto");
const { Device } = require("../lib/device");
const { say, stat } = require("../lib/log");
const { solve } = require("../lib/pow");
const { run } = require("../lib/run");

/** Try one sign-in with wrong credentials. The server first wants proof of work, then says "wrong". */
async function tryLogin(dev) {
  return dev.callWithWork("POST", "/v1/auth/password/login", {
    body: { identifier: "someone@example.com", password: "Passw0rd!" + Math.floor(Math.random() * 1e6), fp: dev.fp },
    note: "sign-in attempt",
  });
}

run(async () => {
  // A: ordinary new device
  const a = new Device({ name: "A: new device", ua: "AMANAV/1.0 (Windows 10; x64)" });
  await a.boot();
  say("Device A is brand new and looks normal. Score 0.", a.name);
  await tryLogin(a);

  // B: automation User-Agent at boot => automation_user_agent +40 => tier 1
  const b = new Device({ name: "B: python UA", ua: "python-requests/2.31.0" });
  await b.boot();
  say("Device B announces a python User-Agent. Score 40 (tier 1).", b.name);
  await tryLogin(b);

  // C: UA + decoy hit with a valid token => 40 + 75 => 100 => tier 4
  const c = new Device({ name: "C: python UA + trap", ua: "python-requests/2.31.0" });
  await c.boot();
  await c.guest();
  say("Device C also follows a decoy link. Score 100 (tier 4): the server wants its fingerprint, then 21 bits.", c.name);
  await c.call("GET", "/v1/internal/export/1/start", { note: "decoy hit" });
  await tryLogin(c);

  // The middle of the curve, measured locally.
  say("Same solver, timed locally for the tiers in between (no server involved).", "local");
  for (const bits of [18, 20]) {
    const w = solve("local." + bits + "." + crypto.randomBytes(8).toString("hex"), bits);
    stat("pow", w.ms, { bits, tries: w.tries, actor: "local benchmark", local: true });
  }
  return "Toll measured at 14, 16, 18, 20 and 21 bits.";
});
