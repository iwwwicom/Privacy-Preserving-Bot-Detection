"use strict";
/**
 * ATTACK 02 — a script that is not our app (the first wall: request signatures)
 *
 * WHAT IT SHOWS
 *   Every request from the real app carries x-app-sig = HMAC(app key, method, path, time, nonce, device, body).
 *   A curl/Python script has no app key, so the server refuses it before any business logic runs, and
 *   the refusal itself is scored. Three variants:
 *     a) no signature at all                 -> app_unverified  (rule bad_signature, +20)
 *     b) a signature made with the wrong key -> app_unverified  (bad_signature)
 *     c) a real signed request sent TWICE    -> replay          (rule replayed_request, +25)
 *
 * RULES THAT SHOULD FIRE   bad_signature (20), replayed_request (25)
 * HONEST LIMIT             a bot that extracted the key from the app passes this wall; the next attacks
 *                          show what stops it then.
 */
const crypto = require("crypto");
const { Device, sleep } = require("../lib/device");
const { say } = require("../lib/log");
const { run } = require("../lib/run");

run(async () => {
  // a) bare script: never signs
  const bare = new Device({ name: "curl script", ua: "curl/8.5.0", signed: false });
  say("A curl script calls the API without the app key.", bare.name);
  for (let i = 0; i < 3; i++) {
    await bare.call("GET", "/v1/companies", { note: "no signature" });
    await sleep(900);
  }

  // b) forged: signs with a made-up key
  const forged = new Device({ name: "forger", ua: "python-requests/2.31", signed: true });
  forged.key = crypto.randomBytes(32); // the attacker guesses a key
  say("A forger signs its requests, but with a key it made up.", forged.name);
  for (let i = 0; i < 2; i++) {
    await forged.call("GET", "/v1/companies", { note: "wrong key" });
    await sleep(900);
  }

  // c) replay: capture one valid signed request and send it again
  const victim = new Device({ name: "replayer", ua: "AMANAV/1.0 (Windows 10; x64)" });
  await victim.boot();
  const hdrs = victim.headers("GET", "/v1/categories", ""); // one signature, one nonce
  say("A replayer records one valid signed request and sends the identical bytes twice.", victim.name);
  await victim.call("GET", "/v1/categories", { replayHeaders: hdrs, note: "first use: accepted or auth-gated" });
  await sleep(600);
  await victim.call("GET", "/v1/categories", { replayHeaders: hdrs, note: "same nonce again: replay" });
  return "Unsigned and forged requests are refused as app_unverified; the replayed nonce is refused as replay.";
});
