"use strict";
/**
 * ATTACK 07 — credential stuffing (many wrong passwords against sign-in)
 *
 * WHAT IT SHOWS
 *   An attacker replays leaked email/password pairs against the sign-in route. Three layers answer:
 *     1. a new device must first pay proof of work on the sign-in route (sensitive class)
 *     2. every wrong password is "wrong_credentials": only +8 points, because real people mistype
 *     3. the rate limiter on the sign-in class refills very slowly per device, so after ~20 attempts the
 *        server answers 429 rate_limited, which itself adds points (rule rate_limited)
 *   Lesson: low-weight signals plus hard limits beat one big blunt rule, and nobody is banned for a typo.
 *
 * RULES THAT SHOULD FIRE   wrong_credentials (8, once per 5 s), rate_limited (8, once per 30 s)
 */
const { Device, sleep } = require("../lib/device");
const { say } = require("../lib/log");
const { run, Tally } = require("../lib/run");

run(async () => {
  const bot = new Device({ name: "Stuffer", ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0" });
  await bot.boot();
  say("The attacker starts replaying leaked passwords, one every 300 ms.", bot.name);

  const tally = new Tally();
  for (let i = 0; i < 28; i++) {
    const r = await bot.callWithWork("POST", "/v1/auth/password/login", {
      body: { identifier: `victim${i % 4}@example.com`, password: "leaked-" + i + "-" + Math.floor(Math.random() * 1e5), fp: bot.fp },
      note: "leaked pair #" + (i + 1),
    });
    tally.add(r);
    if (r.status === 429) { say("429: the sign-in limiter has run dry for this device.", bot.name); }
    await sleep(300);
  }
  return "Credential stuffing: " + tally.text();
});
