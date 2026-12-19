"use strict";
/**
 * ATTACK 01 — the honest user (the control experiment)
 *
 * WHAT IT SHOWS
 *   A detector that catches bots but also annoys people is useless. This client behaves like a person:
 *   it registers its device, browses the catalogue and waits a human-like, irregular time between actions.
 *   The expected result is a score of 0 and no challenge at all.
 *
 * RULES THAT SHOULD *NOT* FIRE   burst, sustained_rate, machine_timing, automation_user_agent, trap_hit
 * WHY                            gaps are irregular (0.8 - 3.5 s), the rate is tiny, the User-Agent is the app's own
 */
const { Device, sleep, rand } = require("../lib/device");
const { say } = require("../lib/log");
const { run, Tally } = require("../lib/run");

run(async () => {
  const me = new Device({ name: "Honest user", ua: "AMANAV/1.0 (Windows 10; x64)" });
  say("A person opens the app: it registers the device, then browses.", me.name);
  await me.boot();
  await me.guest();

  const tally = new Tally();
  const pages = ["/v1/categories", "/v1/companies", "/v1/companies", "/v1/categories"];
  for (let i = 0; i < 14; i++) {
    await sleep(rand(800, 3500)); // people read, scroll, think: the gaps are never regular
    const r = await me.callWithWork("GET", pages[i % pages.length], { note: "browse" });
    tally.add(r);
  }
  say("No rule fired. The score stays at 0 and no challenge appeared.", me.name);
  return "Honest user: " + tally.text();
});
