"use strict";
/**
 * ATTACK 03 — the fast scraper (a script that has the app key and just loops)
 *
 * WHAT IT SHOWS
 *   The classic bot: a loop that fires a request every 100 ms. Two things betray it, and a third adds up:
 *     1. the User-Agent says "python-requests"                       -> automation_user_agent (+40) at boot
 *     2. more than 90 requests in 10 seconds                         -> burst                 (+25)
 *     3. 24 gaps in a row with almost no variation (a metronome)     -> machine_timing        (+20)
 *   As the score climbs, the server tightens the limits (tier 1: x0.5 rate, tier 2: proof of work on
 *   every call). This naive script never solves a challenge, so it just collects refusals.
 *
 * HOW THE RHYTHM IS KEPT PERFECTLY REGULAR
 *   Requests are scheduled at fixed times (t0 + i * 100 ms) and NOT awaited, so network delay cannot add
 *   randomness. That is what a well-written scraper loop looks like to the server.
 */
const { Device, sleep } = require("../lib/device");
const { say } = require("../lib/log");
const { run, Tally } = require("../lib/run");

run(async () => {
  const bot = new Device({ name: "Fast scraper", ua: "python-requests/2.31.0" });
  say("The scraper registers (its python User-Agent is already suspicious) and gets a guest token.", bot.name);
  await bot.boot();
  await bot.guest();

  const N = 140, GAP = 100; // 140 requests, one every 100 ms (10 per second)
  const tally = new Tally();
  const inflight = [];
  const t0 = Date.now();
  say(`Now it loops: ${N} requests, one every ${GAP} ms.`, bot.name);
  for (let i = 0; i < N; i++) {
    const wait = t0 + i * GAP - Date.now();
    if (wait > 0) await sleep(wait);
    inflight.push(bot.call("GET", "/v1/companies", { note: "scrape" }).then((r) => tally.add(r)));
  }
  await Promise.all(inflight);
  return "Fast scraper: " + tally.text();
});
