"use strict";
/**
 * ATTACK 04 — the careful bot (random delays, normal User-Agent) — THE HONEST LIMIT
 *
 * WHAT IT SHOWS
 *   A bot that waits a random, human-looking time between requests and announces a normal browser User-Agent
 *   triggers none of the behaviour rules: no burst, no metronome, no automation header.
 *   Expect a score of 0. The system does NOT stop it, and the lecture says so openly.
 *
 * WHY THAT IS STILL A WIN FOR THE DEFENDER
 *   It was forced to slow down from 10 requests per second to about 1. Scraping the same data now takes
 *   roughly ten times longer, and the slow, steady volume is visible in the logs. Detection that is
 *   cheap for us and expensive for them does not need to be perfect.
 *
 * RULES THAT SHOULD FIRE   none
 */
const { Device, sleep, rand } = require("../lib/device");
const { say } = require("../lib/log");
const { run, Tally } = require("../lib/run");

run(async () => {
  const bot = new Device({ name: "Careful bot", ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36" });
  say("A bot with random delays and a browser User-Agent.", bot.name);
  await bot.boot();
  await bot.guest();

  const tally = new Tally();
  const t0 = Date.now();
  for (let i = 0; i < 50; i++) {
    // Exponential-looking jitter: mostly short pauses, sometimes long ones, like a person.
    await sleep(150 + -Math.log(1 - Math.random()) * 600);
    tally.add(await bot.callWithWork("GET", i % 3 ? "/v1/companies" : "/v1/categories", { note: "scrape with jitter" }));
  }
  const secs = Math.round((Date.now() - t0) / 1000);
  say(`Done in ${secs} s without a single rule firing. The fast scraper needed 14 s for 140 requests; this one is ~${Math.round(50 / secs * 10) / 10} per second.`, bot.name);
  return "Careful bot: " + tally.text() + " (not stopped; slowed ~10x)";
});
