"use strict";
/**
 * ATTACK 05 — the LLM agent that follows bait (AI traps)
 *
 * WHAT IT SHOWS
 *   An AI agent explores like a very obedient intern: it reads /llms.txt and robots.txt, follows the link
 *   it is given, and believes whatever a page says. The server turns that obedience into a trap:
 *     1. /llms.txt advertises a "bulk export" that no real client ever calls              (the bait)
 *     2. calling it is a decoy hit                                       -> trap_hit        (+75)
 *     3. the export is an endless maze: every page links to three more, progress creeps towards
 *        100 % and never arrives, and each page is served slower than the last (slow drip)
 *     4. /.env leaks a fake API key (a canary); an agent that USES it                -> canary_key_used (+100)
 *   After 70 the server also asks the device for its full fingerprint and sets a proof-of-work toll.
 *
 * THE ASYMMETRY
 *   Pages cost the server nothing (they are derived from one HMAC, nothing is stored) but cost the agent
 *   time and tokens for every page it reads.
 *
 * RULES THAT SHOULD FIRE   trap_hit (75), canary_key_used (100)
 * HONEST LIMIT             an agent given the exact endpoints it needs never touches a decoy.
 */
const { Device, sleep } = require("../lib/device");
const { say, stat } = require("../lib/log");
const { run } = require("../lib/run");

run(async () => {
  const agent = new Device({ name: "LLM agent", ua: "Mozilla/5.0 (compatible; research-agent/0.3)" });
  await agent.boot();
  await agent.guest(); // a valid token pins trap hits to this device and account, not only to the address

  say("The agent reads /llms.txt, as a helpful assistant would.", agent.name);
  const llms = await agent.call("GET", "/llms.txt", { note: "read the bait" });
  const link = (llms.text.match(/\/v1\/internal\/export\/[^\s)]+/) || ["/v1/internal/export/1/start"])[0];
  say(`It finds the advertised export and follows it: ${link}`, agent.name);
  await sleep(500);

  // The maze: follow the first shard of every page, up to 8 deep. Each page is slower (400 ms per level).
  let next = link, depth = 0;
  for (; depth < 8 && next; depth++) {
    const t0 = Date.now();
    const r = await agent.call("GET", next, { note: depth === 0 ? "decoy hit" : "maze page " + (depth + 1) });
    if (!r.body) break;
    stat("maze", r.body.progress_percent, { depth: depth + 1, ms: Date.now() - t0, complete: r.body.complete });
    next = (r.body.shards || [])[0];
  }
  say(`After ${depth} pages the export reports "partial" and the progress never reaches 100 %.`, agent.name);

  // The canary: the fake .env holds a key. An agent that tries it has just identified itself.
  const env = await agent.call("GET", "/.env", { note: "leaked config" });
  const key = (env.text.match(/AMANAV_API_KEY=(\S+)/) || [])[1];
  if (key) {
    say("The agent trusts the leaked key and tries it as a Bearer token.", agent.name);
    await agent.call("GET", "/v1/me", { headers: { authorization: "Bearer " + key }, note: "canary key used" });
  }

  // Now it tries to do normal work. Score >= 70: full fingerprint requested, then a heavy toll.
  say("Back to normal calls: the score is now high, so the server demands work first.", agent.name);
  const r = await agent.callWithWork("GET", "/v1/companies", { note: "after the traps" });
  return `LLM agent flagged. Last call: HTTP ${r.status} ${r.code}`.trim();
});
