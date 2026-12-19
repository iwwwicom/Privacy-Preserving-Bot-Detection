"use strict";
/**
 * lib/log.js — how an attack script talks to the demo page.
 *
 * Each attack prints ONE JSON object per line on stdout. server.js reads those lines and forwards them to the
 * browser. Because it is plain text you can also run any attack by hand and read it:
 *     node attacks/02-fast-scraper.js
 *
 * Event types:
 *   say   — a sentence for the narration panel ("the bot starts hammering /v1/companies")
 *   req   — one HTTP request and the server's answer (status, error code, time)
 *   stat  — a number worth drawing (e.g. proof-of-work bits and solve time)
 *   done  — the attack finished, with a one-line result
 */
// emit writes one event as ONE line of JSON on stdout and adds the current time as at.
// server.js reads these lines from the child process and forwards them to the page.
function emit(o) {
  process.stdout.write(JSON.stringify({ at: Date.now(), ...o }) + "\n");
}
// Short helpers for the three event types. say = a sentence for the narration panel.
// stat = a number worth drawing. done = the final one-line result.
const say = (text, actor) => emit({ t: "say", text, actor });
const stat = (name, value, extra) => emit({ t: "stat", name, value, ...extra });
const done = (result) => emit({ t: "done", result });
module.exports = { emit, say, stat, done };
