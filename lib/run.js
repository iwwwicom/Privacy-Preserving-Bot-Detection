"use strict";
/**
 * lib/run.js — wraps an attack so that a crash is reported to the page instead of silently dying,
 * and so every attack ends with exactly one "done" event.
 */
// emit sends one raw event and done sends the final event. Both come from lib/log.js.
const { emit, done } = require("./log");

// run(fn) starts one attack. fn is an async function that does the whole attack and returns a one-line result.
// On success we send a done event with that text and exit with code 0.
// On an error we say what went wrong, send a done event that starts with error, and exit with code 1.
// server.js sees the process end and closes the run on the page.
function run(fn) {
  fn().then(
    (result) => { done(result || "finished"); process.exit(0); },
    (e) => {
      emit({ t: "say", text: "Attack stopped: " + (e && e.message ? e.message : e), actor: "error" });
      done("error: " + (e && e.message ? e.message : e));
      process.exit(1);
    },
  );
}

/** Tally of HTTP outcomes, so each attack can finish with a one-line summary. */
class Tally {
  // by counts the outcomes. The key is the backend error code when there is one, otherwise the HTTP status.
  constructor() { this.by = {}; }
  // add(r) takes the result of Device.call() and counts it.
  add(r) { const k = r.code || r.status; this.by[k] = (this.by[k] || 0) + 1; }
  // text() makes a one-line summary such as 16x 200, 1x challenge_required.
  text() { return Object.entries(this.by).map(([k, n]) => `${n}x ${k}`).join(", "); }
}

// Export run and Tally so every attack script can use them.
module.exports = { run, Tally };
