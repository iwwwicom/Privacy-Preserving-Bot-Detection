"use strict";
/**
 * public/modes.js - the mode bar and the "Before vs After" table. Loaded after app.js (server.js adds the tag).
 *
 * Modes:
 *   Real backend           the attacks hit your AMANAV backend (Node scripts)
 *   Test backend / Before  the attacks hit the small Python lab WITHOUT the defense
 *   Test backend / After   the same attacks hit the Python lab WITH the defense
 *
 * app.js does the drawing. This file only switches the mode on the server, rebuilds the attack cards for the new
 * mode (their "Replay recorded" buttons differ per mode) and shows the scoreboard of lab/run_all.py.
 * It uses these functions from app.js: resetRun(), loadStatus().
 */
(function () {
  const el = (id) => document.getElementById(id);
  let cur = "real", lastTest = "before", results = null, compareRunning = false;

  // ---- the bar, placed under the header
  const bar = document.createElement("div");
  bar.id = "modebar";
  bar.innerHTML = `
    <div class="seg"><b>Backend</b><button data-mode="real">Real backend</button><button data-mode="test">Test backend</button></div>
    <div class="seg" id="seg-test" hidden><b>Test lab</b><button data-mode="before">Before (no defense)</button><button data-mode="after">After (defense on)</button></div>
    <span id="modenote"></span>`;
  document.querySelector("header").after(bar);

  // ---- the before/after table, placed under the banner
  const cmp = document.createElement("div");
  cmp.className = "panel";
  cmp.id = "cmp";
  cmp.hidden = true;
  cmp.innerHTML = `<div class="top"><h2 style="margin:0">Before vs After <span class="hint">the same seven attackers against the lab without and with the defense</span></h2>
    <button id="cmpRun">Run full comparison</button><span id="cmpState" class="note"></span></div><div id="cmpTable"></div>`;
  el("banner").after(cmp);

  const NOTES = {
    real: "The attacks hit your real AMANAV backend. Everything you see is its own answer and risk score.",
    before: "The Python lab with NO defense. A normal shop API: nothing checks the app key, the rate, or the traps, so the attacks work.",
    after: "The same lab WITH the defense: signed requests, risk score, rate limits, proof of work, decoys and a canary key.",
  };

  function render() {
    const test = cur !== "real";
    bar.querySelectorAll("[data-mode]").forEach((b) => {
      const m = b.dataset.mode;
      b.classList.toggle("on", m === "real" ? !test : m === "test" ? test : m === cur);
    });
    el("seg-test").hidden = !test;
    el("modenote").textContent = NOTES[cur];
    cmp.hidden = !test;
    el("cmpRun").disabled = compareRunning;
    el("cmpState").textContent = compareRunning ? "running all 14 runs, about 30 seconds..." : results ? "last full run: " + results.generated : "not run yet";
    drawTable();
  }

  // One cell of the table: what the attacker got in that mode.
  const cell = (r) => `${r.accepted}/${r.requests} answered · ${r.real_records} real records${r.takeover ? " · <b>ACCOUNT TAKEN</b>" : ""}${r.mode === "after" ? " · score " + r.max_score : ""}`;
  function verdict(b, a, kind) {
    if (kind === "control") return a.accepted === a.requests ? ["Honest user never blocked", "good"] : ["Honest user blocked!", "bad"];
    if (kind === "cost") return ["Toll paid, scales with score", "good"];
    if (a.takeover !== b.takeover || a.real_records < b.real_records * 0.5 || (a.blocked > b.blocked + 2 && a.real_records < b.real_records)) return ["Defended", "good"];
    if (a.blocked > b.blocked) return ["Slowed", "same"];
    return ["Same (honest limit)", "same"];
  }
  function drawTable() {
    if (!results) { el("cmpTable").innerHTML = '<p class="note">Press "Run full comparison" to run all attackers against both versions.</p>'; return; }
    el("cmpTable").innerHTML = "<table><tr><th>Attacker</th><th>Before</th><th>After</th><th>Result</th></tr>" +
      results.scenarios.map((s) => { const [v, c] = verdict(s.before, s.after, s.kind);
        return `<tr><td>${s.title}</td><td class="bad">${cell(s.before)}</td><td>${cell(s.after)}</td><td class="${c}">${v}</td></tr>`; }).join("") + "</table>";
  }

  async function loadResults() {
    const r = await (await fetch("/api/results")).json();
    results = r.results; compareRunning = r.running; render();
  }

  async function setMode(m) {
    const r = await fetch("/api/mode/" + m, { method: "POST" });
    if (!r.ok) { el("banner").className = "banner"; el("banner").textContent = (await r.json()).error; return; }
    cur = m; if (m !== "real") lastTest = m;
    el("cards").innerHTML = "";           // app.js rebuilds the cards in loadStatus(), with this mode's recordings
    resetRun();
    el("banner").className = "banner"; el("banner").textContent = "Pick an attack on the left.";
    await loadStatus(); await loadResults();
  }
  bar.addEventListener("click", (e) => {
    const m = e.target.dataset && e.target.dataset.mode;
    if (!m) return;
    if (m === "test") setMode(cur === "real" ? lastTest : cur); else if (m !== cur) setMode(m);
  });
  el("cmpRun").onclick = async () => {
    const r = await fetch("/api/compare", { method: "POST" });
    if (!r.ok) { el("banner").textContent = (await r.json()).error; return; }
    compareRunning = true; render();
  };

  // The status pill belongs to app.js (it says "Backend running" there). In test mode say what is really running.
  const pill = el("status");
  new MutationObserver(() => {
    if (cur === "real") return;
    const want = cur === "before" ? "Test lab · BEFORE (no defense)" : "Test lab · AFTER (defense on)";
    if (pill.textContent !== want) { pill.className = "pill " + (cur === "before" ? "warn" : "ok"); pill.textContent = want; }
  }).observe(pill, { childList: true, characterData: true, subtree: true });

  // On load ask the server which mode it is in, then keep the table fresh.
  (async () => {
    const s = await (await fetch("/api/status")).json();
    cur = s.mode; if (cur !== "real") lastTest = cur;
    await loadResults();
    setInterval(async () => {
      const st = await (await fetch("/api/status")).json();
      if (st.mode !== cur) { cur = st.mode; render(); }
      if (compareRunning || st.compareRunning !== compareRunning) loadResults();
    }, 2500);
  })();
})();
