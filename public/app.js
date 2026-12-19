"use strict";
/**
 * public/app.js — the demo page.
 *
 * It does no detection of its own. It only DRAWS the events that server.js forwards:
 *   start / end   a run begins or finishes
 *   actor         "this device id belongs to this attacker" (so a risk line can be shown under the right name)
 *   risk          a line from the backend's own log: key, points, rule name, new score   <- the real score
 *   req           one HTTP request the attack sent and how the server answered
 *   stat          a measured number: proof-of-work cost, or a page of the endless export
 *   say           a sentence of narration from the attack script
 */
// $ is a short name for document.getElementById. For example $("gauges") returns the HTML element that has the id gauges.
const $ = (id) => document.getElementById(id);

/** What each scoring rule means (same names as RULES in backend/src/risk.rs). */
const WHY = {
  canary_key_used: "used the bait API key from the fake .env",
  trap_hit: "requested a decoy path no honest client ever calls",
  refresh_token_reuse: "used a refresh token twice (theft signal)",
  automation_user_agent: "announced a known automation tool (python, curl, headless...)",
  cloned_install_id: "same install id seen on different hardware",
  device_mismatch: "token used from a different device",
  many_new_devices: "many new devices from one address",
  replayed_request: "re-sent a signed request (same nonce)",
  burst: "more than 90 requests in 10 seconds",
  fingerprint_mismatch: "device facts do not match what was registered",
  bad_signature: "request not signed with the app key",
  machine_timing: "24 requests with metronome-regular gaps",
  id_enumeration: "many lookups of ids that do not exist",
  sustained_rate: "more than 600 requests in 5 minutes",
  bad_proof_of_work: "sent a wrong or reused proof of work",
  permission_probe: "tried something the account may not do",
  wrong_credentials: "failed sign-in (small on purpose: people mistype)",
  rate_limited: "hit the rate limiter",
  unknown_path: "asked for a path that does not exist",
  wrong_method: "used the wrong HTTP method",
};

/** What each tier does (backend/src/risk.rs: tier(), RATE_FACTOR, pow_need(), restricted()). */
const TIERS = [
  { name: "Tier 0", range: "under 30", eff: "Normal limits. New devices pay 14 bits on sensitive routes only." },
  { name: "Tier 1", range: "30-49", eff: "Rate limit x0.5. 16 bits on sensitive routes." },
  { name: "Tier 2", range: "50-69", eff: "Rate limit x0.3. 18 bits on every call." },
  { name: "Tier 3", range: "70-89", eff: "Flagged. Rate x0.15, 20 bits. Full fingerprint requested and sealed. OTP, uploads, new listings, orders closed." },
  { name: "Tier 4", range: "90+", eff: "Rate x0.05, 21 bits. Only sign-in, refresh and /me still work." },
];
// tierOf(score) counts how many of the limits 30, 50, 70 and 90 the score has reached. That count is the tier number, 0 to 4.
const tierOf = (s) => [30, 50, 70, 90].filter((t) => s >= t).length;

// Page state.
// actors maps a device id to the attacker name, so a risk line can be shown under the right label.
// gauges remembers the gauge that was drawn for each score key.
// The next line holds the run state: running (an attack is active), mode (spawned, attached or replay), counts (tally of outcomes),
// strip (requests so far), pow and maze (the data for the two charts).
const actors = {}; // deviceId -> name
const gauges = {}; // gauge key -> { mk, eff, score }
let running = false, mode = "unknown", counts, strip, pow, maze;

// resetRun() clears everything on screen and all the data before a new run starts.
function resetRun() {
  for (const id of ["gauges", "reasons", "reqs", "strip", "say", "tally"]) $(id).innerHTML = "";
  for (const k of Object.keys(gauges)) delete gauges[k];
  counts = {}; strip = 0; pow = []; maze = [];
  drawPow(); drawMaze();
  $("reqcount").textContent = ""; $("tiernote").textContent = ""; $("pownote").textContent = ""; $("mazenote").textContent = "";
}

// gaugeFor(key, label, note) returns the gauge of one score key (a device, the network address or the account)
// and creates it the first time. A gauge is a bar in five tier colours with a marker that shows the score.
function gaugeFor(key, label, note) {
  if (gauges[key]) return gauges[key];
  const el = document.createElement("div");
  el.className = "gauge";
  el.innerHTML = `<div class="name"><span>${label}</span><small>${note || ""}</small></div>
    <div class="bar"><i></i><i></i><i></i><i></i><i></i><div class="mk" style="left:0%">0</div></div><div class="eff"></div>`;
  $("gauges").appendChild(el);
  return (gauges[key] = { mk: el.querySelector(".mk"), eff: el.querySelector(".eff"), score: 0 });
}

// setScore(g, score) moves the marker to the score (0 to 100 percent of the bar), shows the number,
// and writes what the current tier does (rate limit, proof of work, closed routes).
function setScore(g, score) {
  g.score = score;
  g.mk.style.left = Math.min(100, score) + "%";
  g.mk.textContent = Math.round(score);
  const t = TIERS[tierOf(score)];
  g.eff.innerHTML = `<b>${t.name}</b> (${t.range}): ${t.eff}`;
}

/** A line from the backend's log. key looks like dev:dev_x, ip:<hash> or usr:usr_x. */
function onRisk(e) {
  // The key looks like kind:id. kind is dev (a device), ip (the network address) or usr (an account). Split it into those two parts.
  const [kind, id] = [e.key.split(":")[0], e.key.slice(e.key.indexOf(":") + 1)];
  let g;
  // Pick the gauge by kind. A device gauge uses the attacker name we learned from the actor event.
  if (kind === "dev") g = gaugeFor(e.key, actors[id] || "Device " + id.slice(0, 8), "device score");
  else if (kind === "ip") g = gaugeFor(e.key, "Network address", "capped at 45 when it counts: many people share one address");
  else g = gaugeFor(e.key, "Account", "follows the person across devices");
  // Move the marker, then add one line to the why-did-the-score-move feed.
  // It shows the points, the rule name and the plain-English meaning from WHY.
  setScore(g, e.score);
  const li = document.createElement("li");
  li.innerHTML = `<span class="plus">+${e.points}</span> <b>${e.reason}</b> ${WHY[e.reason] || ""} <small>&rarr; ${e.score} on ${kind === "dev" ? (actors[id] || "device") : kind === "ip" ? "address" : "account"}</small>`;
  $("reasons").prepend(li);
}

// onReq(e) shows one HTTP request in three places: a coloured square in the strip, the running tally of outcomes
// (for example 16x ok), and one text line in the request list.
function onReq(e) {
  strip++;
  // Square colour. No class means success (green). w (amber) means rate limited or challenge required, so the server asked for work.
  // b (red) means the request was refused.
  const cls = e.status >= 200 && e.status < 300 ? "" : e.status === 429 || e.code === "challenge_required" ? "w" : "b";
  // A request to a decoy path (.env, llms.txt, robots.txt or the internal export) gets its own trap colour t.
  const decoy = /^\/(\.env|llms|robots)|\/v1\/internal\//.test(e.path);
  const sq = document.createElement("i");
  sq.className = decoy ? "t" : cls;
  sq.title = `${e.method} ${e.path} -> ${e.status} ${e.code}`;
  $("strip").appendChild(sq);
  const label = e.code || (e.status >= 200 && e.status < 300 ? "ok" : e.status);
  counts[label] = (counts[label] || 0) + 1;
  $("tally").textContent = Object.entries(counts).map(([k, n]) => `${n}x ${k}`).join("   ");
  $("reqcount").textContent = strip + " sent";
  const d = document.createElement("div");
  d.className = "s" + String(e.status)[0];
  d.textContent = `${e.actor} ${e.method} ${e.path}  ${e.status} ${e.code} ${e.ms}ms ${e.note ? "- " + e.note : ""}`;
  $("reqs").prepend(d);
  // Keep only the latest 80 lines so the page stays fast.
  while ($("reqs").children.length > 80) $("reqs").lastChild.remove();
}

// ------------------------------------------------------------------------------------------------ charts
// drawPow() draws the proof-of-work toll chart as inline SVG. One bar per difficulty and the bar height is the solve time in milliseconds.
// Blue bars were solved for the real server and green bars were timed locally.
function drawPow() {
  const svg = $("powchart");
  // W and H are the size of the SVG. L and B are its left and bottom margins.
  const W = 420, H = 200, L = 38, B = 28;
  let s = `<line x1="${L}" y1="${H - B}" x2="${W - 8}" y2="${H - B}" stroke="#D9D4C7"/>`;
  if (!pow.length) { svg.innerHTML = s + `<text x="${L + 6}" y="90">run "Proof-of-work toll"</text>`; return; }
  // Sort by bits so the bars go from easy to hard. max sets the scale and bw is the bar width.
  const pts = [...pow].sort((a, b) => a.bits - b.bits);
  const max = Math.max(...pts.map((p) => p.ms), 50);
  const bw = Math.min(54, (W - L - 20) / pts.length - 10);
  pts.forEach((p, i) => {
    // h is the bar height scaled to the slowest time and x is the bar position.
    const h = Math.max(2, ((H - B - 22) * p.ms) / max), x = L + 10 + i * (bw + 10);
    s += `<rect x="${x}" y="${H - B - h}" width="${bw}" height="${h}" fill="${p.local ? "#9DB8A8" : "#1D4E89"}"/>`
      + `<text x="${x + bw / 2}" y="${H - B - h - 4}" text-anchor="middle">${p.ms} ms</text>`
      + `<text x="${x + bw / 2}" y="${H - 12}" text-anchor="middle">${p.bits} bits</text>`;
  });
  svg.innerHTML = s;
  $("pownote").textContent = "Blue: solved for the real server. Green: timed locally. Each extra bit doubles the work.";
}

// drawMaze() draws the endless export chart. The x axis is the page depth and the y axis is the progress the server reports.
// The red dashed line is 100 percent and the blue line never reaches it, because progress is depth divided by depth plus 8.
function drawMaze() {
  const svg = $("mazechart");
  const W = 420, H = 200, L = 38, B = 28;
  let s = `<line x1="${L}" y1="${H - B}" x2="${W - 8}" y2="${H - B}" stroke="#D9D4C7"/><line x1="${L}" y1="10" x2="${L}" y2="${H - B}" stroke="#D9D4C7"/>`
    + `<text x="4" y="16">100%</text><line x1="${L}" y1="14" x2="${W - 8}" y2="14" stroke="#B42318" stroke-dasharray="4 4"/>`;
  if (!maze.length) { svg.innerHTML = s + `<text x="${L + 6}" y="100">run "LLM agent follows bait"</text>`; return; }
  // n is the number of points on the x axis (at least 8 so the line has room to grow).
  // pt() converts one data point into an SVG coordinate.
  const n = Math.max(maze.length, 8);
  const pt = (m, i) => `${L + ((W - L - 14) * i) / (n - 1)},${H - B - ((H - B - 14) * m.p) / 100}`;
  s += `<polyline fill="none" stroke="#1D4E89" stroke-width="2.5" points="${maze.map((m, i) => pt(m, i)).join(" ")}"/>`;
  maze.forEach((m, i) => { s += `<circle cx="${pt(m, i).split(",")[0]}" cy="${pt(m, i).split(",")[1]}" r="3.5" fill="#1D4E89"/>`; });
  s += `<text x="${W / 2}" y="${H - 8}" text-anchor="middle">page depth (each page is served slower)</text>`;
  svg.innerHTML = s;
  const last = maze[maze.length - 1];
  $("mazenote").textContent = `After ${maze.length} pages: ${last.p}% and "complete" is still ${last.complete}. The server spent almost nothing; the agent spent ${maze.reduce((a, m) => a + m.ms, 0)} ms waiting.`;
}

// ------------------------------------------------------------------------------------------------ events
// handle(e) is the single place where every event from the server is processed.
// It looks at the event type e.t and calls the matching drawing function.
function handle(e) {
  switch (e.t) {
    case "start":
      resetRun(); running = true; mode = e.mode;
      $("banner").className = "banner running";
      $("banner").textContent = "Running: " + e.title;
      syncButtons();
      break;
    case "actor": actors[e.deviceId] = e.name; break;
    case "risk": onRisk(e); break;
    case "req": onReq(e); break;
    case "stat":
      if (e.name === "pow") { pow.push({ bits: e.bits, ms: e.value, local: !!e.local }); drawPow(); }
      if (e.name === "maze") { maze.push({ p: e.value, complete: e.complete, ms: e.ms }); drawMaze(); }
      break;
    case "say": {
      const li = document.createElement("li");
      li.innerHTML = (e.actor ? `<small>${e.actor}</small> ` : "") + e.text;
      $("say").prepend(li);
      break;
    }
    case "done":
      $("banner").className = "banner done"; $("banner").textContent = "Finished: " + e.result; break;
    case "end":
      running = false; syncButtons();
      // At the end of a run, if no gauge was ever drawn, explain why.
      // That is normal for the honest user and the careful bot, because no rule fired.
      if (!Object.keys(gauges).length) {
        $("tiernote").textContent = mode === "attached"
          ? "No live score feed: the backend was already running, so the demo cannot read its log. Stop the backend and restart the demo to see the scores."
          : "No risk lines arrived. Either nothing fired (that is the expected result for the honest user and the careful bot) or the backend log is not connected.";
      }
      break;
    default: break;
  }
}

// ------------------------------------------------------------------------------------------------ page
// status holds the answer of /api/status (backend mode, scenario list, which recordings exist).
let status = null;
// syncButtons() disables the Run buttons while an attack runs or the backend cannot be reached.
// The Stop button is enabled only while something is running.
function syncButtons() {
  document.querySelectorAll("[data-run]").forEach((b) => (b.disabled = running || !status || !status.alive));
  $("stop").disabled = !running;
}

// loadStatus() asks the server for its status and updates the pill at the top (backend running, attached or unreachable).
// The first time it also builds one card per scenario, with a Run button and, if a recording exists, a Replay button.
async function loadStatus() {
  status = await (await fetch("/api/status")).json();
  const p = $("status");
  p.className = "pill " + (status.alive ? (status.backend === "spawned" ? "ok" : "warn") : "bad");
  p.textContent = status.alive
    ? status.backend === "spawned" ? "Backend running · live risk feed on" : "Backend attached · no risk feed"
    : "Backend not reachable at " + status.base;
  $("feednote").textContent = status.backend === "attached"
    ? "Attached to a backend that was already running. Requests are shown, but the live score needs the demo to start the backend itself."
    : "";
  if (!$("cards").children.length) {
    for (const s of status.scenarios) {
      const c = document.createElement("div");
      c.className = "card";
      const rec = status.recordings.includes(s.id);
      c.innerHTML = `<span class="tag">${s.kind}</span><h3>${s.title}</h3><p>${s.blurb}</p>
        <button data-run="${s.id}">Run attack</button>${rec ? `<button class="alt" data-replay="${s.id}" title="Plays the last saved run of this attack">Replay recorded</button>` : ""}`;
      $("cards").appendChild(c);
    }
  }
  syncButtons();
}

// One click handler for all buttons (event delegation). A Run or Replay button carries data-run or data-replay with the scenario id.
// We POST to the server and show its error text if it refuses.
document.addEventListener("click", async (ev) => {
  const run = ev.target.dataset && ev.target.dataset.run;
  const rep = ev.target.dataset && ev.target.dataset.replay;
  if (run || rep) {
    const r = await fetch(`/api/${run ? "run" : "replay"}/${run || rep}`, { method: "POST" });
    if (!r.ok) { $("banner").className = "banner"; $("banner").textContent = (await r.json()).error; }
  }
});
// Stop and Clear buttons.
$("stop").onclick = () => fetch("/api/stop", { method: "POST" });
$("clear").onclick = () => { resetRun(); fetch("/api/clear", { method: "POST" }); $("banner").className = "banner"; $("banner").textContent = "Pick an attack on the left."; };

// Start up. Draw the empty screen, ask for the status now and every 5 seconds, then open the SSE stream.
// Each message from the server is one event object that handle() processes.
resetRun();
loadStatus();
setInterval(loadStatus, 5000);
const es = new EventSource("/api/events");
es.onmessage = (m) => handle(JSON.parse(m.data));
