"use strict";
/**
 * server.js — the demo controller. Run it with:  node server.js   (or start-demo.ps1)
 *
 * THE DEMO HAS TWO MODES (switch them with the buttons at the top of the page, or DEMO_MODE=before|after|real)
 *
 *   REAL BACKEND     the attacks (attacks/*.js, Node) hit your real AMANAV Rust backend, exactly as before.
 *   TEST BACKEND     the attacks (lab/scenarios.py, Python) hit a small local Python lab. It has two versions:
 *        BEFORE      the lab without any defense   -> the attacks succeed
 *        AFTER       the same lab with the defense -> the same attacks are stopped or made expensive
 *
 * WHAT IT DOES
 *   1. Serves the demo page (public/) at http://localhost:4000
 *   2. Knows the list of attacks. A button on the page asks it to RUN one; it starts that script as a child
 *      process (node for the real backend, python for the test lab) and forwards every JSON line the script
 *      prints to the browser (Server-Sent Events). Both kinds of script print the same event shapes, so the page
 *      draws them the same way.
 *   3. Real mode only: if this controller started the backend, it reads the backend's log lines
 *          RISK dev:dev_ab12 +25 burst -> 65
 *      and forwards them as "risk" events. That is the REAL score, straight from risk.rs.
 *      Test mode: the Python lab prints its own risk events.
 *   4. Saves every run to recordings/ (real) or recordings/before|after/ (test) so it can be replayed offline.
 *   5. Test mode: POST /api/compare runs lab/run_all.py (all attacks, before and after) and the page shows the table.
 *
 * WHAT IT DOES NOT DO
 *   It never changes the real backend's code, config or data directly. The attacks are ordinary HTTP clients.
 *
 * ENVIRONMENT (all optional)
 *   DEMO_MODE       real (default) | before | after   which mode the page starts in
 *   LAB_PYTHON      python command for the test lab   default: python (Windows) / python3
 *   BASE            backend URL                      default http://127.0.0.1:8080
 *   BACKEND_CMD     how to start the backend         default: cargo run --quiet   (in BACKEND_DIR)
 *   BACKEND_DIR     backend folder (has its .env)    default C:\Users\Adam\source\repos\AMANAV\backend
 *   NO_SPAWN=1      do not start the backend; attach to one that is already running (no live score feed)
 *   PORT            demo page port                   default 4000
 */
// Only Node built-in modules are used, so there is nothing to install.
const http = require("http");
const fs = require("fs");
const path = require("path");
const { spawn, spawnSync } = require("child_process");
const { BASE } = require("./lib/config");

const PORT = Number(process.env.PORT || 4000);
const BACKEND_DIR = process.env.BACKEND_DIR || "C:\\Users\\Adam\\source\\repos\\AMANAV\\backend";
const BACKEND_CMD = process.env.BACKEND_CMD || "cargo run --quiet";
// ROOT is the folder of this file. It is used to find public/, attacks/, lab/ and recordings/.
const ROOT = __dirname;

// ------------------------------------------------------------------------------------------------ the two modes
// mode is "real" (the AMANAV backend) or "before" / "after" (the Python test lab without / with the defense).
let mode = ["real", "before", "after"].includes(process.env.DEMO_MODE) ? process.env.DEMO_MODE : "real";
const isLab = () => mode !== "real";
// The test lab needs Python 3. Check once at start-up that the command works.
const PY = process.env.LAB_PYTHON || (process.platform === "win32" ? "python" : "python3");
const pyOk = (() => { try { return spawnSync(PY, ["--version"]).status === 0; } catch { return false; } })();
// Recordings of real runs stay in recordings/ (as before). Test-lab runs go to recordings/before and recordings/after.
const recDir = () => path.join(ROOT, "recordings", isLab() ? mode : "");

/** The attacks, in the order they are presented. `file` lives in attacks/ (real mode). The same ids exist in lab/scenarios.py. */
const SCENARIOS = [
  { id: "honest", file: "01-honest-user.js", title: "Honest user", kind: "control", blurb: "A person browsing with irregular pauses. Expected: score stays 0, no challenge." },
  { id: "nokey", file: "02-no-key-script.js", title: "Script without the app key", kind: "wall", blurb: "curl-style requests, a forged signature and a replayed request. Stopped at the first wall." },
  { id: "scraper", file: "03-fast-scraper.js", title: "Fast scraper", kind: "bot", blurb: "A loop firing every 100 ms with a python User-Agent. Burst, metronome timing, automation UA." },
  { id: "jitter", file: "04-jitter-bot.js", title: "Careful bot (random delays)", kind: "limit", blurb: "Normal User-Agent and human-like pauses. Not detected; the honest limit." },
  { id: "agent", file: "05-llm-agent.js", title: "LLM agent follows bait", kind: "trap", blurb: "Reads llms.txt, walks into the endless export, trusts a leaked key." },
  { id: "pow", file: "06-pow-cost.js", title: "Proof-of-work toll", kind: "cost", blurb: "Three devices at score 0, 40 and 100 pay 14, 16 and 21 bits; plus a local 18/20 bit timing." },
  { id: "stuffing", file: "07-credential-stuffing.js", title: "Credential stuffing", kind: "bot", blurb: "Leaked passwords against sign-in: low points per mistake, hard rate limit." },
];

// ---------------------------------------------------------------------------------------------------- event hub
// clients = every browser page that is connected right now (each one holds an open SSE stream).
// history = the latest events, so a page opened late still sees the current run.
// current = the attack that is running now, or null when nothing runs.
const clients = new Set();
const history = [];
let current = null; // { id, child, events: [] } while an attack runs
let compareRunning = false; // true while lab/run_all.py runs

/** Send one event to every connected page and remember it. */
function publish(ev) {
  ev.at = ev.at || Date.now();
  history.push(ev);
  if (history.length > 3000) history.shift();
  if (current) current.events.push(ev);
  const line = `data: ${JSON.stringify(ev)}\n\n`;
  for (const c of clients) c.write(line);
}

// ------------------------------------------------------------------------------------------------ the real backend
// backend = the child process if WE started the backend, otherwise null.
// backendMode says how we are connected: spawned (we started it), attached (it was already running) or down.
let backend = null;
let backendMode = "unknown"; // spawned | attached | down
let backendStarting = false;

/** Is something answering on BASE? /healthz is the backend's public health route. */
async function backendAlive() {
  try {
    const r = await fetch(BASE + "/healthz", { signal: AbortSignal.timeout(2000) });
    return r.status < 500;
  } catch { return false; }
}
/** Can the current mode run attacks? Real: the backend answers. Test lab: Python works. */
async function alive() { return isLab() ? pyOk : backendAlive(); }

/** Turn the backend's "RISK dev:x +25 burst -> 65" log line into an event. */
function parseRisk(line) {
  const m = /^RISK (\S+) \+([\d.]+) (\S+) -> (\d+)/.exec(line);
  if (!m) return null;
  return { t: "risk", key: m[1], points: Number(m[2]), reason: m[3], score: Number(m[4]) };
}

// Read a stream (stdout or stderr of a child process) and call onLine once for every COMPLETE line.
function pipeLines(stream, onLine) {
  let buf = "";
  stream.on("data", (d) => {
    buf += d.toString();
    let i;
    while ((i = buf.indexOf("\n")) >= 0) { onLine(buf.slice(0, i).replace(/\r$/, "")); buf = buf.slice(i + 1); }
  });
}

// Make sure a backend answers on BASE (real mode only; the test lab needs no backend).
// 1) If one already answers, attach to it (no live score feed because we do not own its log).
// 2) Otherwise start it ourselves with BACKEND_CMD, read its log lines, and wait until /healthz answers.
async function startBackend() {
  if (await backendAlive()) {
    backendMode = "attached";
    console.log("Backend already running at " + BASE + " -> attached (no live score feed; stop it and restart this demo to get one).");
    return;
  }
  if (process.env.NO_SPAWN) { backendMode = "down"; console.log("NO_SPAWN set and no backend at " + BASE); return; }
  console.log(`Starting the backend: ${BACKEND_CMD}   (in ${BACKEND_DIR})`);
  // PROXY_IP_HEADER is set for this child process ONLY. It makes the backend read the client IP from x-forwarded-for,
  // the way it does behind a real reverse proxy, so each attack script can send its own fake IP.
  backend = spawn(BACKEND_CMD, { cwd: BACKEND_DIR, shell: true, env: { ...process.env, PROXY_IP_HEADER: process.env.PROXY_IP_HEADER || "x-forwarded-for" } });
  const onLine = (line) => {
    const risk = parseRisk(line);
    if (risk) publish(risk);
    else if (line.trim() && !line.startsWith("{") && !line.startsWith("AUDIT ")) publish({ t: "backend", text: line.slice(0, 300) });
  };
  pipeLines(backend.stdout, onLine);
  pipeLines(backend.stderr, onLine);
  backend.on("exit", (code) => { publish({ t: "backend", text: "backend exited with code " + code }); backend = null; backendMode = "down"; });
  for (let i = 0; i < 240; i++) { // wait up to 4 minutes (a first build can be slow)
    if (await backendAlive()) { backendMode = "spawned"; console.log("Backend is up."); return; }
    await new Promise((r) => setTimeout(r, 1000));
  }
  console.log("Backend did not come up. See the messages above.");
}
/** Start the real backend once, the first time real mode is used. */
function ensureBackend() {
  if (backend || backendStarting || backendMode === "attached" || backendMode === "spawned") return;
  backendStarting = true;
  startBackend().finally(() => { backendStarting = false; });
}

// ------------------------------------------------------------------------------------------------ attacks
// Start one attack.
// Real mode: run attacks/<file>.js (Node) against the Rust backend.
// Test mode: run lab/run_scenario.py <id> <before|after> (Python) against the in-process test lab.
// Either way: forward every JSON line it prints, and when it ends save the run to the recordings folder.
function runScenario(id) {
  const sc = SCENARIOS.find((s) => s.id === id);
  if (!sc) return { error: "unknown scenario" };
  if (current || compareRunning) return { error: "an attack is already running" };
  const child = isLab()
    ? spawn(PY, [path.join(ROOT, "lab", "run_scenario.py"), id, mode], { cwd: ROOT, env: { ...process.env, PYTHONUNBUFFERED: "1", PYTHONIOENCODING: "utf-8" } })
    : spawn(process.execPath, [path.join(ROOT, "attacks", sc.file)], { cwd: ROOT, env: { ...process.env, BASE } });
  const runMode = mode, dir = recDir();
  current = { id, child, events: [] };
  publish({ t: "start", id, title: sc.title + (isLab() ? ` [test backend: ${runMode === "before" ? "BEFORE, no defense" : "AFTER, defense on"}]` : ""), kind: sc.kind, mode: isLab() ? "lab" : backendMode });
  // Every line the script prints is JSON. A line that is not JSON is shown as plain text.
  pipeLines(child.stdout, (line) => {
    try { publish(JSON.parse(line)); } catch { publish({ t: "backend", text: line.slice(0, 300) }); }
  });
  pipeLines(child.stderr, (line) => { console.log("script error: " + line); publish({ t: "backend", text: "script error: " + line.slice(0, 300) }); });
  child.on("exit", (code) => {
    if (code) publish({ t: "done", result: "the script stopped with an error (see the console window)" });
    // Give the backend a moment to print its last RISK lines, then close the run and save it.
    setTimeout(() => {
      publish({ t: "end", id });
      try {
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, id + ".json"), JSON.stringify({ id, savedAt: Date.now(), events: current.events }));
      } catch (e) { console.log("could not save recording: " + e.message); }
      current = null;
    }, isLab() ? 200 : 1200);
  });
  return { ok: true };
}

/** Play a saved run again with its original timing. Used when no backend is available. */
function replay(id) {
  if (current || compareRunning) return { error: "an attack is already running" };
  let rec;
  try { rec = JSON.parse(fs.readFileSync(path.join(recDir(), id + ".json"), "utf8")); } catch { return { error: "no recording for " + id }; }
  const sc = SCENARIOS.find((s) => s.id === id);
  current = { id, child: null, events: [] };
  publish({ t: "start", id, title: sc.title + " (recorded run)", kind: sc.kind, mode: "replay" });
  const t0 = rec.events[0] ? rec.events[0].at : 0;
  const evs = rec.events.filter((e) => e.t !== "start" && e.t !== "end");
  evs.forEach((e) => setTimeout(() => publish({ ...e, replayed: true }), Math.max(0, e.at - t0)));
  const last = evs.length ? evs[evs.length - 1].at - t0 : 0;
  setTimeout(() => { publish({ t: "end", id }); current = null; }, last + 600);
  return { ok: true };
}

/** Test mode: run every attacker against BEFORE and AFTER (lab/run_all.py). Takes about 30 seconds. */
function runCompare() {
  if (!pyOk) return { error: "Python was not found. Install Python 3 or set LAB_PYTHON." };
  if (current || compareRunning) return { error: "something is already running" };
  compareRunning = true;
  const child = spawn(PY, [path.join(ROOT, "lab", "run_all.py")], { cwd: ROOT, env: { ...process.env, PYTHONUNBUFFERED: "1", PYTHONIOENCODING: "utf-8" } });
  pipeLines(child.stdout, (l) => console.log("[compare] " + l));
  pipeLines(child.stderr, (l) => console.log("[compare] " + l));
  child.on("exit", () => { compareRunning = false; });
  return { ok: true };
}

// ------------------------------------------------------------------------------------------------ http
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".gif": "image/gif" };

// The web server. One handler routes by URL path.
// /api/events = live event stream, /api/status = state and scenario list, /api/run/ID = start an attack,
// /api/replay/ID = play a saved run, /api/stop and /api/clear = control buttons,
// /api/mode/real|before|after = switch mode, /api/results and /api/compare = the before/after table.
// Everything else is a static file from public/.
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  const json = (code, o) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(o)); };

  if (url.pathname === "/api/events") { // Server-Sent Events: the page keeps this open
    res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache", connection: "keep-alive" });
    for (const ev of history.slice(-400)) res.write(`data: ${JSON.stringify(ev)}\n\n`);
    clients.add(res);
    req.on("close", () => clients.delete(res));
    return;
  }
  // Status route. The page asks it for the mode, the backend state, the scenario list and which scenarios have a recording.
  if (url.pathname === "/api/status") {
    let rec = [];
    try { rec = fs.readdirSync(recDir()).filter((f) => f.endsWith(".json")).map((f) => f.replace(".json", "")); } catch { /* no recordings yet */ }
    return json(200, {
      mode, pyOk, compareRunning,
      base: isLab() ? `the built-in Python test lab (${mode})` : BASE,
      backend: isLab() ? "spawned" : backendMode, // "spawned" makes the page treat the risk feed as on; test mode always has one
      alive: await alive(), running: current ? current.id : null, scenarios: SCENARIOS, recordings: rec,
    });
  }
  // Mode route. Switches between the real backend and the two test-lab versions. Not while an attack runs.
  if (req.method === "POST" && url.pathname.startsWith("/api/mode/")) {
    const m = url.pathname.split("/").pop();
    if (!["real", "before", "after"].includes(m)) return json(400, { error: "mode must be real, before or after" });
    if (current || compareRunning) return json(409, { error: "wait for the running attack to finish (or press Stop)" });
    mode = m;
    history.length = 0;
    if (m === "real") ensureBackend();
    return json(200, { ok: true, mode });
  }
  // Before/after scoreboard written by lab/run_all.py.
  if (url.pathname === "/api/results") {
    let results = null;
    try { results = JSON.parse(fs.readFileSync(path.join(ROOT, "lab", "results.json"), "utf8")); } catch { /* not run yet */ }
    return json(200, { running: compareRunning, results });
  }
  if (req.method === "POST" && url.pathname === "/api/compare") {
    const r = runCompare();
    return json(r.error ? 409 : 200, r);
  }
  // Run route. Starts a scenario, but only if the current mode can run (real: backend answers; test: Python works).
  if (req.method === "POST" && url.pathname.startsWith("/api/run/")) {
    const id = url.pathname.split("/").pop();
    const r = (await alive()) ? runScenario(id) : { error: isLab() ? "Python was not found. Install Python 3 or set LAB_PYTHON." : "the backend is not answering at " + BASE };
    return json(r.error ? 409 : 200, r);
  }
  if (req.method === "POST" && url.pathname.startsWith("/api/replay/")) {
    const r = replay(url.pathname.split("/").pop());
    return json(r.error ? 409 : 200, r);
  }
  if (req.method === "POST" && url.pathname === "/api/stop") {
    if (current && current.child) current.child.kill();
    return json(200, { ok: true });
  }
  if (req.method === "POST" && url.pathname === "/api/clear") { history.length = 0; return json(200, { ok: true }); }

  // Static files. path.normalize plus the startsWith check stop path traversal outside public/.
  let p = path.normalize(path.join(ROOT, "public", url.pathname === "/" ? "index.html" : url.pathname));
  if (!p.startsWith(path.join(ROOT, "public"))) { res.writeHead(403); return res.end(); }
  fs.readFile(p, (err, data) => {
    if (err) { res.writeHead(404); return res.end("not found"); }
    // The mode bar lives in modes.js / modes.css. They are added to the page here, so index.html and app.js stay untouched.
    if (path.basename(p) === "index.html") {
      data = Buffer.from(data.toString().replace("</head>", '<link rel="stylesheet" href="modes.css">\n</head>').replace("</body>", '<script src="modes.js"></script>\n</body>'));
    }
    res.writeHead(200, { "content-type": MIME[path.extname(p)] || "application/octet-stream" });
    res.end(data);
  });
});

// Listen on 127.0.0.1 only, so other computers cannot reach the demo. Then start (or attach to) the backend if real mode.
server.listen(PORT, "127.0.0.1", () => {
  console.log(`Demo page:  http://localhost:${PORT}   (mode: ${mode}${pyOk ? "" : "; Python NOT found, test lab disabled"})`);
  if (mode === "real") ensureBackend();
});

/** Stop what we started. `shell: true` means the backend is a grandchild, so on Windows kill the whole tree. */
function shutdown() {
  if (backend) {
    if (process.platform === "win32") spawn("taskkill", ["/pid", String(backend.pid), "/T", "/F"]);
    else backend.kill();
  }
  setTimeout(() => process.exit(0), 300);
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
