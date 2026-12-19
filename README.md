# Bot detection live lab

A small web page with buttons. Each button launches a **real attack script** against the **real backend**
(its normal `.env`, no Docker, no separate database), and the page shows live what the backend does:
the risk score of every attacker, *why* the score moved, every request and answer, and the cost of the
proof of work.

**The backend is not modified.** The scripts only talk to it over HTTP, signing every request the way the
Flutter app does. Nothing in `backend/` is changed by this demo.

```
 Browser page  <--live events (SSE)-->  server.js (Node, :4000)  <--signed HTTP-->  Rust backend (:8080)
   buttons, gauges                       starts the attack scripts                    its normal .env
   why-feed, request strip               reads the backend's RISK log lines
```

---------------------------------------------------------------------------------------------------

## 1. What you need

| Thing | Why |
|---|---|
| Node.js 18 or newer (`node -v`) | runs the demo server and the attack scripts. **No `npm install` needed**: zero dependencies |
| Rust toolchain (`cargo`) | the demo starts the backend with `cargo run` |
| The backend folder with its `.env` | needs `APP_KEYS` (the demo reads the Windows app key from it to sign requests; it never prints it) and the database settings you already use |

Default backend folder: `C:\Users\Adam\source\repos\AMANAV\backend`. Use `-BackendDir` if yours is elsewhere.

## 2. Run it

1. **Stop your own backend** if it is running (Ctrl+C in its window), so the demo can start it itself and read
   its live risk log. If a backend is already listening on port 8080 the demo still works, but in
   "attached" mode: you see requests and answers, **not** the live scores.
2. Open PowerShell in this folder and run:

   ```powershell
   .\start-demo.ps1
   # or, if the backend lives somewhere else:
   .\start-demo.ps1 -BackendDir "D:\somewhere\backend"
   ```

3. The browser opens at <http://localhost:4000>. The first start compiles the backend, which can take a minute;
   the status pill at the top turns green ("Backend running, live risk feed on").
4. Press **Run attack** on a scenario and watch. **Stop** ends it, **Clear** wipes the screen.
5. Ctrl+C in the PowerShell window stops the demo **and** the backend it started.

The server sets `PROXY_IP_HEADER=x-forwarded-for` for the backend process it starts (an environment variable,
nothing is written to your `.env`). Each attack script sends its own fake IP, so one scenario's score does
not leak into the next through the shared address 127.0.0.1. If you start the backend yourself this is not
set, and then all scenarios share one IP score, which is capped at 45 by design.

## 3. The seven scenarios (suggested order for the lecture: 01, 03, 05, 06)

| # | Button | What it does | What to watch |
|---|---|---|---|
| 01 | Honest user | Registers a device, browses with irregular pauses | Score stays **0**. Only the one-time 14-bit toll for a new device |
| 02 | Script without the app key | curl-style calls, a forged signature, a replayed request | Refused as `app_unverified` / `replay`; `bad_signature +20`, `replayed_request +25` |
| 03 | Fast scraper | python User-Agent, a request every 100 ms | `automation_user_agent +40`, `machine_timing +20`, `burst +25`; then the tier rises and every call costs proof of work |
| 04 | Careful bot | Browser User-Agent, random pauses | **No rule fires.** This is the honest limit: it is only slowed (about 10x) |
| 05 | LLM agent | Reads `/llms.txt`, follows the endless export, trusts the leaked canary key | `trap_hit +75` on ip, device and account; the maze never reaches 100 %; the progress chart flattens |
| 06 | Proof-of-work cost | Devices at score 0, 40 and 100 pay the toll, plus a local 18 and 20 bit timing | 14, 16 and 21 bits with real hash counts and times |
| 07 | Credential stuffing | Wrong passwords every 300 ms | `wrong_credentials +8` each; then the sign-in limiter runs dry (429) |

**Replay recorded** replays a previous run from `recordings/` without touching the backend. Use it as a
fallback if the network or the backend is not available during the lecture. Run each scenario once before
the lecture so the recordings exist.

## 4. Run one attack without the page

The attack scripts are plain Node programs that print one JSON line per event. With the backend running:

```powershell
node attacks/03-fast-scraper.js
```

(Use `$env:BASE="http://127.0.0.1:8080"` to point at another address.) The page just displays these lines.

## 5. Code tour (what to explain, in this order)

| File | Question it answers |
|---|---|
| `lib/config.js` | Where is the backend, and where does the app key come from? |
| `lib/device.js` | How does a fake app behave like the real one? Fingerprint, HMAC signature on every request (`v1\nMETHOD\nPATH\nts\nnonce\ndeviceId\nsha256(body)`), and what it does on `challenge_required` |
| `lib/pow.js` | The proof-of-work solver: find `n` so that `SHA-256("challenge:n")` has N leading zero bits |
| `attacks/*.js` | One file per attacker; the comment at the top of each says what it simulates and which rules should fire |
| `server.js` | Starts the backend, runs an attack as a child process, parses the backend's `RISK <key> +<pts> <reason> -> <score>` lines, streams everything to the page, saves recordings |
| `public/app.js` | Gauges with tier bands, the "why did the score move" feed, the proof-of-work and maze charts |

Every file has comments written for the lecture.

## 5b. Other folders

* `code/` holds a read-only copy of only the backend files that implement the detection (`risk.rs`, `http.rs`,
  `ratelimit.rs`, `crypto.rs`), to show on screen. See `code/README.md`.
* `pictures/` holds the blue AASTMT logo, screenshots of the real-backend page (`demo-ui-*.png`) and of the test lab (`lab/`).

## 6. Things to know

* **It writes test data to the real database.** Each run creates fake devices, guest accounts and risk
  records in whatever database your backend's `.env` points to. The backend's retention rules clean them up
  (risk events after 90 days, guest accounts after 30), but if that is a database you care about, point
  `.env` at a test database first.
* Scores decay with a 12 hour half-life and are stored in the database, so a scenario run twice within a few
  hours starts a little above zero for the same device. Every run uses new devices, so this mainly affects
  the address score when `PROXY_IP_HEADER` is not set.
* Scenario 04 (careful bot) is **meant** to pass undetected. It is the honest limit of behaviour rules.
* Proof of work in scenario 06 at 21 bits takes several seconds on purpose.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `No .env in ...` | Pass `-BackendDir` with the folder that contains the backend's `.env` |
| Status pill stays grey or "down" | Look at the PowerShell window: `cargo` may still be compiling, or the backend failed to start (database or `.env` error) |
| "A backend is already listening on port 8080" | Stop it and run again for live scores, or continue in attached mode without them |
| `an attack is already running` (HTTP 409) | Press **Stop**, or wait for the current scenario to finish |
| Everything answers `app_unverified` | `APP_KEYS` in the `.env` has no `windows` key, or `DEMO_APP_KEY` is wrong |
| Port 4000 busy | `$env:PORT=4001; .\start-demo.ps1` |

Environment variables (all optional): `BACKEND_DIR`, `AMANAV_ENV_FILE`, `BACKEND_CMD` (default `cargo run --quiet`),
`NO_SPAWN=1` (never start the backend), `PORT`, `BASE`, `DEMO_APP_KEY`, `PROXY_IP_HEADER`.

---------------------------------------------------------------------------------------------------

## 8. Test lab (before / after) and the two modes

New in this folder: `lab/` (a Python test lab with a BEFORE version without defense and an AFTER version with it) and a
mode bar on the page: **Real backend** or **Test backend** (Before / After). Seven attackers run unchanged against both.

* `python lab\run_all.py` runs the full before/after comparison and writes `lab/results.json`.
* `$env:DEMO_MODE='after'; node server.js` starts the page directly in the test lab (no Rust backend needed).
* Full description: `lab/README.md`.

