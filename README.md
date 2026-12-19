# Bot detection live lab

Web Security (CCY4104), 12th project: privacy-preserving bot detection.

A small web page with buttons. Each button launches an attack script and the page shows live what the defense does: the risk score of every attacker, why the score moved, every request and answer, and the cost of the proof of work.

The page has **two modes**, chosen with the bar under the title:

| Mode | What the attacks hit | Needs |
|---|---|---|
| **Test backend** | A small Python shop API that has two versions, **Before** (no defense) and **After** (defense on). The same seven attackers run against both. | Node 18+ and Python 3 only |
| **Real backend** | The real AMANAV Rust backend, using its own `.env` | Node, Rust (`cargo`), the backend folder and its `.env` |

```
 Browser page  <--live events (SSE)-->  server.js (Node, :4000)
   buttons, gauges                         |
   why-feed, request strip                 |-- Test backend: lab/ (Python) with /before and /after
                                           |-- Real backend: attacks/ (Node) -> signed HTTP -> Rust backend (:8080)
```

All attacks run only against your own machine (127.0.0.1). Nothing here touches a real or third-party system.

---------------------------------------------------------------------------------------------------

## 1. What is in this folder

| Path | What it is |
|---|---|
| `server.js`, `public/` | The website and its server. Needed in both modes |
| `start-demo.ps1` | Starts the website. `-Mode before` or `-Mode after` for the test backend, no switch for the real backend |
| `lab/` | The Python test backend (before and after) and its attackers. See `lab/README.md` |
| `attacks/` | The seven Node attack scripts for the real backend |
| `lib/` | Helpers that `server.js` and every file in `attacks/` load. **Needed, do not delete it** |
| `RealBackEndCode-snap/` | A read-only copy of the backend files that implement the detection, for showing on screen |
| `recordings/` | Saved runs for the **Replay recorded** button. Real runs in the top folder, test runs in `before/` and `after/` |
| `pictures/` | The logo and screenshots of the page, real backend (`demo-ui-*.png`) and test backend (`lab/`) |
| `report/` | The project report (Word and PDF) |

## 2. What you need

| Thing | Test backend | Real backend(private Github and invite needed to be given) |
|---|---|---|
| Node.js 18 or newer (`node -v`) | yes, no `npm install` needed | yes |
| Python 3 (`python --version`) | yes, standard library only | no |
| Rust toolchain (`cargo`) | no | yes, the demo starts the backend with `cargo run` |
| The AMANAV backend folder with its `.env` | no | yes, it needs `APP_KEYS` (the demo reads the Windows app key to sign requests and never prints it) and your database settings |

## 3. Run the test backend (no real backend needed)

Open PowerShell in this folder and run:

```powershell
.\start-demo.ps1 -Mode after
```

Use `-Mode before` to start on the version without the defense. You can switch between them on the page.

Without PowerShell, run these two lines instead:

```powershell
$env:DEMO_MODE = "after"
node server.js
```

The browser opens at <http://localhost:4000>. In the bar under the title choose **Test backend**, then **Before (no defense)** or **After (defense on)**.

* Press **Run attack** on a scenario and watch. **Stop** ends it and **Clear** wipes the screen.
* Press **Run full comparison** to run all seven attackers against both versions. It takes about 30 seconds and fills the **Before vs After** table.
* If Python is not called `python` on your machine, set `$env:LAB_PYTHON = "py"` (or the full path) before starting.

To run the comparison without the page:

```powershell
python lab\run_all.py
```

## 4. Run the real backend(only if you have it)

1. **Stop your own backend** if it is running (Ctrl+C in its window), so the demo can start it and read its live risk log. If a backend is already listening on port 8080 the demo still works in "attached" mode. You see requests and answers but **not** the live scores.
2. Open PowerShell in this folder and run:

   ```powershell
   .\start-demo.ps1
   ```

   If the backend lives somewhere else, run this instead:

   ```powershell
   .\start-demo.ps1 -BackendDir "D:\somewhere\backend"
   ```

   The default backend folder is `C:\Users\Adam\source\repos\AMANAV\backend`.
3. The browser opens at <http://localhost:4000>. The first start compiles the backend, which can take a minute. The status pill at the top turns green ("Backend running, live risk feed on").
4. Press **Run attack** on a scenario and watch.
5. Ctrl+C in the PowerShell window stops the demo **and** the backend it started.

The backend is not modified. The scripts only talk to it over HTTP, signing every request the way the Flutter app does.

The server sets `PROXY_IP_HEADER=x-forwarded-for` for the backend process it starts. This is an environment variable and nothing is written to your `.env`. Each attack script sends its own fake IP, so one scenario's score does not leak into the next through the shared address 127.0.0.1. If you start the backend yourself this is not set, and then all scenarios share one IP score, which is capped at 45 by design.

**Replay recorded** replays a previous run from `recordings/` without touching any backend. Use it as a fallback if the backend is not available during the lecture. It works in every mode.

## 5. The seven scenarios

The same seven exist in both modes. Suggested order for the lecture is 01, 03, 05, 06.

| # | Button | What it does | What to watch |
|---|---|---|---|
| 01 | Honest user | Registers a device, browses with irregular pauses | Score stays **0**. Only the one-time 14-bit toll for a new device |
| 02 | Script without the app key | curl-style calls, a forged signature, a replayed request | Refused as `app_unverified` and `replay`. `bad_signature +20`, `replayed_request +25` |
| 03 | Fast scraper | python User-Agent, a request every 100 ms | `automation_user_agent +40`, `machine_timing +20`, `burst +25`. Then the tier rises and every call costs proof of work |
| 04 | Careful bot | Browser User-Agent, random pauses | **No rule fires.** This is the honest limit. It is only slowed |
| 05 | LLM agent | Reads `/llms.txt`, follows the endless export, trusts the leaked canary key | `trap_hit +75` and `canary_key_used +75`. The export never completes |
| 06 | Proof-of-work cost | Devices at score 0, 40 and 100 pay the toll, plus a local 18 and 20 bit timing | Real hash counts and times. Each extra bit doubles the work |
| 07 | Credential stuffing | Leaked passwords against sign-in | `wrong_credentials +8` each. Then the sign-in limiter runs dry (429) |

### What the test backend shows

| Attacker | Before (no defense) | After (defense on) |
|---|---|---|
| Script without the app key | Answered, data copied | Refused at the first wall, the replay gets 409 |
| Fast scraper | All 140 requests served | Score passes 90, most requests hit a rate limit or a toll |
| LLM agent | Export completes, the leaked key opens the admin list | Endless decoy, the key is a canary, score 100 |
| Credential stuffing | The 10th password logs in | The sign-in limiter and the toll stop the list first |
| Careful bot | Not detected | Not detected (the honest limit) |
| Honest user | Never blocked | Never blocked, score 0 |

The test backend is a Python model of the defense. It follows the ideas of the real backend files in `RealBackEndCode-snap/` but it is not that code, and its point values are approximations. Use the real backend mode to measure the real implementation.

## 6. Run one attack without the page

Real backend, with the backend running (the scripts are plain Node programs that print one JSON line per event):

```powershell
node attacks/03-fast-scraper.js
```

Use `$env:BASE = "http://127.0.0.1:8080"` to point at another address.

Test backend (ids are honest, nokey, scraper, jitter, agent, pow, stuffing):

```powershell
python lab\run_scenario.py scraper before
python lab\run_scenario.py scraper after
```

## 7. Code tour (what to explain, in this order)

| File | Question it answers |
|---|---|
| `lab/defense.py` | What is the defense? HMAC signing, risk score with decay, tiers, token-bucket rate limit, proof of work |
| `lab/shop.py` | How is one API both Before and After? `Lab(defended=False)` and `Lab(defended=True)` |
| `lab/scenarios.py` | What do the seven attackers do? Identical code for Before and After |
| `lab/run_all.py` | How is the comparison run and recorded? |
| `lib/config.js` | Where is the real backend, and where does the app key come from? |
| `lib/device.js` | How does a fake app behave like the real one? Fingerprint, HMAC signature on every request (`v1\nMETHOD\nPATH\nts\nnonce\ndeviceId\nsha256(body)`), and what it does on `challenge_required` |
| `lib/pow.js` | The proof-of-work solver: find `n` so that `SHA-256("challenge:n")` has N leading zero bits |
| `attacks/*.js` | One file per attacker. The comment at the top of each says what it simulates and which rules should fire |
| `server.js` | Serves the page, switches modes, runs an attack as a child process (Node or Python), parses the backend's `RISK <key> +<pts> <reason> -> <score>` lines, streams everything to the page, saves recordings |
| `public/app.js`, `public/modes.js` | Gauges with tier bands, the "why did the score move" feed, the charts, and the mode bar with the Before vs After table |

Every file has comments written for the lecture.

## 8. Things to know

* **The real backend mode writes test data to the real database.** Each run creates fake devices, guest accounts and risk records in whatever database your backend's `.env` points to. The backend's retention rules clean them up (risk events after 90 days, guest accounts after 30). If that is a database you care about, point `.env` at a test database first. The test backend writes nothing to disk except recordings.
* Scores decay with a 12 hour half-life. On the real backend they are stored in the database, so a scenario run twice within a few hours starts a little above zero for the same device. Every run uses new devices, so this mainly affects the address score when `PROXY_IP_HEADER` is not set.
* Scenario 04 (careful bot) is **meant** to pass undetected. It is the honest limit of behaviour rules.
* Proof of work at 21 bits takes several seconds on purpose.

## 9. Troubleshooting

| Symptom | Fix |
|---|---|
| `No .env in ...` | Real mode only. Pass `-BackendDir` with the folder that contains the backend's `.env`, or use `-Mode after` to skip the real backend |
| Run buttons are grey in test mode | Python 3 was not found. Install it or set `$env:LAB_PYTHON` |
| Status pill stays grey or "down" (real mode) | Look at the PowerShell window. `cargo` may still be compiling, or the backend failed to start (database or `.env` error) |
| "A backend is already listening on port 8080" | Stop it and run again for live scores, or continue in attached mode without them |
| `an attack is already running` (HTTP 409) | Press **Stop**, or wait for the current scenario to finish |
| Everything answers `app_unverified` (real mode) | `APP_KEYS` in the `.env` has no `windows` key, or `DEMO_APP_KEY` is wrong |
| Port 4000 busy | `.\start-demo.ps1 -Mode after -Port 4001` |

Environment variables (all optional): `DEMO_MODE` (`real`, `before` or `after`), `LAB_PYTHON`, `BACKEND_DIR`, `AMANAV_ENV_FILE`, `BACKEND_CMD` (default `cargo run --quiet`), `NO_SPAWN=1` (never start the backend), `PORT`, `BASE`, `DEMO_APP_KEY`, `PROXY_IP_HEADER`.
