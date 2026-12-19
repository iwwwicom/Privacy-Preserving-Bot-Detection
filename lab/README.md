# Test lab: before and after (Python)

A small second lab next to the live demo. It answers the project rule "show the result **before** and **after** the defense":

* **Before** is a normal shop API with no defense. The attacks work.
* **After** is the *same* API with the defense switched on. The *same* attacks are stopped, slowed or made expensive.

Only the Python standard library is needed. Nothing in this folder needs the real backend, the `lib/` folder or Node.

| File | What it is |
|---|---|
| `defense.py` | The defense: HMAC signing, risk score with 12 h decay, tiers, token-bucket rate limit, proof of work |
| `shop.py` | The API that is attacked. One class: `Lab(defended=False)` is Before and `Lab(defended=True)` is After |
| `server.py` | Runs the lab as a local HTTP server (`/before/...` and `/after/...`) on 127.0.0.1 |
| `client.py` | The HTTP client the attackers use (signs requests like the app) |
| `scenarios.py` | The seven attackers (same ideas as `attacks/*.js`). Identical code for Before and After |
| `run_scenario.py` | Runs one attacker against one version and prints one JSON event per line |
| `run_all.py` | Runs everything and writes `results.json` and `recordings/before` and `recordings/after` |
| `results.json` | The last comparison. The page reads it to fill the Before vs After table |

## Run it

```powershell
python lab\run_all.py
python lab\run_scenario.py scraper before
python lab\run_scenario.py scraper after
python lab\server.py
```

* `run_all.py` runs all 7 attackers against Before and After. It takes about 30 seconds and prints the comparison table.
* `run_scenario.py` runs one attacker on one version. The ids are honest, nokey, scraper, jitter, agent, pow and stuffing.
* `server.py` is optional. It serves the lab on port 5001 so you can try it with curl.

## The website

Start the page without the real backend:

```powershell
.\start-demo.ps1 -Mode after
```

Use `-Mode before` to start on the version without the defense. In the bar under the title, **Test backend** has a second switch **Before (no defense)** and **After (defense on)**. It shows the same seven cards, gauges and charts as the real backend mode. **Run full comparison** fills the Before vs After table.

If Python is not called `python`, set `$env:LAB_PYTHON = "py"` (or the full path) first.

Recordings of test runs are kept per mode in `recordings/before` and `recordings/after`, so **Replay recorded** works in each mode.

## What the results show

| Attacker | Before | After |
|---|---|---|
| Script without the app key | Answered, data copied | Refused at the first wall, the replay gets 409 |
| Fast scraper | All 140 requests served | Score passes 90, most requests hit a rate limit or a toll |
| LLM agent | Export completes, the leaked key opens the admin list | Endless decoy, the key is a canary, score 100 |
| Credential stuffing | The 10th password logs in | The sign-in limiter and the toll stop the list first |
| Careful bot | Not detected | Not detected (the honest limit) |
| Honest user | Never blocked | Never blocked, score 0 |

## Scope and limits

The lab is a Python model of the defense. It follows the ideas of the real backend files (`risk.rs`, `ratelimit.rs`, `http.rs`) but it is not that code, and some point values, cooldowns and bucket sizes are approximations. The shop data is made up. The `_real` field in some answers exists only so the lab can count what leaked, and the attackers never use it to decide anything.

All attacks run only against `127.0.0.1`. Nothing here touches a real or third-party system.
