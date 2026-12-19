"""
run_all.py - ONE command for the whole test lab.

    python lab/run_all.py

Runs all seven attackers against BEFORE and AFTER (a few at a time), then writes:
    lab/results.json                    the before/after scoreboard (the website reads it)
    recordings/before/<id>.json         one recording per run, so the website can "Replay recorded" in test mode
    recordings/after/<id>.json
"""
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from scenarios import ORDER  # noqa: E402


def run_one(mode, sid, title, kind):
    p = subprocess.run([sys.executable, os.path.join(HERE, "run_scenario.py"), sid, mode],
                       capture_output=True, text=True, encoding="utf-8", timeout=300)
    events = [json.loads(l) for l in p.stdout.splitlines() if l.startswith("{")]
    result = next((e["data"] for e in events if e["t"] == "result"), None)
    if result is None:
        raise SystemExit(f"{mode}/{sid} failed:\n{p.stderr[-800:]}")
    start = {"t": "start", "id": sid, "title": title, "kind": kind, "mode": "lab", "at": events[0]["at"] - 1}
    end = {"t": "end", "id": sid, "at": events[-1]["at"] + 50}
    rec_dir = os.path.join(ROOT, "recordings", mode)
    os.makedirs(rec_dir, exist_ok=True)
    with open(os.path.join(rec_dir, sid + ".json"), "w", encoding="utf-8") as f:
        json.dump({"id": sid, "savedAt": int(time.time() * 1000), "events": [start] + events + [end]}, f)
    return mode, sid, result


def main():
    t0 = time.time()
    jobs = [(m, sid, title, kind) for sid, title, kind, _ in ORDER for m in ("before", "after")]
    print(f"Running {len(jobs)} runs (7 attackers x before/after) ...", flush=True)
    with ThreadPoolExecutor(max_workers=4) as pool:
        done = list(pool.map(lambda j: run_one(*j), jobs))
    table = {}
    for mode, sid, result in done:
        table.setdefault(sid, {})[mode] = result
    out = {"generated": time.strftime("%Y-%m-%d %H:%M:%S"),
           "scenarios": [{"id": sid, "title": title, "kind": kind, **table[sid]} for sid, title, kind, _ in ORDER]}
    with open(os.path.join(HERE, "results.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(f"\n{'attacker':<30}{'BEFORE (no defense)':<44}AFTER (defense on)")
    cell = lambda r: (f"{r['accepted']}/{r['requests']} ok, {r['real_records']} real records"
                      + (", ACCOUNT TAKEN" if r["takeover"] else "") + (f", score {r['max_score']}" if r["mode"] == "after" else ""))
    for s in out["scenarios"]:
        print(f"{s['title']:<30}{cell(s['before']):<44}{cell(s['after'])}")
    print(f"\nDone in {time.time() - t0:.0f} s. Results: lab/results.json")


if __name__ == "__main__":
    main()
