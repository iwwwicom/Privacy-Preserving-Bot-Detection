"""
run_scenario.py - run ONE attacker against the test lab and print one JSON line per event.

    python lab/run_scenario.py scraper after
    python lab/run_scenario.py scraper before

The lab server is started inside this process on a free port, so nothing else has to be running and two
runs never share state. The website (server.js) starts this script for every button press in test mode, and
run_all.py starts it for the automatic before/after comparison.
"""
import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import server as lab_server  # noqa: E402
from scenarios import SCENARIOS  # noqa: E402


def main(sid, mode):
    if sid not in SCENARIOS or mode not in lab_server.LABS:
        sys.exit("usage: run_scenario.py <%s> <before|after>" % "|".join(SCENARIOS))
    lock, seen = threading.Lock(), []

    def emit(ev):
        ev.setdefault("at", int(time.time() * 1000))
        with lock:
            seen.append(ev)
            print(json.dumps(ev), flush=True)

    lab = lab_server.LABS[mode]
    lab.reset()
    srv = lab_server.make_server(0)                       # port 0 = any free port
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}/{mode}"

    # The defense writes its score changes into lab.events. This thread forwards them to the page as they happen.
    stop, sent = threading.Event(), [0]

    def pump():
        while True:
            with lab.lock:
                new = lab.events[sent[0]:]
                sent[0] += len(new)
            for ev in new:
                emit(ev)
            if stop.is_set():
                return
            time.sleep(0.08)

    pumper = threading.Thread(target=pump)
    pumper.start()
    result = SCENARIOS[sid](base, emit)
    time.sleep(0.3)
    stop.set()
    pumper.join()

    risks = [e for e in seen if e["t"] == "risk"]
    dev_scores = [e["score"] for e in risks if e["key"].startswith(("dev:", "usr:"))]
    result.update({
        "mode": mode, "max_score": max(dev_scores, default=0),
        "rules": sorted({e["reason"] for e in risks}),
    })
    emit({"t": "result", "data": result})
    emit({"t": "done", "result": result["summary"]})


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: run_scenario.py <scenario id> <before|after>")
    main(sys.argv[1], sys.argv[2])
