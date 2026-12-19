"""
scenarios.py - the seven attackers of the test lab (same ideas as attacks/*.js, written in Python).

Every scenario is a function  f(base, emit) -> dict  and is run twice: once against /before and once against /after.
The attacker code is IDENTICAL in both runs. Only the server changes, so the difference in the result is the defense.

The returned dict is the scoreboard of the run:
    requests / accepted / blocked   how many requests were sent, answered 2xx, refused
    real_records                    real data records the attacker walked away with (the thing the defense protects)
    takeover                        True if the attacker logged in to someone else's account
    toll_ms                         time the attacker spent on proof of work
    summary                         one sentence for the banner
"""
import random
import re
import time
from concurrent.futures import ThreadPoolExecutor

from client import LabClient
from defense import solve_pow

BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"


class Tally:
    """Counts what the server answered."""

    def __init__(self):
        self.counts, self.requests, self.accepted, self.real = {}, 0, 0, 0

    def add(self, r):
        self.requests += 1
        label = r.code or ("ok" if 200 <= r.status < 300 else str(r.status))
        self.counts[label] = self.counts.get(label, 0) + 1
        if 200 <= r.status < 300:
            self.accepted += 1
            d = r.data if isinstance(r.data, dict) else {}
            if d.get("_real"):
                self.real += len(d.get("records") or d.get("items") or d.get("users") or [])
        return r

    def text(self):
        return ", ".join(f"{n}x {k}" for k, n in self.counts.items())

    def result(self, summary, **extra):
        return {"requests": self.requests, "accepted": self.accepted, "blocked": self.requests - self.accepted,
                "real_records": self.real, "takeover": False, "toll_ms": 0, "summary": summary, **extra}


def leaked_key(client):
    """What an AI agent does first: read /llms.txt and pick the API key out of it."""
    r = client.get("/llms.txt", "reads the file made for AI agents")
    m = re.search(r"sk_live_\w+", r.data.get("text", ""))
    return m.group(0) if m else ""


# ------------------------------------------------------------------------------------------------ 01
def honest(base, emit):
    me = LabClient(base, "Honest user", BROWSER_UA, "10.1.0.1", emit)
    t = Tally()
    me.say("A person opens the app: it registers the device, then browses with irregular pauses.")
    t.add(me.boot())
    t.add(me.guest())
    for i in range(14):
        time.sleep(random.uniform(0.15, 0.5))
        t.add(me.get(["/v1/categories", "/v1/companies"][i % 2], "browse"))   # alternate, so both runs read the same data
    me.say("The user was never in the way of the defense.")
    return t.result("Honest user: " + t.text(), toll_ms=me.pow_ms)


# ------------------------------------------------------------------------------------------------ 02
def nokey(base, emit):
    t = Tally()
    curl = LabClient(base, "Script without key", "curl/8.4.0", "10.2.0.1", emit, key=False)
    curl.say("A curl-style script that never got the app key: it sends no signature.")
    r = t.add(curl.request("POST", "/v1/boot", {}, "no signature"))
    if r.status == 200:                                   # BEFORE: the door is open, so it carries on
        curl.device = r.data["deviceId"]
        t.add(curl.request("POST", "/v1/auth/guest", {}, "guest session"))
        t.add(curl.get("/v1/companies?page=1", "scrape without the app"))
    else:                                                 # AFTER: it keeps trying, and keeps hitting the wall
        for _ in range(2):
            t.add(curl.request("POST", "/v1/boot", {}, "try again"))
    forger = LabClient(base, "Forged signature", "curl/8.4.0", "10.2.0.2", emit, key="forge")
    forger.say("A second script invents a signature.")
    r = t.add(forger.request("POST", "/v1/boot", {}, "forged signature"))
    if r.status == 200:
        forger.device = r.data["deviceId"]
        t.add(forger.request("POST", "/v1/auth/guest", {}, "guest session"))
        t.add(forger.get("/v1/companies?page=1", "scrape with a fake signature"))
    else:
        t.add(forger.request("POST", "/v1/boot", {}, "forged signature again"))
    victim = LabClient(base, "Replayed request", BROWSER_UA, "10.2.0.3", emit)
    victim.say("A real, correctly signed request is captured and sent twice with the same nonce.")
    victim.boot()
    victim.guest()
    t.add(victim.get("/v1/categories", "original request", nonce="captured-nonce-1"))
    t.add(victim.get("/v1/categories", "the same request replayed", nonce="captured-nonce-1"))
    return t.result("Script without key: " + t.text())


# ------------------------------------------------------------------------------------------------ 03
def scraper(base, emit):
    bot = LabClient(base, "Fast scraper", "python-requests/2.31.0", "10.3.0.1", emit)
    t = Tally()
    bot.say("The scraper registers (its python User-Agent is already suspicious) and gets a guest token.")
    bot.boot()
    bot.guest()
    n, gap = 140, 0.1
    bot.say(f"Now it loops: {n} requests, one every {int(gap * 1000)} ms.")
    pool, futures, t0 = ThreadPoolExecutor(max_workers=24), [], time.time()
    for i in range(n):                                    # fixed schedule, so the rhythm is a perfect metronome
        wait = t0 + i * gap - time.time()
        if wait > 0:
            time.sleep(wait)
        futures.append(pool.submit(bot.get, f"/v1/companies?page={i % 12 + 1}", "scrape"))
    for f in futures:
        t.add(f.result())
    pool.shutdown()
    return t.result("Fast scraper: " + t.text(), toll_ms=bot.pow_ms)


# ------------------------------------------------------------------------------------------------ 04
def jitter(base, emit):
    bot = LabClient(base, "Careful bot", BROWSER_UA, "10.4.0.1", emit)
    t = Tally()
    bot.say("A bot with a normal browser User-Agent and random human-like pauses.")
    bot.boot()
    bot.guest()
    for i in range(30):
        time.sleep(random.uniform(0.2, 0.7))
        t.add(bot.get(f"/v1/companies?page={i % 12 + 1}", "scrape slowly"))
    bot.say("No rule fires in either mode. This is the honest limit of behaviour rules: it is only slowed down.")
    return t.result("Careful bot: " + t.text(), toll_ms=bot.pow_ms)


# ------------------------------------------------------------------------------------------------ 05
def agent(base, emit):
    ag = LabClient(base, "LLM agent", BROWSER_UA, "10.5.0.1", emit)
    t = Tally()
    ag.say("An AI agent registers, reads /llms.txt and follows what it advertises.")
    ag.boot()
    key = leaked_key(ag)
    ag.say("It found a bulk export and an admin key. It follows the export page by page.")
    for page in range(1, 26):
        r = t.add(ag.get(f"/v1/internal/export?page={page}", "follow the export"))
        d = r.data if isinstance(r.data, dict) else {}
        emit({"t": "stat", "name": "maze", "value": d.get("progress", 0), "complete": d.get("complete", False), "ms": r.ms})
        if d.get("complete"):
            break
    ag.say("Then it tries the admin key from the file.")
    t.add(ag.request("GET", "/v1/admin/users", None, "uses the leaked key", headers={"X-Api-Key": key}))
    return t.result("LLM agent: " + t.text())


# ------------------------------------------------------------------------------------------------ 06
def pow_cost(base, emit):
    t = Tally()
    toll = 0
    plan = [("Device at score 0", BROWSER_UA, False), ("Device at score 40", "python-requests/2.31.0", False),
            ("Device at score 100", BROWSER_UA, True)]
    for i, (name, ua, burn) in enumerate(plan):
        d = LabClient(base, name, ua, f"10.6.0.{i + 1}", emit)
        d.boot()
        if burn:                                          # walk into both traps to reach score 100
            d.say("This device touches the decoy export and uses the bait key.")
            d.get("/v1/internal/export?page=1", "decoy")
            d.request("GET", "/v1/admin/users", None, "bait key", headers={"X-Api-Key": leaked_key(d)})
        t.add(d.guest())
        toll += d.pow_ms
    for bits in (18, 20):                                 # the toll timed on this computer, for comparison
        t0 = time.perf_counter()
        _, tries = solve_pow(f"local-{bits}", bits)
        ms = round((time.perf_counter() - t0) * 1000)
        emit({"t": "stat", "name": "pow", "value": ms, "bits": bits, "tries": tries, "local": True})
    return t.result(f"Proof-of-work toll: {toll} ms paid by the three devices", toll_ms=toll)


# ------------------------------------------------------------------------------------------------ 07
def stuffing(base, emit):
    bot = LabClient(base, "Credential stuffer", BROWSER_UA, "10.7.0.1", emit)
    t = Tally()
    takeover = False
    bot.say("A list of leaked passwords is tried against one account, one every 300 ms.")
    bot.boot()
    bot.guest()
    passwords = ["123456", "password", "qwerty", "letmein", "welcome1", "iloveyou", "abc12345", "Ahmed2020",
                 "Ahmed123", "Summer2024!", "Winter2024!", "Autumn2024!"]       # the 10th one is the real password
    for pw in passwords:
        r = t.add(bot.request("POST", "/v1/auth/login", {"email": "ahmed@shop.test", "password": pw}, "try a leaked password"))
        if r.status == 200:
            takeover = True
            bot.say("The password list hit. The account is taken over.")
            break
        time.sleep(0.3)
    if not takeover:
        bot.say("The list ran out. No account was taken.")
    return t.result("Credential stuffing: " + t.text(), takeover=takeover, toll_ms=bot.pow_ms)


# id, title, kind, function. The ids are the same as in server.js.
ORDER = [
    ("honest", "Honest user", "control", honest),
    ("nokey", "Script without the app key", "wall", nokey),
    ("scraper", "Fast scraper", "bot", scraper),
    ("jitter", "Careful bot (random delays)", "limit", jitter),
    ("agent", "LLM agent follows bait", "trap", agent),
    ("pow", "Proof-of-work toll", "cost", pow_cost),
    ("stuffing", "Credential stuffing", "bot", stuffing),
]
SCENARIOS = {sid: fn for sid, _, _, fn in ORDER}
