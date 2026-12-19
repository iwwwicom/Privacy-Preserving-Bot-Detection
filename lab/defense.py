"""
defense.py - the DEFENSE of the test lab (this is what turns "before" into "after").

It is a small Python copy of the ideas in the real backend (code/risk.rs, ratelimit.rs, http.rs):

  * request signing   every genuine app request carries an HMAC made with the app key
  * risk score        rules add points to a device / network address / account; points decay (12 h half-life)
  * tiers             the score decides the tier 0..4 (limits 30, 50, 70, 90)
  * rate limit        a token bucket whose size shrinks with the tier
  * proof of work     a "toll": find n so that SHA-256("challenge:n") starts with N zero bits
  * traps             bait paths and a canary key that no honest client ever uses

Only the Python standard library is used, so nothing has to be installed.
"""
import hashlib
import hmac
import secrets
import statistics
import time
from collections import deque

# ------------------------------------------------------------------------------------------ settings
APP_KEY = b"lab-app-key-not-a-real-secret"      # the secret baked into the genuine app (test value)
HALF_LIFE_S = 12 * 3600                          # a score halves every 12 hours
TIER_LIMITS = (30, 50, 70, 90)                   # score limits that start tier 1, 2, 3, 4
RATE_FACTOR = (1.0, 0.5, 0.3, 0.15, 0.05)        # the rate limit is multiplied by this, per tier
IP_CAP = 45                                      # an address score never passes 45 (many people share one address)

# rule name -> (points, cooldown in seconds). The cooldown stops one behaviour from scoring again and again.
RULES = {
    "automation_user_agent": (40, 3600),   # the User-Agent announces python, curl, headless ...
    "bad_signature": (20, 5),              # signed with the wrong key
    "replayed_request": (25, 5),           # same nonce used twice
    "burst": (25, 30),                     # more than 90 requests in 10 seconds
    "machine_timing": (20, 60),            # 24 gaps in a row with almost no variation
    "trap_hit": (75, 3600),                # asked for a decoy path
    "canary_key_used": (75, 3600),         # used the bait API key
    "wrong_credentials": (8, 0),           # a failed sign-in (small on purpose: people mistype)
    "bad_proof_of_work": (15, 5),          # wrong or reused proof of work
    "rate_limited": (3, 5),                # hit the rate limiter
}
AUTOMATION_UA = ("python", "curl", "wget", "headless", "scrapy", "httpclient", "bot")


def tier_of(score):
    """Tier 0..4 = how many of the limits 30, 50, 70, 90 the score has reached."""
    return sum(1 for t in TIER_LIMITS if score >= t)


def pow_need(tier, sensitive, new_device):
    """How many zero bits of proof of work this request must pay (0 = free)."""
    if tier == 0:
        return 14 if (sensitive and new_device) else 0   # only a brand new device on a sensitive route
    if tier == 1:
        return 16 if sensitive else 0
    return {2: 18, 3: 20, 4: 21}[tier]                   # every call


# ------------------------------------------------------------------------------------- signing
def sign(method, path, ts, nonce, device_id, body: bytes):
    """HMAC-SHA256 over the request, like the real app: v1 / method / path / ts / nonce / device / sha256(body)."""
    msg = "\n".join(["v1", method, path, ts, nonce, device_id, hashlib.sha256(body).hexdigest()])
    return hmac.new(APP_KEY, msg.encode(), hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------------- proof of work
def leading_zero_bits(digest: bytes):
    return len(digest) * 8 - int.from_bytes(digest, "big").bit_length()


def solve_pow(challenge, bits):
    """The CLIENT side: try n = 0, 1, 2 ... until SHA-256("challenge:n") has `bits` leading zero bits."""
    prefix = (challenge + ":").encode()
    sha = hashlib.sha256
    n = 0
    while leading_zero_bits(sha(prefix + str(n).encode()).digest()) < bits:
        n += 1
    return n, n + 1          # (answer, number of hashes tried)


class Pow:
    """The SERVER side: hands out signed challenges and checks the answers (one use each)."""

    def __init__(self):
        self.used = set()

    def issue(self, device_id, bits):
        body = f"{device_id}.{bits}.{int(time.time()) + 120}.{secrets.token_hex(4)}"
        mac = hmac.new(APP_KEY, body.encode(), hashlib.sha256).hexdigest()[:12]
        return f"{body}.{mac}"

    def check(self, challenge, n, device_id, bits):
        try:
            body, mac = challenge.rsplit(".", 1)
            dev, b, exp, _ = body.split(".")
            good_mac = hmac.compare_digest(mac, hmac.new(APP_KEY, body.encode(), hashlib.sha256).hexdigest()[:12])
            ok = (good_mac and dev == device_id and int(b) >= bits and int(exp) > time.time()
                  and challenge not in self.used
                  and leading_zero_bits(hashlib.sha256(f"{challenge}:{n}".encode()).digest()) >= int(b))
        except ValueError:
            return False
        if ok:
            self.used.add(challenge)
        return ok


# ------------------------------------------------------------------------------------ risk score
class Risk:
    """Keeps the scores and emits one event for every rule that fires (like the backend's RISK log line)."""

    def __init__(self, emit):
        self.emit = emit
        self.s = {}          # key -> (score, time of last change)
        self.fired = {}      # (key, rule) -> time it last fired
        self.times = {}      # device key -> recent request times, for the burst and timing rules

    def score(self, key, now):
        value, t = self.s.get(key, (0.0, now))
        return value * 0.5 ** ((now - t) / HALF_LIFE_S)       # exponential decay

    def add(self, keys, rule, now):
        points, cooldown = RULES[rule]
        for key in keys:
            if now - self.fired.get((key, rule), -1e9) < cooldown:
                continue
            self.fired[(key, rule)] = now
            new = min(IP_CAP if key.startswith("ip:") else 100, self.score(key, now) + points)
            self.s[key] = (new, now)
            self.emit({"t": "risk", "key": key, "points": points, "reason": rule, "score": round(new)})

    def seen_request(self, key, now):
        """Timing rules, checked on every request of a device."""
        q = self.times.setdefault(key, deque(maxlen=200))
        q.append(now)
        if sum(1 for x in q if now - x <= 10) > 90:
            self.add([key], "burst", now)
        if len(q) >= 25:
            ts = list(q)[-25:]
            gaps = [b - a for a, b in zip(ts, ts[1:])]
            mean = statistics.mean(gaps)
            if mean > 0 and statistics.pstdev(gaps) / mean < 0.2:   # a metronome: gaps almost identical
                self.add([key], "machine_timing", now)


# ----------------------------------------------------------------------------------- rate limit
class Buckets:
    """Token buckets. Capacity and refill speed are multiplied by the tier factor, so a risky client gets less."""

    def __init__(self):
        self.b = {}

    def allow(self, key, factor, capacity, rate, now):
        cap, speed = max(2.0, capacity * factor), rate * factor
        tokens, t = self.b.get(key, (cap, now))
        tokens = min(cap, tokens + (now - t) * speed)
        ok = tokens >= 1
        self.b[key] = (tokens - 1 if ok else tokens, now)
        return ok
