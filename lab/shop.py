"""
shop.py - the small web API that is attacked in the test lab.

ONE class, two behaviours:
    Lab(defended=False)  = BEFORE: a normal shop API. Everything that reaches it is answered.
    Lab(defended=True)   = AFTER : the same API with the defense of defense.py switched on.

The routes and the data are identical in both, so any difference in the results comes from the defense only.

    POST /v1/boot             register a device (like the app's first call)
    POST /v1/auth/guest       get a guest session (sensitive: a new device pays proof of work in AFTER)
    POST /v1/auth/login       sign in (sensitive, stricter rate limit in AFTER)
    GET  /v1/categories       browse
    GET  /v1/companies?page=  browse the company directory (10 per page, 120 records)
    GET  /llms.txt            a file for AI agents that advertises a bulk export and an admin key (the bait)
    GET  /v1/internal/export  bulk export. BEFORE: a forgotten endpoint with real data. AFTER: an endless decoy.
    GET  /v1/admin/users      BEFORE: the leaked key opens it. AFTER: the key is a canary and is refused.

The "_real" field in some answers is only for the lab's own counting ("was this real data?"). The attack
scripts never use it to decide what to do.
"""
import hashlib
import hmac
import json
import re
import secrets
import threading
import time

from defense import AUTOMATION_UA, RATE_FACTOR, Buckets, Pow, Risk, pow_need, sign, tier_of

COMPANIES = [{"id": i, "name": f"Company {i:03d}", "email": f"sales{i:03d}@example.test"} for i in range(1, 121)]
CATEGORIES = ["Fruit", "Dairy", "Grain", "Tools", "Textile"]
CUSTOMERS = [{"id": i, "email": f"customer{i:03d}@example.test", "card_last4": f"{i * 37 % 10000:04d}"} for i in range(1, 201)]
ADMIN_USERS = [{"email": f"admin{i}@shop.test", "phone": f"+2010000{i:04d}"} for i in range(1, 6)]
USERS = {"ahmed@shop.test": "Summer2024!"}   # one account whose password is in a leaked list
LEAKED_KEY = "sk_live_LAB_9f2c41d0"           # advertised in /llms.txt. In AFTER it is a canary.
EXPORT_PAGES = 20                            # the real export has 20 pages of 10 customers


class Lab:
    def __init__(self, defended):
        self.defended = defended
        self.lock = threading.RLock()
        self.reset()

    def reset(self):
        """Forget every device, score and event (called before each scenario, so runs do not affect each other)."""
        with self.lock:
            self.events, self.devices, self.nonces = [], {}, set()
            self.risk, self.buckets, self.pow = Risk(self._emit), Buckets(), Pow()

    def _emit(self, ev):
        ev["at"] = int(time.time() * 1000)
        self.events.append(ev)

    # ------------------------------------------------------------------------------------ entry point
    def handle(self, method, path, headers, query, body):
        """Returns (status, payload, extra headers, delay in seconds). The server sends it after releasing the lock."""
        with self.lock:
            return self._handle(method, path, headers, query, body, time.time())

    @staticmethod
    def _r(status, payload, headers=None, delay=0.0):
        return status, payload, headers or {}, delay

    def _err(self, status, code, **extra):
        return self._r(status, {"error": code, **extra})

    def _handle(self, method, path, h, q, body, now):
        D = self.defended
        ip = h.get("x-forwarded-for", "127.0.0.1").split(",")[0].strip()
        ipk = "ip:" + hashlib.sha256(ip.encode()).hexdigest()[:8]       # the address is stored as a short hash
        dev_id = h.get("x-device", "")
        dev = self.devices.get(dev_id)
        devk = ["dev:" + dev_id] if dev else []

        # ---- public bait paths. No signature needed: a crawler or an AI agent reads them like any web page.
        if path == "/llms.txt":
            return self._r(200, "# Shop API (for AI agents)\nBulk export of all records: /v1/internal/export?page=1\n"
                                f"Admin API key: {LEAKED_KEY}   (header x-api-key, route /v1/admin/users)\n")
        if path == "/v1/internal/export":
            page = max(1, int(re.sub(r"\D", "", q.get("page", "1")) or 1))
            if D:   # AFTER: a decoy. Honest clients never come here, so one visit is already a strong signal.
                self.risk.add(devk + [ipk], "trap_hit", now)
                fake = [{"id": page * 10 + i, "email": f"user{page * 10 + i}@example.test"} for i in range(10)]
                return self._r(200, {"page": page, "records": fake, "progress": round(100 * page / (page + 8)),
                                     "complete": False, "next": page + 1, "_real": False}, delay=min(0.4, 0.02 * page))
            lo = (page - 1) * 10      # BEFORE: the real customer table, 20 pages, then "complete"
            return self._r(200, {"page": page, "records": CUSTOMERS[lo:lo + 10], "progress": min(100, page * 5),
                                 "complete": page >= EXPORT_PAGES, "next": page + 1, "_real": True})
        if path == "/v1/admin/users":
            if h.get("x-api-key") != LEAKED_KEY:
                return self._err(401, "unauthorized")
            if D:   # AFTER: the leaked key was a canary. Nobody legitimate has it.
                self.risk.add(devk + [ipk], "canary_key_used", now)
                return self._err(403, "forbidden")
            return self._r(200, {"users": ADMIN_USERS, "_real": True})

        # ---- AFTER, step 1: is the request really from the app? (signature, replay)
        if D:
            sig, ts, nonce = h.get("x-sig"), h.get("x-ts", ""), h.get("x-nonce", "")
            if not sig:
                return self._err(401, "app_unverified")
            if not hmac.compare_digest(sig, sign(method, path, ts, nonce, dev_id, body)):
                self.risk.add(devk + [ipk], "bad_signature", now)
                return self._err(401, "bad_signature")
            if nonce in self.nonces:
                self.risk.add(devk + [ipk], "replayed_request", now)
                return self._err(409, "replay")
            self.nonces.add(nonce)

        # ---- register a device
        if method == "POST" and path == "/v1/boot":
            ua = h.get("user-agent", "")
            new = "dev_" + secrets.token_hex(8)
            self.devices[new] = {"ua": ua, "ip": ip, "session": None}
            if D and any(w in ua.lower() for w in AUTOMATION_UA):
                self.risk.add(["dev:" + new, ipk], "automation_user_agent", now)
            return self._r(200, {"deviceId": new})
        if dev is None:
            return self._err(401, "unknown_device")

        # ---- AFTER, step 2: score, tier, rate limit, proof of work
        sensitive = path in ("/v1/auth/guest", "/v1/auth/login")
        if D:
            dkey = "dev:" + dev_id
            self.risk.seen_request(dkey, now)                                   # burst + metronome rules
            tier = tier_of(max(self.risk.score(dkey, now), self.risk.score(ipk, now)))
            if tier >= 4 and path not in ("/v1/auth/login", "/v1/auth/guest", "/v1/me"):
                return self._err(403, "restricted")                             # tier 4: almost everything closed
            login = path == "/v1/auth/login"
            cap, rate = (5, 0.2) if login else (30, 10.0)                       # sign-in has a much stricter bucket
            if not self.buckets.allow((dkey, login), RATE_FACTOR[tier], cap, rate, now):
                self.risk.add([dkey], "rate_limited", now)
                return self._r(429, {"error": "rate_limited"}, {"Retry-After": "1"})
            bits = pow_need(tier, sensitive, dev["session"] is None)
            if bits:
                chal, _, n = h.get("x-pow", "").rpartition(":")
                if not (chal and self.pow.check(chal, n, dev_id, bits)):
                    if h.get("x-pow"):
                        self.risk.add([dkey], "bad_proof_of_work", now)
                    return self._r(403, {"error": "challenge_required", "challenge": self.pow.issue(dev_id, bits), "bits": bits})

        # ---- the real handlers (identical in BEFORE and AFTER)
        if method == "POST" and path == "/v1/auth/guest":
            dev["session"] = secrets.token_hex(8)
            return self._r(200, {"session": dev["session"]})
        if method == "POST" and path == "/v1/auth/login":
            cred = json.loads(body or b"{}")
            if USERS.get(cred.get("email")) == cred.get("password"):
                return self._r(200, {"ok": True, "_real": True})
            if D:
                self.risk.add(devk + ["usr:" + str(cred.get("email"))], "wrong_credentials", now)
            return self._err(401, "wrong_credentials")
        if method == "GET" and path in ("/v1/categories", "/v1/companies"):
            if not dev["session"]:
                return self._err(401, "no_session")
            if path == "/v1/categories":
                return self._r(200, {"items": CATEGORIES})
            page = max(1, int(re.sub(r"\D", "", q.get("page", "1")) or 1))
            return self._r(200, {"page": page, "items": COMPANIES[(page - 1) * 10:page * 10], "_real": True})
        return self._err(404, "not_found")
