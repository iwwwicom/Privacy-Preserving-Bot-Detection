"""
client.py - a small HTTP client that behaves like the app (or like an attacker who copied it).

It prints nothing itself. Every request becomes an event that is handed to `emit`:
    req    one request and the answer      actor    "this device id belongs to this attacker"
    say    a sentence of narration          stat     a measured number (proof of work cost, maze progress)
The event shapes are the same ones the website already draws for the real backend.
"""
import http.client
import json
import secrets
import time
from urllib.parse import urlparse

from defense import sign, solve_pow


class Resp:
    def __init__(self, status, code, data, ms):
        self.status, self.code, self.data, self.ms = status, code, data, ms


class LabClient:
    def __init__(self, base, name, ua, ip, emit, key=True):
        u = urlparse(base)
        self.host, self.port, self.prefix = u.hostname, u.port, u.path.rstrip("/")
        self.name, self.ua, self.ip, self.emit = name, ua, ip, emit
        self.key = key          # True = has the app key and signs correctly, False = no signature, "forge" = wrong signature
        self.device, self.n, self.pow_ms = "", 0, 0

    def say(self, text):
        self.emit({"t": "say", "text": text, "actor": self.name})

    def request(self, method, path, body=None, note="", headers=None, nonce=None, solve=False):
        raw = json.dumps(body).encode() if body is not None else b""
        h = {"User-Agent": self.ua, "X-Forwarded-For": self.ip, "Content-Type": "application/json"}
        if self.device:
            h["X-Device"] = self.device
        ts, nonce = str(int(time.time() * 1000)), nonce or secrets.token_hex(8)
        if self.key:                                   # sign (correctly or with a forged value)
            sig = sign(method, path.split("?")[0], ts, nonce, self.device, raw) if self.key is True else "0" * 64
            h.update({"X-Ts": ts, "X-Nonce": nonce, "X-Sig": sig})
        h.update(headers or {})
        t0 = time.perf_counter()
        conn = http.client.HTTPConnection(self.host, self.port, timeout=120)
        conn.request(method, self.prefix + path, raw or None, h)
        r = conn.getresponse()
        text = r.read()
        conn.close()
        ms = round((time.perf_counter() - t0) * 1000)
        try:
            data = json.loads(text)
        except ValueError:
            data = {"text": text.decode(errors="replace")}
        resp = Resp(r.status, data.get("error", "") if isinstance(data, dict) else "", data, ms)
        self.n += 1
        self.emit({"t": "req", "actor": self.name, "n": self.n, "method": method, "path": path,
                   "status": r.status, "code": resp.code, "ms": ms, "note": note})
        if solve and resp.code == "challenge_required":    # pay the toll once, then retry
            t1 = time.perf_counter()
            answer, tries = solve_pow(data["challenge"], data["bits"])
            cost = round((time.perf_counter() - t1) * 1000)
            self.pow_ms += cost
            self.emit({"t": "stat", "name": "pow", "value": cost, "bits": data["bits"], "tries": tries, "actor": self.name})
            self.say(f"{self.name} pays the toll: {data['bits']} bits = {tries:,} hashes in {cost} ms.")
            return self.request(method, path, body, f"retry with proof of work ({data['bits']} bits)",
                                {**(headers or {}), "X-Pow": f"{data['challenge']}:{answer}"})
        return resp

    def get(self, path, note="", **kw):
        return self.request("GET", path, note=note, **kw)

    def boot(self):
        r = self.request("POST", "/v1/boot", {"fingerprint": "lab"}, "register device")
        if r.status == 200:
            self.device = r.data["deviceId"]
            self.emit({"t": "actor", "name": self.name, "deviceId": self.device, "ip": self.ip})
        return r

    def guest(self):
        return self.request("POST", "/v1/auth/guest", {}, "guest session", solve=True)
