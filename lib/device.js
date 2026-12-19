"use strict";
/**
 * lib/device.js — a tiny "fake app" that talks to the REAL AMANAV backend over HTTP.
 *
 * WHY THIS FILE EXISTS
 *   Every attack needs to behave like a client. The backend talks to clients that
 *     (1) send the x-app-* headers and a request signature,
 *     (2) register a device with POST /v1/boot, and
 *     (3) for most routes hold a session token (a guest token is enough to browse).
 *   This file does those things once, so each attack script stays short and readable.
 *   It is an ordinary HTTP client. Nothing in the backend is modified or bypassed.
 *
 * WHICH WALL STOPS WHAT (the order of the real pipeline, backend/src/http.rs)
 *   size/type -> known route -> SIGNATURE -> device known -> rate limit -> session -> RISK GATE -> handler
 *   A script without the app key dies at the signature. A script that has the key (a modified app) gets
 *   further and meets the risk score. This demo shows both.
 */
// crypto is Node's built-in cryptography module (SHA-256, HMAC and random bytes).
const crypto = require("crypto");
const { BASE, appKey } = require("./config");
const { emit, say, stat } = require("./log");
const { solve } = require("./pow");

// Small helpers. sha256hex(s) = SHA-256 of a string as hex text. sleep(ms) = wait without blocking.
// rand(a, b) = a random number between a and b.
const sha256hex = (s) => crypto.createHash("sha256").update(s).digest("hex");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rand = (a, b) => a + Math.random() * (b - a);

/** A random private address, so each run is a "new visitor" and old scores cannot leak into it. */
const randomIp = () => `10.${Math.floor(rand(10, 250))}.${Math.floor(rand(1, 250))}.${Math.floor(rand(1, 250))}`;

/** The 21 client signals the backend expects (backend/src/fingerprint.rs, SIGNALS). */
function makeFingerprint(seed) {
  // install_id = random 32-hex "who am I" of one installation: the strongest signal.
  const install = sha256hex("install|" + seed).slice(0, 32);
  const h = (s) => sha256hex(s + seed).slice(0, 16);
  return {
    install_id: install, host_hash: h("host"), exe_hash: h("exe"), platform: "windows", os_version: "10.0.22631",
    abi: "windows_x64", cpu_cores: "8", screen_w: "1920", screen_h: "1080", pixel_ratio: "1.00", refresh_rate: "60.00",
    tz_name: "africa/cairo", tz_offset: "120", locale: "en_us", locales: "en_us", text_scale: "1.00", dark_mode: "false",
    a11y: "false", app_version: "1.0.0", app_build: "1", build_mode: "release",
  };
}

// Device is one fake app installation. Create it with new Device(...), call boot() once, then use call()
// or callWithWork() to send requests. The attack scripts differ only in HOW they use it.
class Device {
  /**
   * @param {object}  o
   * @param {string}  o.name    label shown in the demo UI
   * @param {string}  o.ua      the User-Agent it announces (the server scores known automation tools)
   * @param {boolean} o.signed  sign requests with the app key (true) or behave like a bare script (false)
   * @param {string}  o.ip      appears as the caller's address (honoured only from loopback when the backend
   *                            runs with PROXY_IP_HEADER; otherwise every request comes from 127.0.0.1)
   */
  constructor({ name, ua, signed = true, ip = randomIp() }) {
    this.name = name;
    this.ua = ua;
    this.signed = signed;
    this.ip = ip;
    // seed makes this device unique, so every run is a brand new visitor with its own fingerprint.
    this.seed = crypto.randomBytes(8).toString("hex");
    this.fp = makeFingerprint(this.seed);
    // deviceId is given by the server in boot(). access is the login token that guest() fills in.
    this.deviceId = "";
    this.access = "";
    this.count = 0; // requests sent so far (the UI shows it)
    // The signing key. A bare script (signed is false) has no key, so it cannot make a valid signature.
    this.key = signed ? appKey() : null;
    if (signed && !this.key) throw new Error("no app key found: set AMANAV_ENV_FILE or DEMO_APP_KEY (see README)");
  }

  /** Headers for one request. The signature binds method, path+query, time, nonce, device and body. */
  headers(method, pq, bodyText, extra = {}) {
    // Headers every request carries. x-forwarded-for is the fake client address (the backend reads it because
    // PROXY_IP_HEADER is set for the child process). The x-app-* headers say which app, version and signing key id (kid) we claim to be.
    const h = {
      "content-type": "application/json",
      "user-agent": this.ua,
      "x-forwarded-for": this.ip,
      "x-app-platform": "windows",
      "x-app-version": "1.0.0",
      "x-app-build": "1",
      "x-app-kid": "k1",
      ...extra,
    };
    // Add the device id and the login token once we have them.
    if (this.deviceId) h["x-device-id"] = this.deviceId;
    if (this.access) h["authorization"] = "Bearer " + this.access;
    // Signing. Only a client that knows the app key can make x-app-sig. msg is the exact text the backend rebuilds on its side:
    // version, method, path with query, timestamp, nonce, device id and a SHA-256 of the body.
    // HMAC-SHA256 with the app key turns it into the signature. The timestamp limits how old a request may be
    // and the nonce can be used only once, so a copied request is refused as a replay.
    if (this.signed && this.key) {
      const ts = String(Math.floor(Date.now() / 1000));
      const nonce = crypto.randomBytes(16).toString("base64url");
      const msg = `v1\n${method}\n${pq}\n${ts}\n${nonce}\n${this.deviceId}\n${sha256hex(bodyText)}`;
      h["x-app-ts"] = ts;
      h["x-app-nonce"] = nonce;
      h["x-app-sig"] = crypto.createHmac("sha256", this.key).update(msg).digest("hex");
    }
    return h;
  }

  /**
   * One HTTP request. Returns { status, body, text, code, error, ms }.
   * `code` is the backend's error code ("" when the request succeeded).
   * Every call is reported to the page as a "req" event, so the audience sees each request and the answer.
   */
  async call(method, pq, { body, headers, note, quiet, replayHeaders } = {}) {
    // Turn the body object into the exact text that is sent and signed. The signature covers these same bytes.
    const bodyText = body ? JSON.stringify(body) : "";
    const t0 = Date.now();
    // status 0 means there was no answer at all (a network error).
    let status = 0, text = "";
    try {
      // Send the request with fetch. replayHeaders lets test 2 resend OLD headers (same signature and nonce)
      // to show that replay protection works.
      const r = await fetch(BASE + pq, { method, headers: replayHeaders || this.headers(method, pq, bodyText, headers), body: bodyText || undefined });
      status = r.status;
      text = await r.text();
    } catch (e) {
      text = String(e && e.message);
    }
    // Try to read the answer as JSON. Backend errors look like { error: { code, message } }.
    // Decoy pages are plain text, so parsing may fail and that is fine.
    let json = null;
    try { json = JSON.parse(text); } catch { /* decoy pages are plain text */ }
    const error = json && json.error ? json.error : null;
    const code = error ? error.code : "";
    // Count the request and tell the page about it with a req event. quiet is for callers that do not want it shown.
    this.count++;
    if (!quiet) emit({ t: "req", actor: this.name, n: this.count, method, path: pq, status, code, ms: Date.now() - t0, note: note || "" });
    return { status, body: json, text, code, error, ms: Date.now() - t0 };
  }

  /** First call of every app launch: register the device and learn its id. */
  async boot(deep) {
    const r = await this.call("POST", "/v1/boot", { body: { fp: this.fp, deep: deep || {} }, note: deep ? "boot again, full fingerprint" : "register device" });
    if (r.status !== 200) throw new Error(`boot failed: HTTP ${r.status} ${r.code || r.text.slice(0, 80)}`);
    // Remember the id the server gave us. From now on it is sent in x-device-id and is part of every signature.
    this.deviceId = r.body.device_id;
    // Tell the page which "dev:<id>" in the backend's risk log belongs to this actor.
    emit({ t: "actor", name: this.name, deviceId: this.deviceId, ip: this.ip });
    return r;
  }

  /** Browse as a guest: gives a session token that can read the public catalogue. */
  async guest() {
    // A brand-new device is asked for a small proof of work (14 bits) on sensitive routes such as this one.
    const r = await this.callWithWork("POST", "/v1/auth/guest", { body: { fp: this.fp }, note: "guest session" });
    if (r.status === 200) this.access = r.body.access_token;
    return r;
  }

  /**
   * Like call(), but answers the server's challenge the way the real app does:
   *   - challenge_required + fp:true  -> the server wants the full device fingerprint first (score 70+)
   *   - challenge_required + bits     -> solve the proof of work and retry with the x-pow header
   * Emits a "stat" event with bits and solve time, which the page draws as the "toll" chart.
   */
  async callWithWork(method, pq, opts = {}) {
    let r = await this.call(method, pq, opts);
    // The server may ask for work more than once (first the fingerprint, then the proof of work),
    // so we loop for at most three rounds.
    for (let round = 0; round < 3 && r.code === "challenge_required"; round++) {
      // challenge = the string to hash. bits = how many zero bits are needed. fp = true when the server wants the full fingerprint instead.
      const { challenge, bits, fp } = r.error;
      if (fp) {
        say(`The server asks ${this.name} for its FULL fingerprint (score reached 70). The device re-sends it; the server seals it for an admin.`, this.name);
        await this.boot({ model: "DemoPC", os_name: "windows", cpu_threads: "8", ram_mb: "16384", host_name: "demo-" + this.seed.slice(0, 6) });
      } else {
        // Solve the puzzle locally. This burns CPU on purpose, that is the cost the defender wants the attacker to pay.
        const w = solve(challenge, bits);
        stat("pow", w.ms, { bits, tries: w.tries, actor: this.name });
        say(`${this.name} pays the toll: ${bits} bits = ${w.tries.toLocaleString()} hashes in ${w.ms} ms.`, this.name);
        // Retry the same request and attach the answer in the x-pow header.
        opts = { ...opts, headers: { ...(opts.headers || {}), "x-pow": w.header }, note: `retry with proof of work (${bits} bits)` };
      }
      r = await this.call(method, pq, opts);
    }
    return r;
  }
}

// Everything the attack scripts need from this file.
module.exports = { Device, sleep, rand, randomIp, sha256hex, BASE };
