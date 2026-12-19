"use strict";
/**
 * lib/config.js — where the demo finds the backend and the app signing key.
 *
 * The AMANAV backend only trusts requests signed with the app key (APP_KEYS in backend/.env). A real attacker
 * does NOT have that key; one who unpacked the app might. The demo therefore has two kinds of client:
 *   - "signed"   : uses the key, like a modified copy of the app (what most scenarios use, so the request
 *                  gets past the first wall and the scoring behind it can be seen)
 *   - "unsigned" : no key, like a curl script (scenario 02: stopped at the first wall)
 * The key is read from backend/.env at start-up and is never printed or sent to the browser.
 */
const fs = require("fs");
const path = require("path");

// BASE is the address of the backend. The default is the local backend on port 8080.
const BASE = process.env.BASE || "http://127.0.0.1:8080";

/** Path of the backend's .env. Override with AMANAV_ENV_FILE if your repo lives somewhere else. */
const ENV_FILE = process.env.AMANAV_ENV_FILE || "C:\\Users\\Adam\\source\\repos\\AMANAV\\backend\\.env";

/** Return the key bytes for "<platform>.<kid>" (e.g. windows.k1) or null when there is none. */
function appKey(platform = "windows", kid = "k1") {
  // A DEMO_APP_KEY environment variable wins. It lets you run the demo without reading the .env file.
  if (process.env.DEMO_APP_KEY) return Buffer.from(process.env.DEMO_APP_KEY, "hex");
  try {
    // Read the backend .env and find the APP_KEYS line. It looks like APP_KEYS=windows.k1=HEXKEY
    // and several keys are separated by a semicolon character. We keep only the key we need and never print it.
    const text = fs.readFileSync(ENV_FILE, "utf8");
    const line = text.split(/\r?\n/).find((l) => l.startsWith("APP_KEYS="));
    if (!line) return null;
    for (const part of line.slice("APP_KEYS=".length).split(";")) {
      const [id, hex] = part.trim().split("=");
      if (id === platform + "." + kid && hex) return Buffer.from(hex.trim(), "hex");
    }
  } catch { /* no .env: the backend may be running keyless in development */ }
  return null;
}

module.exports = { BASE, ENV_FILE, appKey, here: __dirname, root: path.resolve(__dirname, "..") };
