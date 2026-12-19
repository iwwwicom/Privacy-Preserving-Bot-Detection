"use strict";
/**
 * lib/pow.js — solve the server's proof-of-work challenge.
 *
 * THE IDEA
 *   The server answers a suspicious request with: 403 challenge_required { challenge, bits }.
 *   To continue, the client must send the header   x-pow: <challenge>:<counter>
 *   where SHA-256 of that whole string starts with `bits` zero BITS. There is no shortcut: the only way to
 *   find such a counter is to try them one by one. Each extra bit doubles the expected work.
 *
 *     14 bits ~     16 thousand tries    (a new device on a sensitive route)
 *     16 bits ~     65 thousand tries    (score 30-49)
 *     18 bits ~    262 thousand tries    (score 50-69)
 *     20 bits ~  1.0 million tries       (score 70-89)
 *     21 bits ~  2.1 million tries       (score 90+)
 *
 *   An honest user pays this rarely and barely notices. A bot that sends thousands of requests pays
 *   again and again. See backend/src/risk.rs: pow_need() and pow_check().
 */
// crypto is Node's built-in cryptography module. We only use its SHA-256 hash here.
const crypto = require("crypto");

/** Count the leading zero BITS of a Buffer. */
function leadingZeroBits(buf) {
  // n counts the zero bits found so far. Walk the bytes from the left.
  // A zero byte adds 8 bits. The first non-zero byte adds its own leading zeros and then the count stops.
  let n = 0;
  for (const b of buf) {
    if (b === 0) { n += 8; continue; }
    n += Math.clz32(b) - 24; // clz32 counts in 32 bits; a byte only uses the last 8 of them
    break;
  }
  return n;
}

/**
 * Find a counter for `challenge`. Returns { header, tries, ms }.
 * It runs synchronously on purpose: a bot that solves puzzles is busy while it solves.
 * The counter is written in base 36 and joined with ":" — exactly the format pow_check() parses.
 */
function solve(challenge, bits) {
  // t0 is the start time, used to report how many milliseconds the search took.
  const t0 = Date.now();
  // counter is the number we try. It starts at 0 and goes up by one each time.
  let counter = 0;
  for (;;) {
    // Build the text to hash: the challenge, a colon, and the counter written in base 36 (digits and letters, so it stays short).
    const header = challenge + ":" + counter.toString(36);
    // Hash it with SHA-256. digest is the raw 32 bytes of the hash.
    const digest = crypto.createHash("sha256").update(header).digest();
    // Does the hash start with enough zero bits? If yes we are done. We return the header to send,
    // how many tries it took and how long it took. If not, try the next counter.
    if (leadingZeroBits(digest) >= bits) return { header, tries: counter + 1, ms: Date.now() - t0 };
    counter++;
  }
}

// Export the solver and the bit counter so device.js and attack 06 can use them.
module.exports = { solve, leadingZeroBits };
