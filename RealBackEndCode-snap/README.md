# code: the backend files behind the bot detection

A **read-only snapshot** of only the backend files that implement the privacy-preserving bot detection,
copied so they can be shown in the lecture. They are not built from here: the real, running copy is in
the backend repository, and the demo attacks that one. If you change the backend, copy the files again.

| File | What to show |
|---|---|
| `risk.rs` | The whole technique: the `RULES` table (points and cooldowns), the 12 h half-life, the tiers, `pow_need` (14 to 21 bits), the proof-of-work challenge and check, the decoy paths and canary key, the endless export (maze), and the sealing of evidence at 70 |
| `http.rs` | The request pipeline: size and type, route, app signature, device known, rate limit, session, risk gate, handler |
| `ratelimit.rs` | The token buckets that the tier factor (x1 down to x0.05) multiplies |
| `crypto.rs` | The primitives used above: HMAC, SHA-256 and the AES-256-GCM seal |

Suggested reading order: `risk.rs` (RULES, then `tier` and `pow_need`), then `http.rs` (where the gate sits),
then the trap and maze functions in `risk.rs`.
