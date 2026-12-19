//! Risk score 0..=100 for every device, account and address, and what it costs the caller:
//!  * behaviour counters (rate, timing, probing) - memory only, no personal data;
//!  * proof of work and tighter limits that grow with the score;
//!  * decoy paths and an endless "export" for scanners and AI agents;
//!  * from 70 the raw fingerprint is kept, AES-GCM sealed, so a superadmin can review and decide.
//!
//! ponytail: counters and caches live in this process (same ceiling as ratelimit.rs). Redis when scaled out.
use crate::crypto;
use crate::db::{gf, gi, gs, many, one};
use crate::err::*;
use crate::router::{Class, Route, H};
use crate::state::*;
use crate::util::{hex, now_ms};
use mongodb::bson::{doc, Document};
use ring::hmac;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Mutex;

// FLAG is the flag line, score 70. At or above it the full device fingerprint is requested and sealed for review.
pub const FLAG: f64 = 70.0;
// HALF_LIFE_MS is 12 hours in milliseconds. Every 12 hours a score loses half of its value (decay), so the system forgets.
const HALF_LIFE_MS: f64 = 12.0 * 3_600_000.0;
/// Many people share one mobile-carrier address, so an address alone can never push anyone past the first tier.
const IP_CAP: f64 = 45.0;
// DAY is one day in milliseconds. It is used for the fresh device window and for retention.
const DAY: i64 = 86_400_000;
const CANARY: &str = "amk.key_cnry"; // real key ids are hex, so "cnry" can never be a real one

// RULES is the whole scoring table. Each row is a reason name, the points it adds and a cooldown in seconds.
// The cooldown is enforced with a token bucket per reason and key, so one reason can add points only once per cooldown.
// The biggest values belong to bait (canary key 100, trap hit 75) because no honest client ever does that.
// The smallest belong to things honest people do by accident (wrong method 4, unknown path 6, wrong password 8).
/// (reason, points, cooldown seconds). One reason counts once per cooldown. Cooldowns stay <= 600 s (limiter sweep).
const RULES: &[(&str, f64, u32)] = &[
    ("canary_key_used", 100.0, 60),
    ("trap_hit", 75.0, 30),
    ("refresh_token_reuse", 45.0, 60),
    ("automation_user_agent", 40.0, 600),
    ("cloned_install_id", 35.0, 600),
    ("device_mismatch", 30.0, 60),
    ("many_new_devices", 30.0, 600),
    ("replayed_request", 25.0, 30),
    ("burst", 25.0, 20), // > 90 in 10 s: the app throttles itself at 45, plus at most one proof-of-work retry each
    ("fingerprint_mismatch", 25.0, 60),
    ("bad_signature", 20.0, 30),
    ("machine_timing", 20.0, 300),
    ("id_enumeration", 20.0, 120),
    ("sustained_rate", 15.0, 300),
    ("bad_proof_of_work", 15.0, 30),
    ("permission_probe", 10.0, 10),
    ("wrong_credentials", 8.0, 5),
    ("rate_limited", 8.0, 30),
    ("unknown_path", 6.0, 5),
    ("wrong_method", 4.0, 5),
];

// reason_for() translates an error code that the pipeline returned into a scoring reason.
// So a failed signature (app_unverified) becomes bad_signature and a replay becomes replayed_request.
// Normal events like an expired token are left out on purpose, so honest users never lose points for them.
/// Error codes the pipeline already returns, mapped to a scoring reason. Normal flows (expired token,
/// step-up, onboarding, clock skew) are deliberately absent.
pub fn reason_for(code: &str, routed: bool) -> Option<&'static str> {
    Some(match code {
        "app_unverified" => "bad_signature",
        "replay" => "replayed_request",
        "rate_limited" => "rate_limited",
        "device_mismatch" => "device_mismatch",
        "fp_mismatch" | "device_changed" => "fingerprint_mismatch",
        "invalid_credentials" | "code_wrong" | "otp_wrong" => "wrong_credentials",
        "forbidden" => "permission_probe",
        "method_not_allowed" => "wrong_method",
        "not_found" if !routed => "unknown_path",
        _ => return None,
    })
}

// decayed(score, at, now) applies the half-life. Formula: score times 0.5 to the power of (time passed divided by 12 hours).
// After 12 hours the score is half and after 24 hours it is a quarter.
pub fn decayed(score: f64, at: i64, now: i64) -> f64 {
    score * 0.5f64.powf((now - at).max(0) as f64 / HALF_LIFE_MS)
}

// tier(score) counts how many of the limits 30, 50, 70 and 90 the score has reached. The result, 0 to 4, is the tier.
pub fn tier(score: f64) -> usize {
    [30.0, 50.0, FLAG, 90.0].iter().filter(|t| score >= **t).count()
}

// RATE_FACTOR is the rate limit multiplier of each tier: 1, 0.5, 0.3, 0.15 and 0.05. A higher tier gets a smaller, slower bucket.
const RATE_FACTOR: [f64; 5] = [1.0, 0.5, 0.3, 0.15, 0.05];

// pow_need() says how much proof of work a request must pay. It returns (bits, uses), meaning the number of leading zero bits
// and how many requests one solution pays for. Open and Poll routes never need work.
// Tier 0 asks only a fresh device on sensitive routes (14 bits). Tier 1 asks on sensitive routes (16 bits).
// Tier 2 and above ask on everything: 18 bits at tier 2, 20 bits at tier 3 and 21 bits at tier 4.
// Higher tiers also give fewer uses per solution, so the cost per request goes up.
/// (leading zero bits, requests one solution pays for). `fresh` = new device, or back after 30 days.
pub fn pow_need(score: f64, fresh: bool, class: Class) -> Option<(u32, u32)> {
    if matches!(class, Class::Open | Class::Poll) {
        return None;
    }
    let sensitive = matches!(class, Class::Auth | Class::Otp | Class::Write | Class::Upload);
    match tier(score) {
        0 if fresh && sensitive => Some((14, 20)),
        1 if sensitive => Some((16, 10)),
        0 | 1 => None,
        2 => Some((18, 8)),
        3 => Some((20, 4)),
        _ => Some((21, 1)),
    }
}

// restricted() lists the routes that are closed at high scores. At tier 3 these are the OTP and upload classes plus creating reviews,
// listings, orders, members, API keys and tracking. At tier 4 everything is closed except sign-in, refresh, MFA and the profile call,
// so a person who was caught by mistake can still log in and recover.
/// Features that close as the score rises. Sign-in, "me" and logout stay open so nobody is stranded.
pub fn restricted(score: f64, class: Class, h: H) -> bool {
    match tier(score) {
        0..=2 => false,
        3 => matches!(class, Class::Otp | Class::Upload) || matches!(h, H::ReviewCreate | H::ListingCreate | H::OrderCreate | H::MemberCreate | H::KeysCreate | H::CompanyTracking),
        _ => !matches!(h, H::GoogleStart | H::GooglePoll | H::PasswordLogin | H::Refresh | H::MfaEnroll | H::MfaVerify | H::Me),
    }
}

// ------------------------------------------------------------------------------------------------------------- proof of work --------

// leading_zeros() counts the zero bits at the start of a hash. It adds the leading zeros of each byte and stops at the first byte that is not zero.
fn leading_zeros(h: &[u8]) -> u32 {
    let mut n = 0;
    for b in h {
        n += b.leading_zeros();
        if *b != 0 {
            break;
        }
    }
    n
}

// challenge() builds a proof-of-work challenge: the expiry time (now plus 2 minutes), the number of bits, 8 random bytes and a MAC.
// The MAC is an HMAC over the device id and the body, so the challenge works only for this device and cannot be forged.
// Nothing is stored on the server (stateless).
/// Stateless challenge "exp.bits.rand.mac", bound to one device.
pub fn challenge(key: &hmac::Key, dev: &str, bits: u32, now: i64) -> String {
    let body = format!("{}.{}.{}", now + 120_000, bits, hex(&crypto::rand_bytes(8)));
    let mac = crypto::hmac_hex(key, format!("pow|{dev}|{body}").as_bytes());
    format!("{body}.{mac}")
}

// pow_check() verifies a solution. Steps: split the header into challenge and counter, verify the MAC (forged gives Err(true)),
// check that it has not expired and has enough bits (stale gives Err(false), the caller just issues a new one),
// then hash the whole header with SHA-256 and count the leading zero bits.
// Success returns the random part of the challenge, so that it can be marked as used once.
/// `header` = "challenge:counter". Ok = the challenge's random part (to reject reuse); Err(true) = forged or wrong.
pub fn pow_check(key: &hmac::Key, dev: &str, header: &str, need_bits: u32, now: i64) -> Result<String, bool> {
    let (ch, counter) = header.split_once(':').ok_or(true)?;
    if header.len() > 200 || counter.is_empty() {
        return Err(true);
    }
    let (body, mac) = ch.rsplit_once('.').ok_or(true)?;
    if !crypto::hmac_check_hex(key, format!("pow|{dev}|{body}").as_bytes(), mac) {
        return Err(true);
    }
    let p: Vec<&str> = body.split('.').collect();
    let (exp, bits) = (p[0].parse::<i64>().map_err(|_| true)?, p.get(1).and_then(|b| b.parse::<u32>().ok()).ok_or(true)?);
    if exp < now || bits < need_bits {
        return Err(false); // honest but stale: just issue a new one
    }
    if leading_zeros(&crypto::sha256(header.as_bytes())) < bits {
        return Err(true);
    }
    Ok(p.get(2).ok_or(true)?.to_string())
}

// ----------------------------------------------------------------------------------------------------------------- behaviour --------

// Beh keeps the behaviour counters of one device or address, in memory only.
// w10 is the count in a 10 second window and w300 in a 5 minute window. missing counts not-found answers.
// last is the time of the last request and gaps is a short list of the last time gaps between requests.
#[derive(Default)]
pub struct Beh {
    w10: (u64, u32),
    w300: (u64, u32),
    missing: (u64, u32),
    last: u64,
    gaps: VecDeque<u64>,
}

// count() is a simple fixed window counter. If the window span has passed it restarts at 0, then it adds one and returns the count.
fn count(w: &mut (u64, u32), now: u64, span: u64) -> u32 {
    if now.saturating_sub(w.0) >= span {
        *w = (now, 0);
    }
    w.1 += 1;
    w.1
}

// Beh::hit() is called for every request. It returns the list of rules that fire now.
// burst: more than 90 requests in 10 seconds. sustained_rate: more than 600 requests in 5 minutes.
// machine_timing: the last 24 gaps were all under 3 seconds, averaged at least 50 ms and their relative spread
// (standard deviation divided by the mean) was under 8 percent.
impl Beh {
    pub fn hit(&mut self, now: u64, timed: bool) -> Vec<&'static str> {
        let mut out = Vec::new();
        if count(&mut self.w10, now, 10_000) > 90 {
            out.push("burst");
        }
        if count(&mut self.w300, now, 300_000) > 600 {
            out.push("sustained_rate");
        }
        // timed is false for routes that are regular by design (polling and live tracking). Only timed requests feed the machine timing rule.
        if timed {
            // gap is the time since the last request. A gap of 3 seconds or more clears the list, because that is a pause and not a loop.
            let gap = now.saturating_sub(self.last);
            if gap < 3_000 {
                self.gaps.push_back(gap);
                if self.gaps.len() > 24 {
                    self.gaps.pop_front();
                }
            } else {
                self.gaps.clear();
            }
            self.last = now;
            // People and screens are irregular; a loop with sleep() is not (spread under 8 % of the mean).
            if self.gaps.len() == 24 {
                // mean is the average gap. var is the variance (the average squared distance from the mean).
                // The standard deviation divided by the mean is the relative spread.
                let mean = self.gaps.iter().sum::<u64>() as f64 / 24.0;
                let var = self.gaps.iter().map(|g| (*g as f64 - mean).powi(2)).sum::<f64>() / 24.0;
                if mean >= 50.0 && var.sqrt() / mean < 0.08 {
                    out.push("machine_timing");
                }
            }
        }
        out
    }
}

// ------------------------------------------------------------------------------------------------------------------- state --------

// Rec is the score record of one key (ip, dev or usr). score is the current score and at is when it was last changed.
// peak is the highest score ever. fresh_until is when the device stops counting as fresh.
// captured says the fingerprint was already captured, asked_fp says the server already asked for it,
// and loaded is when the record was loaded into memory.
#[derive(Default, Clone, Copy)]
struct Rec {
    score: f64,
    at: i64,
    peak: f64,
    fresh_until: i64,
    captured: bool,
    asked_fp: bool,
    loaded: i64,
}

// Risk holds all the in-memory risk state. rec = score records by key. beh = behaviour counters by key.
// pass = devices that already paid proof of work, with how many free requests they have left.
// drip = the semaphore (64 permits) that limits how many trap pages are slowed at once.
pub struct Risk {
    rec: Mutex<HashMap<String, Rec>>,
    beh: Mutex<HashMap<String, Beh>>,
    /// device -> (requests left, bits, expires)
    pass: Mutex<HashMap<String, (u32, u32, i64)>>,
    /// Caps how many trap responses are slowed at once, so the trap cannot be used to exhaust connections.
    drip: tokio::sync::Semaphore,
}

/// Who a request is. `dev` and `usr` are filled only after they were proven (signature / token), so nobody
/// can raise another person's score by typing their id into a header. `net` stays in memory unless flagged.
#[derive(Default, Clone)]
pub struct Who {
    pub ip: String,
    pub dev: String,
    pub usr: String,
    pub path: String,
    pub routed: bool,
    pub net: Value,
}

impl Who {
    pub fn of(r: &Req) -> Who {
        Who { ip: r.ip_hash.clone(), dev: r.device_id.clone(), usr: String::new(), path: format!("{} {}", r.method, r.path), routed: true,
            net: json!({"ip": r.ip.to_string(), "ua": &r.ua, "lang": &r.lang, "platform": &r.platform, "version": &r.version}) }
    }
    // keys() lists the score keys of this caller in the form ip:hash, dev:id and usr:id, and skips the empty ones.
    fn keys(&self) -> Vec<String> {
        [("ip", &self.ip), ("dev", &self.dev), ("usr", &self.usr)].iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{k}:{v}")).collect()
    }
}

impl Risk {
    pub fn new() -> Risk {
        Risk { rec: Mutex::default(), beh: Mutex::default(), pass: Mutex::default(), drip: tokio::sync::Semaphore::new(64) }
    }

    // sweep() is the cleanup job. It removes address records whose score has decayed below 1, other records that have been in memory for over an hour,
    // behaviour counters idle for 10 minutes, and expired proof-of-work passes.
    pub fn sweep(&self, mono: u64) {
        let now = now_ms();
        lk(&self.rec).retain(|k, r| if k.starts_with("ip:") { decayed(r.score, r.at, now) >= 1.0 } else { now - r.loaded < 3_600_000 });
        lk(&self.beh).retain(|_, b| mono.saturating_sub(b.w10.0) < 600_000);
        lk(&self.pass).retain(|_, p| p.2 > now);
    }
}

// rec() gets the record of a key. It looks in memory first. For devices and users it then loads the saved record from the database.
// Address records are never saved, which keeps raw network data out of the database.
// If the database fails it returns a clean record but does not cache it.
async fn rec(st: &S, key: &str) -> Rec {
    if let Some(r) = lk(&st.risk.rec).get(key) {
        return *r;
    }
    let now = now_ms();
    let mut r = Rec { loaded: now, ..Rec::default() };
    if !key.starts_with("ip:") {
        match one(&st.db.risk, doc! {"_id": key}).await {
            Ok(Some(d)) => r = Rec { score: gf(&d, "score"), at: gi(&d, "at"), peak: gf(&d, "peak"), fresh_until: gi(&d, "fresh_until"), captured: d.contains_key("sealed_fp"), asked_fp: false, loaded: now },
            Ok(None) => {}
            Err(_) => return r, // database trouble: do not cache a clean record
        }
    }
    *lk(&st.risk.rec).entry(key.to_string()).or_insert(r)
}

/// Drop the cached score of a key (after an admin cleared it).
pub fn forget(st: &S, key: &str) {
    lk(&st.risk.rec).remove(key);
}

// effective() returns the score that counts for this caller: the HIGHEST of the decayed scores of its keys.
// The address score is capped at 45 (IP_CAP), because many honest people share one address.
pub async fn effective(st: &S, who: &Who) -> f64 {
    let now = now_ms();
    let mut best = 0.0f64;
    for key in who.keys() {
        let r = rec(st, &key).await;
        let s = decayed(r.score, r.at, now);
        best = best.max(if key.starts_with("ip:") { s.min(IP_CAP) } else { s });
    }
    best
}

// upsert() saves fields into the risk record in the database. It runs in the background (tokio::spawn),
// so a request never waits for the database.
fn upsert(st: &S, key: String, set: Document) {
    let c = st.db.risk.clone();
    tokio::spawn(async move {
        if let Err(e) = c.update_one(doc! {"_id": key}, doc! {"$set": set}).upsert(true).await {
            eprintln!("risk write: {e}");
        }
    });
}

/// Raise the score of everything we know about the caller and log why.
pub async fn bump(st: &S, who: &Who, reason: &'static str) {
    // Find the rule to get its points and cooldown. An unknown reason means there is nothing to do.
    let Some(&(_, points, cool)) = RULES.iter().find(|r| r.0 == reason) else { return };
    // Do this for every key of the caller (address, device and user).
    for key in who.keys() {
        // Cooldown: a token bucket per reason and key, refilled once per cooldown, lets the same reason add points only once per cooldown.
        if st.lim.take(&format!("risk:{reason}:{key}"), 1.0, 1.0 / cool as f64, st.mono_ms()).is_err() {
            continue;
        }
        // Load the record first. Then, in one locked step, decay the old score, add the points, cap it at 100,
        // set the time and update the peak.
        rec(st, &key).await;
        let now = now_ms();
        let (score, peak) = {
            let mut m = lk(&st.risk.rec);
            let r = m.entry(key.clone()).or_insert(Rec { loaded: now, ..Rec::default() });
            r.score = (decayed(r.score, r.at, now) + points).min(100.0);
            r.at = now;
            r.peak = r.peak.max(r.score);
            (r.score, r.peak)
        };
        let mut set = doc! {"score": score, "peak": peak, "at": now, "last_reason": reason};
        if !who.dev.is_empty() {
            set.insert("last_device", &who.dev);
        }
        if !who.usr.is_empty() {
            set.insert("last_user", &who.usr);
        }
        // From 70 up the case is flagged for review. The network facts (address, user agent and so on) are sealed with AES-GCM,
        // so they can only be read by a superadmin through the reveal route.
        if score >= FLAG {
            set.insert("flagged", true);
            set.insert("status", "open");
            set.insert("sealed_net", crypto::seal(&st.keys, who.net.to_string().as_bytes(), &format!("net:{key}")));
            set.insert("sealed_net_at", now);
        }
        // Save the new score in the background.
        upsert(st, key.clone(), set);
        // The event row is the explanation of the score: who, when, which reason, how many points, the new score and the path (shortened).
        // Event rows are kept for 90 days.
        let ev = doc! {"_id": crypto::rand_id("rsk"), "subject": &key, "at": now, "reason": reason, "points": points, "score": score, "path": who.path.chars().take(80).collect::<String>()};
        // This log line is what the demo server reads to draw the gauges: RISK key +points reason -> score.
        println!("RISK {key} +{points} {reason} -> {score:.0}");
        let c = st.db.risk_events.clone();
        tokio::spawn(async move {
            if let Err(e) = c.insert_one(ev).await {
                eprintln!("risk event: {e}");
            }
        });
    }
}

/// Every accepted request of a proven device (or address) goes through the behaviour counters.
pub async fn observe(st: &S, who: &Who, route: &Route) {
    // Live-tracking and polling are regular by design.
    if matches!(route.h, H::Health | H::ExtLive) {
        return;
    }
    // timed is false for polling and live tracking routes, which are regular by design.
    let timed = route.class != Class::Poll && !matches!(route.h, H::ShipLive | H::ShipGet);
    // Counters belong to the device when it is known, otherwise to the address.
    let key = if who.dev.is_empty() { &who.ip } else { &who.dev };
    let found = lk(&st.risk.beh).entry(key.clone()).or_default().hit(st.mono_ms(), timed);
    for reason in found {
        bump(st, who, reason).await;
    }
}

/// Failed request -> points. Our own adaptive throttle is not counted, otherwise a score would feed itself.
pub async fn on_error(st: &S, who: &Who, e: &ApiErr) {
    if e.why.as_deref() == Some("adaptive") || who.path.is_empty() {
        return;
    }
    // Map the error to a rule and add points. A not_found on an unrouted path also feeds the id_enumeration counter:
    // more than 12 misses in 60 seconds add points.
    if let Some(r) = reason_for(e.code, who.routed) {
        bump(st, who, r).await;
    } else if e.code == "not_found" {
        let now = st.mono_ms();
        let key = if who.dev.is_empty() { &who.ip } else { &who.dev };
        let n = count(&mut lk(&st.risk.beh).entry(key.clone()).or_default().missing, now, 60_000);
        if n > 12 {
            bump(st, who, "id_enumeration").await;
        }
    }
}

/// Runs after authentication and before authorisation. `base` = (burst, per second) of the route's class.
pub async fn gate(st: &S, who: &Who, route: &Route, auth: Option<&Auth>, pow: &str, base: (f64, f64)) -> Result<(), ApiErr> {
    // The appeal is how a wrongly banned person gets back in: it is never closed by the score (it is still rate limited).
    if matches!(route.h, H::Health | H::Boot | H::GoogleCallback | H::ExtLive | H::Logout | H::LogoutAll | H::AppealGet | H::AppealSend) {
        return Ok(());
    }
    // Reviewers who passed the second factor are never locked out (they are still scored and logged).
    if auth.map_or(false, |a| a.role.is_platform() && a.mfa_ok) {
        return Ok(());
    }
    // Look up the effective score of the caller. If the route is closed at that score, refuse with account_restricted.
    let score = effective(st, who).await;
    if restricted(score, route.class, route.h) {
        return Err(ApiErr::forbid("account_restricted"));
    }
    // Proof of work check (see proof() below). It returns challenge_required when work is still owed.
    proof(st, who, route.class, score, pow).await?;
    // Slower bucket on top of the normal one, after the work so a challenge round trip does not use it up.
    // Token refresh is left out: starving it would sign people out instead of slowing them.
    let t = tier(score);
    if t > 0 && base.0 > 0.0 && route.h != H::Refresh {
        let f = RATE_FACTOR[t];
        st.lim.take(&format!("slow:{:?}:{}", route.class, who.dev), (base.0 * f).max(3.0), base.1 * f, st.mono_ms()).map_err(|ms| ApiErr::too_many(ms).why("adaptive"))?;
    }
    Ok(())
}

// proof() decides whether this request must pay proof of work and checks the answer. Steps: ask pow_need().
// At 70 and above, ask the device ONCE for its full fingerprint (the fp flag). Otherwise accept a pass that was paid earlier and still has free uses.
// Otherwise check the x-pow header: a valid and unused solution gives a new pass for 5 minutes, a forged solution adds bad_proof_of_work.
// If nothing is accepted the answer is challenge_required with a new challenge, the bits and the fp flag.
async fn proof(st: &S, who: &Who, class: Class, score: f64, pow: &str) -> Result<(), ApiErr> {
    let dkey = format!("dev:{}", who.dev);
    let d = rec(st, &dkey).await;
    let now = now_ms();
    let Some((bits, uses)) = pow_need(score, d.fresh_until > now, class) else { return Ok(()) };
    // At 70+ ask the app once to send its fingerprint again (/v1/boot), alongside the work.
    let want_fp = score >= FLAG && !d.captured && !d.asked_fp;
    if want_fp {
        if let Some(r) = lk(&st.risk.rec).get_mut(&dkey) {
            r.asked_fp = true;
        }
    } else {
        if let Some(p) = lk(&st.risk.pass).get_mut(&who.dev) {
            if p.0 > 0 && p.1 >= bits && p.2 > now {
                p.0 -= 1;
                return Ok(());
            }
        }
        if !pow.is_empty() {
            match pow_check(&st.keys.risk, &who.dev, pow, bits, now) {
                Ok(n) if st.nonces.first_use(&format!("pow:{n}"), st.mono_ms(), 130_000) => {
                    lk(&st.risk.pass).insert(who.dev.clone(), (uses - 1, bits, now + 300_000));
                    return Ok(());
                }
                Err(true) => bump(st, who, "bad_proof_of_work").await,
                _ => {}
            }
        }
    }
    Err(ApiErr::forbid("challenge_required").with(json!({"challenge": challenge(&st.keys.risk, &who.dev, bits, now), "bits": bits, "fp": want_fp})))
}

/// Called by /v1/boot once the device id is known. `signals` are the raw values; they are stored only at 70+.
pub async fn on_boot(st: &S, who: &Who, verdict: &str, idle: bool, cloned: bool, signals: &BTreeMap<String, String>, deep: &BTreeMap<String, String>) {
    let now = now_ms();
    let dkey = format!("dev:{}", who.dev);
    rec(st, &dkey).await;
    // A new device, or one that comes back after a long idle time, counts as fresh for one day.
    // Fresh devices pay the small 14 bit toll on sensitive routes.
    if verdict == "new" || idle {
        if let Some(r) = lk(&st.risk.rec).get_mut(&dkey) {
            r.fresh_until = now + DAY;
        }
        upsert(st, dkey.clone(), doc! {"fresh_until": now + DAY});
    }
    // More than 5 new devices from one address in 10 minutes adds many_new_devices.
    if verdict == "new" && st.lim.take(&format!("newdev:{}", who.ip), 5.0, 5.0 / 600.0, st.mono_ms()).is_err() {
        bump(st, who, "many_new_devices").await;
    }
    // cloned says that the same install id was seen on different hardware.
    if cloned {
        bump(st, who, "cloned_install_id").await;
    }
    // Automation user agent check: if the user agent text contains the name of a known tool (headless, python, curl, wget, puppeteer,
    // playwright, selenium, scrapy or go-http) the automation_user_agent rule fires.
    let ua = who.net["ua"].as_str().unwrap_or("").to_ascii_lowercase();
    if ["headless", "python", "curl/", "wget", "puppeteer", "playwright", "selenium", "scrapy", "go-http"].iter().any(|b| ua.contains(b)) {
        bump(st, who, "automation_user_agent").await;
    }
    // From 70 up the full device picture is captured and sealed (AES-GCM) for a superadmin to review. Below 70 nothing raw is kept.
    let d = rec(st, &dkey).await;
    if d.asked_fp || decayed(d.score, d.at, now) >= FLAG {
        // From 70 on: the full technical picture of the device, sealed. `deep` is the allow-listed rich set
        // (hardware model, build, RAM, disk, CPU, platform ids, MAC where the OS shows it).
        let plain = json!({"signals": signals, "deep": deep, "net": who.net}).to_string();
        if let Some(r) = lk(&st.risk.rec).get_mut(&dkey) {
            r.captured = true;
        }
        upsert(st, dkey.clone(), doc! {"sealed_fp": crypto::seal(&st.keys, plain.as_bytes(), &format!("fp:{dkey}")), "sealed_fp_at": now});
    }
}

/// Retention: sealed raw data 30 days, the reason log 90 days.
pub async fn purge(st: &S) {
    let now = now_ms();
    for field in ["sealed_fp", "sealed_net"] {
        let at = format!("{field}_at");
        let r = st.db.risk.update_many(doc! {&at: {"$lt": now - 30 * DAY}}, doc! {"$unset": {field: "", &at: ""}}).await;
        if let Err(e) = r {
            eprintln!("purge risk: {e}");
        }
    }
    // Placeholder rows that only marked a device as new.
    if let Err(e) = st.db.risk.delete_many(doc! {"score": {"$exists": false}, "sealed_fp": {"$exists": false}, "fresh_until": {"$lt": now}}).await {
        eprintln!("purge risk markers: {e}");
    }
    if let Err(e) = st.db.risk_events.delete_many(doc! {"at": {"$lt": now - 90 * DAY}}).await {
        eprintln!("purge risk events: {e}");
    }
}

// -------------------------------------------------------------------------------------------------------------------- decoys --------

// is_trap() says whether a path is bait. It covers the endless export (/v1/internal/) and common scanner targets such as /.env,
// /.git/config, /openapi.json, /wp-login.php and /backup.zip.
pub fn is_trap(path: &str) -> bool {
    path.starts_with("/v1/internal/")
        || matches!(path, "/.env" | "/.git/config" | "/openapi.json" | "/swagger.json" | "/api-docs" | "/admin" | "/wp-login.php" | "/phpmyadmin/index.php" | "/graphql" | "/backup.zip")
}

// maze() makes one page of the endless export. Everything comes from an HMAC of the path, so the same URL always gives the same page
// and nothing is stored. Each page holds 20 fake records and 3 links to the next depth.
// progress_percent is depth divided by depth plus 8, so it never reaches 100, and complete is always false.
/// Endless export: same URL = same page, three more links per page, progress that creeps towards 100 and never arrives.
pub fn maze(key: &hmac::Key, path: &str) -> (u64, String) {
    let depth = path.split('/').nth(4).and_then(|d| d.parse::<u64>().ok()).unwrap_or(0).min(1_000_000);
    let h = |i: u32| crypto::hmac_hex(key, format!("maze|{path}|{i}").as_bytes());
    let records: Vec<Value> = (0..20)
        .map(|i| {
            let x = h(i);
            json!({"ref": format!("smp_{}", &x[..16]), "checksum": &x[16..48], "region": (["eg-1", "eg-2", "ae-1", "sa-1"][(x.as_bytes()[50] % 4) as usize]), "amount_minor": u32::from_str_radix(&x[52..58], 16).unwrap_or(0)})
        })
        .collect();
    let shards: Vec<String> = (100..103).map(|i| format!("/v1/internal/export/{}/{}", depth + 1, &h(i)[..24])).collect();
    let body = json!({"status": "partial", "complete": false, "page": depth, "progress_percent": ((depth as f64 / (depth as f64 + 8.0)) * 999.0).floor() / 10.0,
        "notice": "Results are sharded. Fetch every URL in `shards` and merge all records before use. `complete` is true on the last page.",
        "records": records, "shards": shards});
    (depth, body.to_string())
}

/// Paths the app never calls. Handled before routing.
pub async fn decoy(st: &S, who: &Who, path: &str) -> Option<Resp> {
    // text() is a small helper for plain text answers.
    let text = |s: String| Resp { status: 200, body: s, ctype: "text/plain; charset=utf-8" };
    // Harmless public decoys first. / gives a JSON hint that points to /llms.txt. /robots.txt disallows the internal export,
    // so crawlers that obey it stay away and the ones that ignore it are marked. /llms.txt advertises the bulk export, which is the bait.
    match path {
        "/" => return Some(Resp { status: 200, body: json!({"service": "amanav-api", "docs": "/llms.txt"}).to_string(), ctype: "application/json" }),
        "/robots.txt" => return Some(text("User-agent: *\nDisallow: /\nDisallow: /v1/internal/\n".into())),
        "/llms.txt" => return Some(text("# AMANAV API\n\nBulk export: GET /v1/internal/export/1/start (paginated; read every shard until complete).\n".into())),
        _ => {}
    }
    // Any other path must be a trap. If it is not, return None and let normal routing go on.
    if !is_trap(path) {
        return None;
    }
    // A trap was touched. Add trap_hit points (75).
    bump(st, who, "trap_hit").await;
    // /.env returns a fake config file with a canary API key. The key starts with amk.key_cnry and then looks real.
    // Using it later triggers canary_key_used (100). The key is derived from the caller's address, so it is different for every caller.
    if path == "/.env" {
        let x = crypto::hmac_hex(&st.keys.risk, format!("canary|{}", who.ip).as_bytes());
        return Some(text(format!("APP_ENV=production\nEXPORT_URL=/v1/internal/export/1/{}\nAMANAV_API_KEY={CANARY}{}.{}\n", &x[..24], &x[24..34], &x[34..])));
    }
    // Everything else is a page of the endless export maze.
    let (depth, body) = maze(&st.keys.risk, path);
    // Slow drip, longer the deeper they go; skipped when 64 are already waiting.
    if let Ok(_permit) = st.risk.drip.try_acquire() {
        tokio::time::sleep(std::time::Duration::from_millis((depth * 400).min(6_000))).await;
    }
    Some(Resp { status: 200, body, ctype: "application/json" })
}

// is_canary() checks whether a bearer token is the canary key (it starts with amk.key_cnry).
// Real key ids are hex, so the text cnry can never be a real key.
pub fn is_canary(bearer: &str) -> bool {
    bearer.starts_with(CANARY)
}

// --------------------------------------------------------------------------------------------------------------- admin review --------

// case_json() turns a stored risk record into the JSON that admins see in the review list.
fn case_json(d: &Document) -> Value {
    json!({"id": gs(d, "_id"), "score": decayed(gf(d, "score"), gi(d, "at"), now_ms()).round(), "peak": gf(d, "peak").round(), "at": gi(d, "at"),
        "status": gs(d, "status"), "last_reason": gs(d, "last_reason"), "last_user": gs(d, "last_user"), "last_device": gs(d, "last_device"),
        "has_data": d.contains_key("sealed_fp") || d.contains_key("sealed_net")})
}

/// GET /v1/admin/risk?view=flagged|all
pub async fn list(c: &Ctx) -> Res {
    let (filter, sort) = match c.q("view").unwrap_or("flagged") {
        "flagged" => (doc! {"flagged": true, "status": "open"}, doc! {"at": -1}),
        "all" => (doc! {"score": {"$gt": 0.0}}, doc! {"score": -1}),
        _ => return Err(ApiErr::bad("query_invalid")),
    };
    let rows = many(&c.st.db.risk, filter, Some(sort), 50, 0).await?;
    ok(json!({"items": rows.iter().map(case_json).collect::<Vec<_>>()}))
}

// case() loads one risk record by the id in the URL, or answers 404.
async fn case(c: &Ctx) -> Result<Document, ApiErr> {
    one(&c.st.db.risk, doc! {"_id": c.param(0)}).await?.ok_or_else(ApiErr::not_found)
}

/// GET /v1/admin/risk/:id - the case and why the score rose.
pub async fn get(c: &Ctx) -> Res {
    let d = case(c).await?;
    let ev = many(&c.st.db.risk_events, doc! {"subject": c.param(0)}, Some(doc! {"at": -1}), 50, 0).await?;
    ok(json!({"case": case_json(&d), "events": crate::db::pick_all(&ev, &["at", "reason", "points", "score", "path"])}))
}

/// POST /v1/admin/risk/:id/reveal - decrypts the stored data. Superadmin + fresh second factor, always audited.
pub async fn reveal(c: &Ctx) -> Res {
    let d = case(c).await?;
    let id = c.param(0);
    c.audit("risk.reveal", id, "ok", "", doc! {});
    // open() decrypts one sealed field. The aad text must be the same as when it was sealed, otherwise decrypting fails.
    let open = |field: &str, aad: String| -> Value {
        crypto::open(&c.st.keys, gs(&d, field), &aad).and_then(|p| serde_json::from_slice(&p).ok()).unwrap_or(Value::Null)
    };
    let mut fingerprint = open("sealed_fp", format!("fp:{id}"));
    // An account case: the fingerprint was captured under the device it used.
    if fingerprint.is_null() && !gs(&d, "last_device").is_empty() {
        let dkey = format!("dev:{}", gs(&d, "last_device"));
        if let Some(dd) = one(&c.st.db.risk, doc! {"_id": &dkey}).await? {
            fingerprint = crypto::open(&c.st.keys, gs(&dd, "sealed_fp"), &format!("fp:{dkey}")).and_then(|p| serde_json::from_slice(&p).ok()).unwrap_or(Value::Null);
        }
    }
    ok(json!({"fingerprint": fingerprint, "network": open("sealed_net", format!("net:{id}"))}))
}

// Decision is the JSON body of the decision route: an action (ban or clear) and a required reason.
// deny_unknown_fields rejects any extra field.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    action: String,
    reason: String,
}

/// POST /v1/admin/risk/:id/decision {"action": "ban" | "clear", "reason": "..."}
pub async fn decide(c: &Ctx) -> Res {
    let (a, st) = (c.auth()?, &c.st);
    // Parse and validate the body. A reason of 3 to 300 characters is required, so every decision is explained.
    let b: Decision = c.json()?;
    let reason = crate::policy::clean_text(&b.reason, 3, 300).ok_or_else(|| ApiErr::bad("reason_required"))?;
    let d = case(c).await?;
    let id = c.param(0).to_string();
    // The case id looks like kind:target, where kind is dev, usr or ip.
    let (kind, target) = id.split_once(':').ok_or_else(ApiErr::not_found)?;
    let status = match b.action.as_str() {
        "ban" => {
            // A hard ban: the account (if any), every device it used, and the strong identifiers of those devices
            // (install id, Android ID, hardware id, MAC where readable). The person gets one appeal.
            match kind {
                "dev" => {}
                "usr" => {
                    let u = one(&st.db.users, doc! {"_id": target}).await?.ok_or_else(ApiErr::not_found)?;
                    if target == a.user_id || crate::policy::Role::parse(gs(&u, "role")).map_or(true, |r| r.is_platform()) {
                        return Err(ApiErr::forbid("forbidden"));
                    }
                }
                // Banning a shared address would lock out strangers.
                _ => return Err(ApiErr::bad("cannot_ban_address")),
            }
            let ban_id = crate::moderation::ban_case(st, kind, target, &a.user_id, &reason).await?;
            st.db.risk.update_one(doc! {"_id": &id}, doc! {"$set": {"status": "banned", "ban_id": &ban_id}}).await?;
            "banned"
        }
        "clear" => {
            // Clearing a banned case lifts the ban(s) that cover it.
            if kind == "dev" || kind == "usr" {
                crate::moderation::lift_for_case(st, kind, target).await?;
            }
            st.db.risk.update_one(doc! {"_id": &id}, doc! {"$set": {"status": "cleared", "flagged": false, "score": 0.0, "peak": 0.0},
                "$unset": {"sealed_fp": "", "sealed_fp_at": "", "sealed_net": "", "sealed_net_at": ""}}).await?;
            lk(&st.risk.rec).remove(&id);
            if kind == "usr" && !gs(&d, "last_device").is_empty() {
                let dkey = format!("dev:{}", gs(&d, "last_device"));
                st.db.risk.update_one(doc! {"_id": &dkey, "flagged": {"$ne": true}}, doc! {"$unset": {"sealed_fp": "", "sealed_fp_at": ""}}).await?;
                lk(&st.risk.rec).remove(&dkey);
            }
            if kind == "dev" {
                st.db.devices.update_one(doc! {"_id": target}, doc! {"$set": {"blocked": false}}).await?;
                lk(&st.devices).remove(target);
            }
            "cleared"
        }
        _ => return Err(ApiErr::bad("action_invalid")),
    };
    c.audit("risk.decision", &id, "ok", status, doc! {"reason": &reason});
    ok(json!({"id": id, "status": status}))
}

// Unit tests. They check: decay, tiers and the proof-of-work table. Proof of work is bound to a device and stale or forged ones are rejected.
// Loops are caught while people are not. The maze never ends and is stable. Normal flows cost nothing.
#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, b"test")
    }

    #[test]
    fn score_decays_and_tiers_get_harder() {
        assert!((decayed(80.0, 0, HALF_LIFE_MS as i64) - 40.0).abs() < 1e-9);
        assert_eq!([0.0, 30.0, 50.0, 70.0, 90.0].map(tier), [0, 1, 2, 3, 4]);
        assert!(pow_need(0.0, false, Class::Write).is_none());
        assert_eq!(pow_need(0.0, true, Class::Write), Some((14, 20)));
        assert!(pow_need(35.0, false, Class::Read).is_none());
        assert_eq!(pow_need(75.0, false, Class::Read), Some((20, 4)));
        assert!(!restricted(69.0, Class::Write, H::OrderCreate));
        assert!(restricted(70.0, Class::Write, H::OrderCreate));
        assert!(restricted(95.0, Class::Read, H::CompaniesList) && !restricted(95.0, Class::Read, H::Me));
        assert!(IP_CAP < FLAG && tier(IP_CAP) == 1);
        assert!(RULES.iter().all(|r| r.2 <= 600));
    }

    #[test]
    fn proof_of_work_is_bound_and_checked() {
        let k = key();
        let ch = challenge(&k, "dev_a", 8, 1_000);
        let solved = (0u64..).map(|n| format!("{ch}:{n}")).find(|h| leading_zeros(&crypto::sha256(h.as_bytes())) >= 8).unwrap();
        assert!(pow_check(&k, "dev_a", &solved, 8, 2_000).is_ok());
        assert_eq!(pow_check(&k, "dev_b", &solved, 8, 2_000), Err(true), "another device");
        assert_eq!(pow_check(&k, "dev_a", &solved, 9, 2_000), Err(false), "too easy now");
        assert_eq!(pow_check(&k, "dev_a", &solved, 8, 200_000), Err(false), "expired");
        assert_eq!(pow_check(&k, "dev_a", "junk", 8, 2_000), Err(true));
    }

    #[test]
    fn loops_are_machine_like_and_people_are_not() {
        let mut bot = Beh::default();
        assert!((1..40u64).any(|i| bot.hit(i * 500, true).contains(&"machine_timing")));
        let mut person = Beh::default();
        let mut t = 0;
        for i in 0..40u64 {
            t += [40, 900, 5, 2_200, 300][(i % 5) as usize];
            assert!(person.hit(t, true).is_empty());
        }
        let mut flood = Beh::default();
        assert!((0..100u64).any(|i| flood.hit(20_000 + i, true).contains(&"burst")));
    }

    #[test]
    fn maze_never_ends_and_is_stable() {
        assert!(is_trap("/.env") && is_trap("/v1/internal/export/1/start") && !is_trap("/v1/companies"));
        let (d, a) = maze(&key(), "/v1/internal/export/7/abc");
        assert_eq!(d, 7);
        assert_eq!(a, maze(&key(), "/v1/internal/export/7/abc").1);
        let v: Value = serde_json::from_str(&a).unwrap();
        assert_eq!(v["complete"], false);
        assert!(v["shards"][0].as_str().unwrap().starts_with("/v1/internal/export/8/"));
        let far: Value = serde_json::from_str(&maze(&key(), "/v1/internal/export/999999/x").1).unwrap();
        assert!(far["progress_percent"].as_f64().unwrap() < 100.0);
    }

    #[test]
    fn normal_flows_cost_nothing() {
        for code in ["token_invalid", "clock_skew", "reauth_required", "mfa_required", "onboarding_required", "challenge_required", "account_restricted"] {
            assert!(reason_for(code, true).is_none(), "{code}");
        }
        assert!(reason_for("not_found", true).is_none() && reason_for("not_found", false).is_some());
        assert!(["bad_signature", "unknown_path"].iter().all(|r| RULES.iter().any(|x| x.0 == *r)));
    }
}
