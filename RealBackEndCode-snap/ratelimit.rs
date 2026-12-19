//! In-memory abuse controls: token buckets, failure lockouts and a replay (nonce) cache.
//! All take an explicit `now_ms` so they are deterministic to test.
//!
//! ponytail: state lives in this process. Ceiling: one server instance, and counters reset on restart.
//! Upgrade path when the backend is scaled out: the same three structs backed by Redis (doc 5.2.3).
use std::collections::HashMap;
use std::sync::Mutex;

// The table of buckets is split into 16 shards (separate locks), so requests for different keys rarely wait for each other.
// MAX_KEYS_PER_SHARD stops memory from growing without limit during a key flood.
const SHARDS: usize = 16;
const MAX_KEYS_PER_SHARD: usize = 50_000;

// lock() takes a mutex lock. If another thread panicked while holding it, we still go on instead of crashing every later request.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // A panic while holding the lock must not turn every later request into a panic too.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// fnv(s) is a small and fast hash (FNV-1a, not cryptographic) of the key text. It only chooses which shard a key lives in.
fn fnv(s: &str) -> usize {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h as usize
}

// A Bucket is the token bucket of one key. tokens is how many requests are still allowed now. last is when it was last updated.
#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: u64,
}

// Limiter is the token bucket rate limiter. Idea: each key has a bucket that holds up to cap tokens and refills at per_sec tokens per second.
// A request takes one token. An empty bucket means too many requests. This allows short bursts but limits the average rate.
// In the risk tiers the capacity and refill are multiplied by RATE_FACTOR (1, 0.5, 0.3, 0.15 and 0.05).
pub struct Limiter {
    shards: Vec<Mutex<HashMap<String, Bucket>>>,
}

impl Limiter {
    pub fn new() -> Self {
        Limiter { shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect() }
    }

    /// Take one token from bucket `key` (capacity `cap`, refilling `per_sec`). Err = milliseconds to wait.
    pub fn take(&self, key: &str, cap: f64, per_sec: f64, now_ms: u64) -> Result<(), u64> {
        // Find the shard that owns this key and lock it.
        let mut m = lock(&self.shards[fnv(key) % SHARDS]);
        if m.len() >= MAX_KEYS_PER_SHARD {
            // ponytail: under a key-flood drop buckets idle for a minute; a full bucket is the default anyway.
            m.retain(|_, b| b.last + 60_000 > now_ms);
        }
        // Get the bucket of this key, or create a full one the first time we see the key.
        let b = m.entry(key.to_string()).or_insert(Bucket { tokens: cap, last: now_ms });
        // Refill: add the tokens earned since the last visit (time passed times per_sec) but never go above cap.
        let dt = now_ms.saturating_sub(b.last) as f64 / 1000.0;
        b.tokens = (b.tokens + dt * per_sec).min(cap);
        b.last = now_ms;
        // If at least one whole token is available, spend it and allow the request.
        // Otherwise refuse and tell the caller how many milliseconds until one token is back.
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Ok(())
        } else {
            Err((((1.0 - b.tokens) / per_sec) * 1000.0).ceil() as u64)
        }
    }

    // sweep() is the cleanup job. It removes buckets that were idle for idle_ms, so memory does not grow forever.
    pub fn sweep(&self, now_ms: u64, idle_ms: u64) {
        for s in &self.shards {
            lock(s).retain(|_, b| b.last + idle_ms > now_ms);
        }
    }
}

/// Failure counter with lockout: after `max` failures inside `window_ms` the key is locked for `lock_ms`.
pub struct Fails {
    m: Mutex<HashMap<String, (u32, u64, u64)>>, // (count, window_start, locked_until)
}

impl Fails {
    pub fn new() -> Self {
        Fails { m: Mutex::new(HashMap::new()) }
    }

    /// Milliseconds the key stays locked, if it is.
    pub fn locked_for(&self, key: &str, now_ms: u64) -> Option<u64> {
        lock(&self.m).get(key).and_then(|e| (e.2 > now_ms).then(|| e.2 - now_ms))
    }

    // fail() records one failure for a key. When max failures happen inside window_ms, the key is locked for lock_ms.
    // It returns Some(lock_ms) at the moment the lock starts, otherwise None.
    pub fn fail(&self, key: &str, now_ms: u64, max: u32, window_ms: u64, lock_ms: u64) -> Option<u64> {
        let mut m = lock(&self.m);
        // Memory guard: when there are too many entries, drop the ones that are neither locked nor inside their window.
        if m.len() > 200_000 {
            m.retain(|_, e| e.2 > now_ms || e.1 + window_ms > now_ms);
        }
        // Get the record of this key. The tuple is (count, window start, locked until).
        let e = m.entry(key.to_string()).or_insert((0, now_ms, 0));
        // If the window has passed since the first failure, start a new window with a count of 0.
        if now_ms.saturating_sub(e.1) > window_ms {
            *e = (0, now_ms, e.2);
        }
        // Count this failure. Reaching max starts the lockout and resets the counter.
        e.0 += 1;
        if e.0 >= max {
            e.2 = now_ms + lock_ms;
            e.0 = 0;
            e.1 = now_ms;
            return Some(lock_ms);
        }
        None
    }

    // clear() forgets a key, for example after a successful sign-in.
    pub fn clear(&self, key: &str) {
        lock(&self.m).remove(key);
    }
}

/// Remembers request nonces for `ttl_ms` so a captured signed request cannot be replayed.
pub struct Nonces {
    m: Mutex<HashMap<String, u64>>,
    cap: usize,
}

impl Nonces {
    pub fn new(cap: usize) -> Self {
        Nonces { m: Mutex::new(HashMap::new()), cap }
    }

    /// True the first time a nonce is seen. Fails closed (false) when the cache is full of live entries.
    pub fn first_use(&self, nonce: &str, now_ms: u64, ttl_ms: u64) -> bool {
        let mut m = lock(&self.m);
        // If the cache is full, first drop the expired nonces. If it is still full we refuse (fail closed),
        // because accepting unknown nonces would open the door to replays.
        if m.len() >= self.cap {
            m.retain(|_, t| *t > now_ms);
            if m.len() >= self.cap {
                return false;
            }
        }
        // A nonce that is still alive is a replay, so return false. Otherwise remember it until now plus ttl and accept it.
        match m.get(nonce) {
            Some(exp) if *exp > now_ms => false,
            _ => {
                m.insert(nonce.to_string(), now_ms + ttl_ms);
                true
            }
        }
    }

    // sweep() removes the expired nonces.
    pub fn sweep(&self, now_ms: u64) {
        lock(&self.m).retain(|_, t| *t > now_ms);
    }
}

// Unit tests. They pass now_ms explicitly, so no real clock and no waiting are needed.
// They check: the bucket burst, throttle and refill, the lockout after n failures and its expiry, and nonce replay protection with a full cache.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_allows_burst_then_throttles_then_refills() {
        let l = Limiter::new();
        for _ in 0..3 {
            assert!(l.take("ip:1", 3.0, 1.0, 1_000).is_ok());
        }
        let wait = l.take("ip:1", 3.0, 1.0, 1_000).unwrap_err();
        assert!((900..=1000).contains(&wait), "wait={wait}");
        assert!(l.take("ip:2", 3.0, 1.0, 1_000).is_ok(), "other keys unaffected");
        assert!(l.take("ip:1", 3.0, 1.0, 2_100).is_ok(), "one token back after ~1s");
        assert!(l.take("ip:1", 3.0, 1.0, 2_100).is_err());
        // Never refills beyond capacity.
        for _ in 0..3 {
            assert!(l.take("ip:1", 3.0, 1.0, 1_000_000).is_ok());
        }
        assert!(l.take("ip:1", 3.0, 1.0, 1_000_000).is_err());
    }

    #[test]
    fn lockout_after_n_failures_and_expiry() {
        let f = Fails::new();
        assert!(f.fail("acct", 0, 3, 60_000, 900_000).is_none());
        assert!(f.fail("acct", 1_000, 3, 60_000, 900_000).is_none());
        assert_eq!(f.fail("acct", 2_000, 3, 60_000, 900_000), Some(900_000));
        assert_eq!(f.locked_for("acct", 3_000), Some(899_000));
        assert_eq!(f.locked_for("acct", 2_000 + 900_000), None);
        f.clear("acct");
        assert_eq!(f.locked_for("acct", 3_000), None);
        // Failures spread beyond the window do not add up.
        let g = Fails::new();
        for t in [0u64, 100_000, 200_000, 300_000] {
            assert!(g.fail("slow", t, 3, 60_000, 1_000).is_none());
        }
    }

    #[test]
    fn nonce_replay_and_capacity() {
        let n = Nonces::new(2);
        assert!(n.first_use("a", 0, 1_000));
        assert!(!n.first_use("a", 500, 1_000), "replay inside ttl");
        assert!(n.first_use("a", 1_500, 1_000), "allowed again after ttl");
        assert!(n.first_use("b", 1_500, 1_000));
        assert!(!n.first_use("c", 1_600, 1_000), "full of live entries: fail closed");
        assert!(n.first_use("c", 2_600, 1_000), "room again after expiry");
    }
}
