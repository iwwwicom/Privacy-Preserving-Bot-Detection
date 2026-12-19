//! Cryptographic glue. Primitives come from `ring` (audited); the *protocols* around them (token
//! format, key separation, request signing, TOTP check) are written here and kept deliberately strict.
//!
//! Rules this file enforces:
//!  * one master secret, separate sub-keys per purpose (a leak of one use never unlocks another);
//!  * all comparisons of secrets are constant time (`hmac::verify`, `verify_slices_are_equal`);
//!  * tokens have a single fixed algorithm - the header is compared byte for byte, never parsed for `alg`;
//!  * randomness only from the OS CSPRNG via ring.
use crate::util::{b64u_dec, b64u_enc, hex, now_ms};
use ring::{aead, digest, hmac, rand::{SecureRandom, SystemRandom}, signature};
use serde_json::{json, Value};

// Keys holds every secret key the program uses. All of them are derived from ONE master secret, one key per purpose (key separation),
// so if one key is ever exposed the others stay safe. hmac::Key is a ready to use HMAC key from the ring library.
// jwt signs login tokens, fp hashes device fingerprint values, otp protects one time codes, ip hashes network addresses,
// risk signs proof-of-work challenges and decoy pages, and data is a raw key for encrypting data at rest.
pub struct Keys {
    pub jwt: hmac::Key,
    pub fp: hmac::Key,
    pub otp: hmac::Key,
    pub ip: hmac::Key,
    /// Proof-of-work challenges, decoy pages.
    pub risk: hmac::Key,
    pub data: [u8; 32],
}

// derive(master, label) makes a sub-key: the HMAC-SHA256 of a fixed label text under the master key.
// Different labels give unrelated keys and the same label always gives the same key.
fn derive(master: &hmac::Key, label: &str) -> [u8; 32] {
    let mut o = [0u8; 32];
    o.copy_from_slice(hmac::sign(master, label.as_bytes()).as_ref());
    o
}

// Keys::new builds all the sub-keys from the master secret. The label strings (for example amanav/v1/jwt) name the purpose of each key.
impl Keys {
    pub fn new(master_secret: &[u8]) -> Keys {
        let m = hmac::Key::new(hmac::HMAC_SHA256, master_secret);
        Keys {
            jwt: hmac::Key::new(hmac::HMAC_SHA256, &derive(&m, "amanav/v1/jwt")),
            fp: hmac::Key::new(hmac::HMAC_SHA256, &derive(&m, "amanav/v1/fingerprint")),
            otp: hmac::Key::new(hmac::HMAC_SHA256, &derive(&m, "amanav/v1/otp")),
            ip: hmac::Key::new(hmac::HMAC_SHA256, &derive(&m, "amanav/v1/ip")),
            risk: hmac::Key::new(hmac::HMAC_SHA256, &derive(&m, "amanav/v1/risk")),
            data: derive(&m, "amanav/v1/data-at-rest"),
        }
    }
}

// ---------------------------------------------------------------- randomness ----------------------------------------------------------------

// rand_bytes(n) returns n random bytes from the operating system's secure random generator (a CSPRNG).
// Every secret in the system starts from this function.
pub fn rand_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    SystemRandom::new().fill(&mut b).expect("OS random source unavailable");
    b
}

/// URL-safe random string with `n` bytes of entropy (256 bits for tokens: n = 32).
pub fn rand_token(n: usize) -> String {
    b64u_enc(&rand_bytes(n))
}

// rand_id(prefix) makes a readable random id such as dev_ followed by 24 hex characters. It is used for device and user ids.
pub fn rand_id(prefix: &str) -> String {
    format!("{}_{}", prefix, hex(&rand_bytes(12)))
}

/// Uniform decimal code (rejection sampling, no modulo bias).
pub fn rand_digits(n: u32) -> String {
    let m = 10u64.pow(n);
    let limit = (u64::MAX / m) * m;
    loop {
        let mut b = [0u8; 8];
        SystemRandom::new().fill(&mut b).expect("OS random source unavailable");
        let x = u64::from_be_bytes(b);
        if x < limit {
            return format!("{:0width$}", x % m, width = n as usize);
        }
    }
}

// ------------------------------------------------------------------ hashing ----------------------------------------------------------------

// sha256(d) is the SHA-256 hash of the bytes d. A one way fingerprint of fixed size (32 bytes).
// sha256_hex gives the same value as hex text.
pub fn sha256(d: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, d).as_ref().to_vec()
}

pub fn sha256_hex(d: &[u8]) -> String {
    hex(&sha256(d))
}

/// Cloudinary's signature scheme is SHA-1 by its own protocol; it is not used for anything else.
pub fn sha1_hex_legacy(d: &[u8]) -> String {
    hex(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, d).as_ref())
}

// hmac_hex(k, d) is the HMAC-SHA256 of d under key k, as hex text. This is how the server signs things,
// for example proof-of-work challenges and decoy pages.
pub fn hmac_hex(k: &hmac::Key, d: &[u8]) -> String {
    hex(hmac::sign(k, d).as_ref())
}

/// Constant-time check of a hex MAC.
pub fn hmac_check_hex(k: &hmac::Key, d: &[u8], tag_hex: &str) -> bool {
    match crate::util::unhex(tag_hex) {
        Some(t) => hmac::verify(k, d, &t).is_ok(),
        None => false,
    }
}

// ct_eq(a, b) compares two byte strings in CONSTANT time. A normal comparison stops at the first different byte,
// so the time it takes leaks how many bytes matched, and a timing attack can use that to guess a secret.
// A constant time comparison looks at every byte every time.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    ring::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// Per-signal fingerprint hash (12 hex chars).
pub fn fp_hash(keys: &Keys, name: &str, value: &str) -> String {
    let mut m = hmac::sign(&keys.fp, format!("{}\u{1f}{}", name, value).as_bytes()).as_ref().to_vec();
    m.truncate(6);
    hex(&m)
}

/// Keyed hash of an IP address: lets us correlate events without storing the address (doc 5.5.1 §9).
pub fn ip_hash(keys: &Keys, ip: &str) -> String {
    let mut m = hmac::sign(&keys.ip, ip.as_bytes()).as_ref().to_vec();
    m.truncate(10);
    hex(&m)
}

// -------------------------------------------------------- access tokens (HS256) -----------------------------------------------------------

// Login tokens (JWT). The header is a fixed text, the base64url form of the JSON with alg HS256 and typ JWT.
// We compare it byte for byte and never read the algorithm from the token, which blocks the classic trick of switching the algorithm to none.
// ISS and AUD say who issued the token and who it is for. ACCESS_TTL_S is 600 seconds, so a login token lives 10 minutes.
const JWT_HEADER_B64: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"; // {"alg":"HS256","typ":"JWT"}
pub const ISS: &str = "amanav";
pub const AUD: &str = "amanav-api";
pub const ACCESS_TTL_S: i64 = 600;

// Access is what we read back from a valid token: sub (the user), sid (the session), dev (the device) and exp (the expiry time).
pub struct Access {
    pub sub: String,
    pub sid: String,
    pub dev: String,
    pub exp: i64,
}

// access_issue builds and signs a login token. The payload holds issuer, audience, subject, session, device, issued-at and expiry.
// The signature is the HMAC-SHA256 of header.payload. It returns the token text and its expiry time.
pub fn access_issue(keys: &Keys, sub: &str, sid: &str, dev: &str) -> (String, i64) {
    let iat = now_ms() / 1000;
    let exp = iat + ACCESS_TTL_S;
    let payload = json!({"iss": ISS, "aud": AUD, "sub": sub, "sid": sid, "dev": dev, "iat": iat, "exp": exp});
    let body = b64u_enc(payload.to_string().as_bytes());
    let input = format!("{}.{}", JWT_HEADER_B64, body);
    let sig = b64u_enc(hmac::sign(&keys.jwt, input.as_bytes()).as_ref());
    (format!("{}.{}", input, sig), exp)
}

/// Strict verification. Any deviation (header, segment count, signature, issuer, audience, expiry) = None.
pub fn access_verify(keys: &Keys, token: &str) -> Option<Access> {
    // Reject very long tokens first. Then split into three parts: header, payload and signature. Anything unusual means None, which means no valid token.
    if token.len() > 1024 {
        return None;
    }
    let mut it = token.split('.');
    let (h, p, s) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || h != JWT_HEADER_B64 {
        return None;
    }
    // Check the signature in constant time BEFORE trusting anything in the payload.
    let sig = b64u_dec(s)?;
    hmac::verify(&keys.jwt, format!("{}.{}", h, p).as_bytes(), &sig).ok()?;
    // Only now read the payload. Then check the issuer, the audience and the expiry.
    // The check iat > now + 60 rejects tokens that claim to come from the future.
    let v: Value = serde_json::from_slice(&b64u_dec(p)?).ok()?;
    let now = now_ms() / 1000;
    let exp = v.get("exp")?.as_i64()?;
    let iat = v.get("iat")?.as_i64()?;
    if v.get("iss")?.as_str()? != ISS || v.get("aud")?.as_str()? != AUD || exp <= now || iat > now + 60 {
        return None;
    }
    Some(Access { sub: v.get("sub")?.as_str()?.to_string(), sid: v.get("sid")?.as_str()?.to_string(), dev: v.get("dev")?.as_str()?.to_string(), exp })
}

// --------------------------------------------------- RS256 (Google ID tokens only) -------------------------------------------------------

// rs256_verify checks an RSA signature (RS256). It is used only for Google sign-in tokens:
// Google signs with its private key and we verify with its public key (the numbers n and e).
pub fn rs256_verify(n_b64u: &str, e_b64u: &str, signing_input: &[u8], sig: &[u8]) -> bool {
    let (Some(n), Some(e)) = (b64u_dec(n_b64u), b64u_dec(e_b64u)) else { return false };
    signature::RsaPublicKeyComponents { n: &n, e: &e }.verify(&signature::RSA_PKCS1_2048_8192_SHA256, signing_input, sig).is_ok()
}

// ------------------------------------------------------ encryption at rest (AES-256-GCM) ------------------------------------------------

/// Encrypts small secrets (TOTP seeds) before they are stored. `aad` binds the ciphertext to its owner.
pub fn seal(keys: &Keys, plain: &[u8], aad: &str) -> String {
    // AES-256-GCM encryption with the data key. A random 12 byte nonce is stored in front of the ciphertext.
    // GCM adds a 16 byte tag that detects any change to the data. aad is extra text bound to the data,
    // so a sealed value cannot be moved to another owner.
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &keys.data).expect("key length"));
    let nonce_b: [u8; 12] = rand_bytes(12).try_into().expect("12 bytes");
    let mut buf = plain.to_vec();
    key.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce_b), aead::Aad::from(aad.as_bytes()), &mut buf).expect("seal");
    let mut out = nonce_b.to_vec();
    out.extend_from_slice(&buf);
    b64u_enc(&out)
}

// open() reverses seal(). It splits off the 12 byte nonce, decrypts and checks the tag.
// A wrong key, a wrong aad or tampered data all give None.
pub fn open(keys: &Keys, sealed: &str, aad: &str) -> Option<Vec<u8>> {
    let raw = b64u_dec(sealed)?;
    if raw.len() < 12 + 16 {
        return None;
    }
    let (n, ct) = raw.split_at(12);
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &keys.data).ok()?);
    let mut buf = ct.to_vec();
    let nonce_b: [u8; 12] = n.try_into().ok()?;
    let plain = key.open_in_place(aead::Nonce::assume_unique_for_key(nonce_b), aead::Aad::from(aad.as_bytes()), &mut buf).ok()?;
    Some(plain.to_vec())
}

// -------------------------------------------------------------------- TOTP --------------------------------------------------------------

// TOTP (time based one time password) is the 6 digit code of an authenticator app.
// totp_at computes the code for one time step: the HMAC-SHA1 of the step counter under the shared secret,
// then a standard truncation in the totp module. SHA-1 is used because the TOTP standard requires it.
fn totp_at(secret: &[u8], counter: u64) -> u32 {
    let k = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    crate::totp::code_of(hmac::sign(&k, &counter.to_be_bytes()).as_ref())
}

/// Returns the accepted counter when `code` is valid for now +/- one step and newer than `last_counter`
/// (a code can be used once, doc 5.5.1 §5).
pub fn totp_check(secret: &[u8], code: u32, now_s: u64, last_counter: u64) -> Option<u64> {
    let c = crate::totp::counter(now_s);
    // Accept the current 30 second step and one step before and after, to allow small clock differences.
    // The condition cand > last_counter makes every code single use.
    for cand in [c.saturating_sub(1), c, c + 1] {
        if cand > last_counter && totp_at(secret, cand) == code {
            return Some(cand);
        }
    }
    None
}

// -------------------------------------------------------------- passwords (Argon2id) --------------------------------------------------------

use argon2::{password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString}, Algorithm, Argon2, Params, Version};

// argon() builds the Argon2id settings. Argon2id is a memory hard password hashing function,
// so guessing passwords on GPUs is expensive for an attacker.
fn argon() -> Argon2<'static> {
    // OWASP minimum for Argon2id: 19 MiB, 2 iterations, 1 lane.
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(19456, 2, 1, None).expect("argon2 params"))
}

/// CPU heavy: call through `tokio::task::spawn_blocking`.
pub fn hash_password(pw: &str) -> Option<String> {
    let salt = SaltString::encode_b64(&rand_bytes(16)).ok()?;
    argon().hash_password(pw.as_bytes(), &salt).ok().map(|h| h.to_string())
}

// verify_password checks a password against a stored PHC string (the hash, the salt and the settings in one text).
pub fn verify_password(pw: &str, phc: &str) -> bool {
    PasswordHash::new(phc).map(|h| argon().verify_password(pw.as_bytes(), &h).is_ok()).unwrap_or(false)
}

/// Hash verified when the account does not exist, so "unknown user" and "wrong password" cost the same time.
pub fn dummy_phc() -> &'static str {
    static D: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    D.get_or_init(|| hash_password(&rand_token(24)).unwrap_or_default())
}
