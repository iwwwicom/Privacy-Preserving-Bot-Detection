//! HTTP server and the request pipeline. Every request passes the same checks, in this order
//! (doc 5.5.1 Table 8, adapted): size/type -> route known -> app signature (boot verification) ->
//! version gate -> device known -> rate limit -> session token -> role/permission/2nd factor ->
//! step-up -> handler (ownership + property checks) -> audit. Any failure stops the request.
// Imports. router finds the route for a method and path. state and err hold the shared state and the error types.
// boot does the app signature and device checks. risk is the risk engine. crypto does hashing and signing.
// The api_* modules hold the real handlers (admin, market, ship, user).
use crate::router::{self, Access, Class, Found, H};
use crate::state::*;
use crate::{api_admin as admin, api_market as market, api_ship as ship, api_user as user, auth, boot, crypto, err::*, google, moderation, otp, risk, search, util};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{HeaderMap, Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use mongodb::bson::doc;
use serde_json::json;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

// MAX_BODY is the biggest request body we accept, 64 KB. A larger body gets HTTP 413 (too large). This stops memory exhaustion by huge uploads.
const MAX_BODY: usize = 64 * 1024;

// serve() is the web server loop. It binds the address, accepts connections and gives every connection its own task.
// A semaphore of 4096 permits is a simple cap on parallel connections and extra ones are dropped. Ctrl+C stops the loop.
pub async fn serve(st: S) -> Result<(), String> {
    let listener = TcpListener::bind(&st.cfg.bind).await.map_err(|e| format!("cannot bind {}: {e}", st.cfg.bind))?;
    eprintln!("amanav-backend listening on {} ({})", st.cfg.bind, if st.cfg.production { "production" } else { "development" });
    // ponytail: a plain connection cap. Put Cloudflare/Caddy in front for real DDoS protection.
    let permits = Arc::new(tokio::sync::Semaphore::new(4096));
    loop {
        tokio::select! {
            acc = listener.accept() => {
                let (stream, peer) = match acc {
                    Ok(x) => x,
                    Err(e) => { eprintln!("accept: {e}"); tokio::time::sleep(Duration::from_millis(50)).await; continue; }
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else { drop(stream); continue };
                let st = st.clone();
                tokio::spawn(async move {
                    // Hold the permit until the connection ends. It is returned automatically when this task finishes.
                    let _permit = permit;
                    let svc = hyper::service::service_fn(move |req| handle(st.clone(), peer, req));
                    // hyper handles the HTTP/1 protocol for us. header_read_timeout cuts off clients that send their headers too slowly (a slowloris attack).
                    // Every request is passed to handle().
                    let _ = hyper::server::conn::http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(10))
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
            _ = tokio::signal::ctrl_c() => { eprintln!("shutting down"); break; }
        }
    }
    Ok(())
}

// client_ip() works out who the caller is. By default it is the address of the TCP connection.
// If PROXY_IP_HEADER is set AND the connection comes from this same machine, we trust the last address in that header
// (a reverse proxy put it there). The demo uses this so that every scenario gets its own fake address.
fn client_ip(st: &S, peer: SocketAddr, h: &HeaderMap) -> IpAddr {
    // The proxy header is trusted only when the connection comes from this machine (tunnel/Caddy on localhost).
    if let Some(name) = &st.cfg.proxy_ip_header {
        if peer.ip().is_loopback() {
            if let Some(v) = h.get(name.as_str()).and_then(|v| v.to_str().ok()) {
                if let Ok(ip) = v.rsplit(',').next().unwrap_or("").trim().parse::<IpAddr>() {
                    return ip;
                }
            }
        }
    }
    peer.ip()
}

// handle() is the outer layer for ONE request. It does four jobs. It serves the website files for non-API paths.
// It runs process(), which is the whole pipeline, and measures the time. It reports any error to the risk engine
// so that a rejection adds points. Then it writes one JSON log line and builds the response with safe security headers.
async fn handle(st: S, peer: SocketAddr, req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    // The website: every path that is not an API route is answered from WEB_DIR (read-only, see web.rs).
    if let Some(root) = st.cfg.web_dir.as_deref() {
        let path = req.uri().path();
        if !(path.starts_with("/v1/") || path == "/healthz") {
            let inm = req.headers().get("if-none-match").and_then(|v| v.to_str().ok()).map(str::to_string);
            return Ok(crate::web::respond(root, req.method().as_str(), path, inm.as_deref(), st.cfg.production).await);
        }
    }
    // Start a timer, make a random request id (also sent back in x-request-id), find the client address and hash it.
    // The address is never logged raw, only a keyed hash.
    let t0 = Instant::now();
    let id = util::hex(&crypto::rand_bytes(8));
    let ip = client_ip(&st, peer, req.headers());
    let ip_hash = crypto::ip_hash(&st.keys, &ip.to_string());
    let (method, path) = (req.method().as_str().to_string(), req.uri().path().to_string());

    // who collects everything we learn about the caller during this request (address hash, device, user, path).
    // It is handed to the risk engine.
    let mut who = risk::Who { ip: ip_hash.clone(), ..Default::default() };
    let result = process(&st, ip, ip_hash.clone(), req, &id, &mut who).await;
    if let Err(e) = &result {
        risk::on_error(&st, &who, e).await;
    }
    let (status, body, ctype, retry, note) = match result {
        Ok(r) => (r.status, r.body, r.ctype, None, String::new()),
        Err(e) => {
            // The log line names the error code and, when the server knows, the reason (never sent to the client).
            let note = match &e.why {
                Some(w) => format!(",\"e\":\"{}\",\"why\":{}", e.code, json!(w)),
                None => format!(",\"e\":\"{}\"", e.code),
            };
            (e.status, error_body(&e, &id), "application/json", e.retry_after_ms, note)
        }
    };
    // One JSON line per request. Never the query string (it can carry OAuth codes) or any header.
    eprintln!(
        r#"{{"t":{},"id":"{}","m":"{}","p":"{}","s":{},"ms":{}{},"ip":"{}"}}"#,
        util::now_ms(),
        id,
        method,
        path.replace('"', ""),
        status,
        t0.elapsed().as_millis(),
        note,
        ip_hash
    );

    // Build the response. Security headers: no-store (do not cache), nosniff (the browser must not guess the content type),
    // no-referrer, and HSTS in production (always use https). HTML answers get a strict Content Security Policy.
    // A Retry-After header is added when the client has to wait.
    let mut b = Response::builder()
        .status(status)
        .header("content-type", ctype)
        .header("cache-control", "no-store")
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-request-id", id.as_str());
    if st.cfg.production {
        b = b.header("strict-transport-security", "max-age=31536000; includeSubDomains");
    }
    if ctype.starts_with("text/html") {
        b = b.header("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'");
    }
    if let Some(ms) = retry {
        b = b.header("retry-after", ((ms + 999) / 1000).to_string());
    }
    Ok(b.body(Full::new(Bytes::from(body))).unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))))
}

// parse_query() reads the URL query string safely: at most 16 pairs, keys up to 32 and values up to 512 characters, percent decoded.
fn parse_query(q: Option<&str>) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for pair in q.unwrap_or("").split('&').take(16) {
        if let Some((k, v)) = pair.split_once('=') {
            if let (Some(k), Some(v)) = (util::pct_decode(k), util::pct_decode(v)) {
                if k.len() <= 32 && v.len() <= 512 {
                    m.insert(k, v);
                }
            }
        }
    }
    m
}

// Rate limit table. Every route has a class (Open, Auth, Otp, Poll, Read, Write, Upload, Admin).
// The class decides three buckets: per address, per device and per user. cap is the burst size and rate is tokens per second.
// Auth and Otp have tiny rates on purpose, because sign-in and SMS codes are what attackers go after.
/// (ip cap, ip/s, device cap, device/s, user cap, user/s). Capacity = burst, rate = sustained tokens per second.
fn limits(c: Class) -> [(f64, f64); 3] {
    match c {
        Class::Open => [(30.0, 0.5), (0.0, 0.0), (0.0, 0.0)],
        Class::Auth => [(20.0, 0.33), (20.0, 0.006), (0.0, 0.0)],
        Class::Otp => [(10.0, 0.01), (10.0, 0.003), (0.0, 0.0)],
        Class::Poll => [(200.0, 1.0), (200.0, 1.0), (0.0, 0.0)],
        Class::Read => [(200.0, 6.0), (0.0, 0.0), (120.0, 4.0)],
        Class::Write => [(60.0, 1.0), (0.0, 0.0), (30.0, 0.5)],
        Class::Upload => [(30.0, 0.2), (0.0, 0.0), (15.0, 0.05)],
        Class::Admin => [(200.0, 6.0), (0.0, 0.0), (120.0, 4.0)],
    }
}

// take() spends one token from a bucket. A cap of 0 means no limit for that bucket.
// If the bucket is empty it returns a 429 too many requests error that carries the wait time.
fn take(st: &S, key: String, lim: (f64, f64)) -> Result<(), ApiErr> {
    if lim.0 <= 0.0 {
        return Ok(());
    }
    st.lim.take(&key, lim.0, lim.1, st.mono_ms()).map_err(ApiErr::too_many)
}

// process() IS the pipeline. Read it from top to bottom, every step can stop the request with an error.
// 1 global per-address bucket. 2 canary key and decoys. 3 route lookup (404 or 405). 4 body size and type.
// 5 app signature and app version policy. 6 device known. 7 risk observe. 8 rate limits by class. 9 session token.
// 10 risk gate (the score decides, proof of work). 11 authorization (roles and MFA). 12 the handler.
async fn process(st: &S, ip: IpAddr, ip_hash: String, req: Request<Incoming>, id: &str, who: &mut risk::Who) -> Res {
    let (parts, body) = req.into_parts();
    let method = parts.method.as_str().to_string();
    let path = parts.uri.path().to_string();
    let raw_pq = parts.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| path.clone());
    let h = &parts.headers;
    let hv = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_string();

    // who.net keeps a small, shortened copy of network facts (user agent, language, app platform and version).
    // It is stored as sealed evidence later, but only if the score reaches 70.
    who.net = json!({"ip": ip.to_string(), "ua": hv("user-agent").chars().take(160).collect::<String>(), "lang": hv("accept-language").chars().take(64).collect::<String>(),
        "platform": hv("x-app-platform").chars().take(16).collect::<String>(), "version": hv("x-app-version").chars().take(24).collect::<String>()});
    if method != "OPTIONS" && path != "/favicon.ico" {
        who.path = format!("{method} {path}");
    }

    // Global per-address bucket first: scanners hitting unknown paths are throttled too.
    take(st, format!("ip:all:{ip_hash}"), (300.0, 10.0))?;

    // Decoys. A valid token on a trap path pins it to the account and device, not only the address.
    let token = hv("authorization").strip_prefix("Bearer ").map(|t| t.trim().to_string()).unwrap_or_default();
    if risk::is_canary(&token) {
        risk::bump(st, who, "canary_key_used").await;
        return Err(ApiErr::unauth("key_invalid"));
    }
    if risk::is_trap(&path) {
        if let Some(claims) = crypto::access_verify(&st.keys, &token) {
            who.dev = claims.dev;
            who.usr = claims.sub;
        }
    }
    if let Some(r) = risk::decoy(st, who, &path).await {
        return Ok(r);
    }

    // Route lookup. An unknown path gives 404 and a known path with the wrong method gives 405.
    // Both are reported to the risk engine as small signals (unknown_path and wrong_method).
    let (route, params) = match router::find(&method, &path) {
        Found::Hit(r, p) => (r, p),
        Found::MethodNotAllowed => return Err(ApiErr::new(405, "method_not_allowed")),
        Found::NotFound => return Err(ApiErr::not_found()),
    };
    who.routed = true;
    if st.cfg.require_tls_proxy && route.h != H::Health && hv("x-forwarded-proto") != "https" {
        return Err(ApiErr::bad("https_required"));
    }

    // Read the body only for POST, PUT and PATCH. Check the declared size first, then read with a hard limit and a 10 second timeout.
    // Too big gives 413 and too slow gives 408.
    let bytes = if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
        if let Some(len) = h.get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<usize>().ok()) {
            if len > MAX_BODY {
                return Err(ApiErr::new(413, "too_large"));
            }
        }
        match tokio::time::timeout(Duration::from_secs(10), Limited::new(body, MAX_BODY).collect()).await {
            Ok(Ok(c)) => c.to_bytes(),
            Ok(Err(_)) => return Err(ApiErr::new(413, "too_large")),
            Err(_) => return Err(ApiErr::new(408, "timeout")),
        }
    } else {
        Bytes::new()
    };
    // A body must be JSON, otherwise the answer is 415.
    if !bytes.is_empty() && !hv("content-type").starts_with("application/json") {
        return Err(ApiErr::new(415, "unsupported_media_type"));
    }

    let platform = hv("x-app-platform").to_ascii_lowercase();
    let bearer = hv("authorization").strip_prefix("Bearer ").map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
    // Req is the clean, validated request object that is passed on. Every header value is cut to a safe length.
    let r = Req {
        method,
        path,
        query: parse_query(parts.uri.query()),
        body: bytes,
        ip,
        ip_hash: ip_hash.clone(),
        id: id.to_string(),
        device_id: hv("x-device-id").chars().take(40).collect(),
        platform: platform.clone(),
        version: hv("x-app-version").chars().take(24).collect(),
        build: hv("x-app-build").parse::<i64>().unwrap_or(-1),
        kid: hv("x-app-kid").chars().take(16).collect(),
        ua: hv("user-agent").chars().take(160).collect(),
        lang: hv("accept-language").chars().take(64).collect(),
        bearer,
        params,
    };

    // Boot verification: is this our app, and is this build still allowed?
    if !route.unsigned {
        let keyless_dev = !st.cfg.production && st.cfg.app_keys.is_empty();
        if !crate::policy::valid_platform(&platform) || r.build < 0 || (!keyless_dev && !crate::policy::valid_slug(&r.kid, 16)) {
            let shown: String = platform.chars().take(16).collect();
            return Err(ApiErr::unauth("app_unverified").why(format!("request rejected before the signature check: platform '{}', build {}, kid '{}' (are the x-app-* headers missing?)", shown, r.build, r.kid)));
        }
        // Check the HMAC request signature. This is the first wall that a script without the app key cannot pass.
        boot::verify_signature(st, &r, &raw_pq, &hv("x-app-ts"), &hv("x-app-nonce"), &hv("x-app-sig"))?;
        // Check the app version policy. An old build can be told to update (426) and maintenance mode returns 503.
        if route.h != H::Boot {
            let pol = boot::app_policy(st, &platform).await;
            let s = boot::status_of(&pol, r.build, &r.kid);
            if s == crate::policy::VStatus::Maintenance {
                return Err(ApiErr::new(503, "maintenance").with(json!({"message": pol.message})));
            }
            if s.locks_out() {
                return Err(ApiErr::new(426, "update_required")
                    .with(json!({"status": s.as_str(), "latest_version": pol.latest_version, "update_url": pol.update_url, "message": pol.message})));
            }
        }
    }
    // Every route except health, boot and a few callbacks needs a known device id. The device must have been registered by /v1/boot.
    if !matches!(route.h, H::Health | H::Boot | H::GoogleCallback | H::ExtLive) {
        if r.device_id.is_empty() {
            return Err(ApiErr::unauth("device_required"));
        }
        match boot::device_ok(st, &r.device_id).await {
            // A blocked device may still read its ban and send its one appeal, nothing else.
            Err(e) if e.code == "device_blocked" && matches!(route.h, H::AppealGet | H::AppealSend) => {}
            other => other?,
        }
        who.dev = r.device_id.clone(); // proven: signed request, known device
    }
    // Tell the risk engine about this request (observe). From here on rules like machine_timing and burst can look at it.
    risk::observe(st, who, route).await;

    // Rate limits by class (address, device, then user once known).
    let lim = limits(route.class);
    let cls = format!("{:?}", route.class);
    take(st, format!("ip:{cls}:{ip_hash}"), lim[0])?;
    if !r.device_id.is_empty() {
        take(st, format!("dev:{cls}:{}", r.device_id), lim[1])?;
    }

    // Session token.
    let mut auth = None;
    if route.access != Access::Public {
        let tok = r.bearer.as_deref().ok_or_else(|| ApiErr::unauth("unauthorized"))?;
        let claims = crypto::access_verify(&st.keys, tok).ok_or_else(|| ApiErr::unauth("token_invalid"))?;
        if claims.dev != r.device_id {
            return Err(ApiErr::unauth("device_mismatch"));
        }
        let a = auth::load_auth(st, &claims).await?;
        who.usr = a.user_id.clone();
        take(st, format!("usr:{cls}:{}", a.user_id), lim[2])?;
        auth = Some(a);
    }

    // Risk gate. The score of this address, device and user decides the rate limit factor, whether proof of work is needed
    // (the x-pow header) and whether this route is closed. A failure returns challenge_required or a block.
    risk::gate(st, who, route, auth.as_ref(), &hv("x-pow"), if lim[2].0 > 0.0 { lim[2] } else { lim[1] }).await?;

    // All checks passed. Build the context, run the role and permission checks, then call the handler.
    let c = Ctx { st: st.clone(), req: r, auth, route };
    authorize(&c)?;
    dispatch(&c).await
}

/// Role / permission / second factor / step-up. Every refusal is audited.
fn authorize(c: &Ctx) -> Result<(), ApiErr> {
    let rt = c.route;
    let Some(a) = &c.auth else { return Ok(()) };
    // deny() writes an audit record and returns the error. Every refusal is audited.
    let deny = |status: u16, code: &'static str, why: &str| {
        c.audit("authz.denied", &format!("{} {}", rt.m, rt.pattern), "denied", why, doc! {});
        ApiErr::new(status, code)
    };
    // A user who must change the password can only use a few routes.
    if a.must_change_password && !matches!(rt.h, H::Me | H::PasswordChange | H::Logout | H::LogoutAll) {
        return Err(deny(403, "password_change_required", "must_change_password"));
    }
    // Access levels. Public needs nothing. Session needs a login. Active needs finished onboarding. StaffSession needs a staff role.
    // Perm needs a named permission, and admin permissions also need MFA (a second proof of identity).
    match rt.access {
        Access::Public | Access::Session => {}
        Access::Active => {
            if !a.stage_active {
                return Err(deny(403, "onboarding_required", "stage"));
            }
        }
        Access::StaffSession => {
            if !a.role.is_platform() {
                return Err(deny(403, "forbidden", "not_staff"));
            }
        }
        Access::Perm(p) => {
            if !a.can(p) {
                return Err(deny(403, "forbidden", "permission"));
            }
            if p.is_admin() && !a.mfa_ok {
                return Err(deny(403, "mfa_required", "mfa").with(json!({"enrolled": a.mfa_enrolled})));
            }
        }
    }
    // Step-up: some routes need a recent re-login, otherwise the answer is reauth_required.
    if rt.stepup && a.stepup_until <= util::now_ms() {
        return Err(ApiErr::unauth("reauth_required"));
    }
    Ok(())
}

// dispatch() maps the matched route (an enum value) to its handler function. It is one big match,
// so adding a route without a handler does not even compile.
async fn dispatch(c: &Ctx) -> Res {
    match c.route.h {
        H::Health => ok(json!({"ok": true})),
        H::Boot => boot::boot(c).await,
        H::AuthGuest => auth::guest(c).await,
        H::GoogleStart => google::start(c).await,
        H::GoogleCallback => google::callback(c).await,
        H::GooglePoll => google::poll(c).await,
        H::OtpRequest => otp::request(c).await,
        H::OtpVerify => otp::verify_login(c).await,
        H::PasswordLogin => auth::password_login(c).await,
        H::Refresh => auth::refresh(c).await,
        H::Logout => auth::logout(c).await,
        H::LogoutAll => auth::logout_all(c).await,
        H::PasswordChange => auth::password_change(c).await,
        H::MfaEnroll => auth::mfa_enroll(c).await,
        H::MfaVerify => auth::mfa_verify(c).await,
        H::Me => user::me(c).await,
        H::MePhoneRequest => otp::me_phone_request(c).await,
        H::MePhoneVerify => otp::me_phone_verify(c).await,
        H::AvatarUploadSig => user::avatar_upload_sig(c).await,
        H::SetAvatar => user::set_avatar(c).await,
        H::RemoveAvatar => user::remove_avatar(c).await,
        H::UsernameCheck => user::username_check(c).await,
        H::UsernameSet => user::username_set(c).await,
        H::OnbRole => user::onb_role(c).await,
        H::OnbProfile => user::onb_profile(c).await,
        H::OnbComplete => user::onb_complete(c).await,
        H::KycUploadSig => user::kyc_upload_sig(c).await,
        H::KycAddDoc => user::kyc_add_doc(c).await,
        H::KycSubmit => user::kyc_submit(c).await,
        H::KycStatus => user::kyc_status(c).await,
        H::CompaniesList => market::companies_list(c).await,
        H::CompanyGet => market::company_get(c).await,
        H::ReviewsList => market::reviews_list(c).await,
        H::ReviewCreate => market::review_create(c).await,
        H::ListingUploadSig => market::listing_upload_sig(c).await,
        H::ListingCreate => market::listing_create(c).await,
        H::ListingsMine => market::listings_mine(c).await,
        H::ListingDelete => market::listing_delete(c).await,
        H::OrderCreate => market::order_create(c).await,
        H::OrdersList => market::orders_list(c).await,
        H::CompanyMine => market::company_mine(c).await,
        H::CompanyOrders => market::company_orders(c).await,
        H::CompanyOrderStatus => market::company_order_status(c).await,
        H::MembersList => market::members_list(c).await,
        H::MemberCreate => market::member_create(c).await,
        H::MemberUpdate => market::member_update(c).await,
        H::MemberDelete => market::member_delete(c).await,
        H::AdminKycList => admin::kyc_list(c).await,
        H::AdminKycGet => admin::kyc_get(c).await,
        H::AdminKycDocLink => admin::kyc_doc_link(c).await,
        H::AdminKycDecision => admin::kyc_decision(c).await,
        H::AdminUsers => admin::users(c).await,
        H::AdminUserStatus => admin::user_status(c).await,
        H::AdminStaffList => admin::staff_list(c).await,
        H::AdminStaffAdd => admin::staff_add(c).await,
        H::AdminStaffRemove => admin::staff_remove(c).await,
        H::AdminAudit => admin::audit(c).await,
        H::AdminPolicyGet => admin::policy_get(c).await,
        H::AdminPolicyPut => admin::policy_put(c).await,
        H::Categories => ship::categories(c).await,
        H::CompanyAccess => ship::company_access(c).await,
        H::CompanyTracking => ship::company_tracking(c).await,
        H::RolesList => ship::roles_list(c).await,
        H::RoleCreate => ship::role_create(c).await,
        H::RoleUpdate => ship::role_update(c).await,
        H::RoleDelete => ship::role_delete(c).await,
        H::MemberRole => ship::member_role(c).await,
        H::KeysList => ship::keys_list(c).await,
        H::KeysCreate => ship::keys_create(c).await,
        H::KeysDelete => ship::keys_delete(c).await,
        H::ShipList => ship::ship_list(c).await,
        H::ShipCreate => ship::ship_create(c).await,
        H::ShipScan => ship::ship_scan(c).await,
        H::ShipGet => ship::ship_get(c).await,
        H::ShipLive => ship::ship_live(c).await,
        H::ExtLive => ship::ext_live(c).await,
        H::AdminRiskList => risk::list(c).await,
        H::AdminRiskGet => risk::get(c).await,
        H::AdminRiskReveal => risk::reveal(c).await,
        H::AdminRiskDecide => risk::decide(c).await,
        H::ReportCreate => moderation::report_create(c).await,
        H::AppealGet => moderation::appeal_get(c).await,
        H::AppealSend => moderation::appeal_send(c).await,
        H::AdminOverview => search::overview(c).await,
        H::AdminSearch => search::search(c).await,
        H::AdminLogs => search::logs(c).await,
        H::AdminReports => moderation::reports_list(c).await,
        H::AdminReportGet => moderation::report_get(c).await,
        H::AdminModerate => moderation::moderate(c).await,
        H::AdminAppeals => moderation::appeals_list(c).await,
        H::AdminAppealGet => moderation::appeal_get_admin(c).await,
        H::AdminAppealDecide => moderation::appeal_decide(c).await,
    }
}
