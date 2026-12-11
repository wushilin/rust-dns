//! In-process tests of the sign-in flow: the real router and handlers over
//! an in-memory database, with the TOTP clock pinned so time steps are
//! deterministic (no sleeping for the next 30-second window).

use super::*;
use crate::model::NewUser;
use axum::body::Body;
use axum::http::{Request as HttpRequest, StatusCode};
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

/// A pinned time (seconds); TOTP step = t / 30.
const T0: u64 = 1_800_000_000;

struct Harness {
    app: Router,
    state: Arc<AppState>,
    now: Arc<AtomicU64>,
}

struct Resp {
    status: StatusCode,
    json: serde_json::Value,
    cookie: Option<String>,
    retry_after: Option<String>,
}

impl Harness {
    fn new() -> Harness {
        Self::with_backoff(1000)
    }

    fn with_backoff(login_backoff_after: u32) -> Harness {
        Self::with_config(login_backoff_after, "")
    }

    /// `web_extra`: more `[web_console]` lines.
    fn with_config(login_backoff_after: u32, web_extra: &str) -> Harness {
        let cfg: Config = toml::from_str(&format!(
            "[web_console]\nlogin_attempts_per_minute = 1000\n{web_extra}\n[root]\npassword = \"x\"\n[backup]\ndir = \"\"",
        ))
        .unwrap();
        let cfg = Arc::new(cfg);
        let storage = Arc::new(Storage::open_memory().unwrap());
        let cache = Arc::new(Cache::new(crate::cache::Catalog::empty()));
        let bus = Arc::new(Bus::new(64, 64));
        let mutator = Arc::new(Mutator::new(
            storage.clone(),
            cache.clone(),
            bus.clone(),
            "",
            "",
        ));
        let accounts = Arc::new(crate::mutation::accounts::Accounts::new(storage.clone()));
        accounts.set_bus(bus.clone());
        let limiter = Arc::new(RateLimiter::new(0, Duration::from_secs(1), 10));
        let dns = Arc::new(DnsServer::new(
            cache.clone(),
            bus.clone(),
            limiter.clone(),
            &cfg,
        ));
        let reloader = Arc::new(crate::reload::Reloader {
            path: "unused.toml".into(),
            current: arc_swap::ArcSwap::from(cfg.clone()),
            dns: dns.clone(),
            mutator: mutator.clone(),
            accounts: accounts.clone(),
        });
        let now = Arc::new(AtomicU64::new(T0));
        let clock_now = now.clone();
        let repl = crate::replication::Replication::new(
            storage.clone(),
            mutator.clone(),
            dns.clone(),
            reloader.clone(),
            "unused.toml".into(),
        );
        let state = Arc::new(AppState {
            cfg: cfg.clone(),
            storage,
            cache,
            mutator,
            accounts,
            bus,
            dns,
            reloader,
            limiter,
            login_limiter: RateLimiter::new(1000, Duration::from_secs(60), 100),
            guard: guard::AttemptGuard::new(login_backoff_after),
            clock: Arc::new(move || clock_now.load(Ordering::SeqCst)),
            trusted: vec![],
            started: Instant::now(),
            repl,
        });
        Harness {
            app: router(state.clone()),
            state,
            now,
        }
    }

    fn step(&self) -> u64 {
        self.now.load(Ordering::SeqCst) / 30
    }

    fn advance_steps(&self, n: u64) {
        self.now.fetch_add(30 * n, Ordering::SeqCst);
    }

    /// A user with a password and, optionally, an enrolled TOTP secret.
    fn user(&self, name: &str, password: &str, totp_secret: Option<&str>) -> crate::model::User {
        let actor = crate::model::Actor {
            name: "test".into(),
            ip: "127.0.0.1".into(),
        };
        let u = self
            .state
            .accounts
            .create_user(
                &actor,
                &NewUser {
                    username: name.into(),
                    password_hash: crate::auth::hash_password(password).unwrap(),
                    display_name: String::new(),
                    is_admin: false,
                    mfa_required: false,
                },
            )
            .unwrap();
        match totp_secret {
            Some(s) => self
                .state
                .accounts
                .run(&actor, "mfa_enroll", |t| {
                    let u = t.set_mfa(u.id, Some(s))?;
                    t.set_recovery_codes(&u, &[crate::auth::sha256_hex("abcde12345")])?;
                    Ok(u)
                })
                .unwrap(),
            None => u,
        }
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> Resp {
        let mut b = HttpRequest::builder()
            .method(method)
            .uri(format!("/rust-dns/api{path}"))
            .header("x-requested-with", "rust-dns");
        match cookie {
            // An API token instead of a session cookie.
            Some(c) if c.starts_with("Bearer ") => b = b.header("authorization", c),
            Some(c) => {
                // O7: the session's CSRF token, as the console sends it.
                if let Some(tok) = c.split_once('=').map(|(_, v)| v) {
                    b = b.header("x-csrf-token", super::session::csrf_token(tok));
                }
                b = b.header("cookie", c)
            }
            None => {}
        }
        let req = match body {
            Some(j) => b
                .header("content-type", "application/json")
                .body(Body::from(j.to_string()))
                .unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let cookie = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| !v.contains("Max-Age=0"))
            .and_then(|v| v.split(';').next())
            .map(str::to_string);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        Resp {
            status,
            json,
            cookie,
            retry_after,
        }
    }

    async fn login(&self, user: &str, pw: &str) -> Resp {
        self.call(
            "POST",
            "/auth/login",
            None,
            Some(serde_json::json!({ "username": user, "password": pw })),
        )
        .await
    }

    async fn mfa(&self, cookie: &str, code: &str) -> Resp {
        self.call(
            "POST",
            "/auth/mfa",
            Some(cookie),
            Some(serde_json::json!({ "code": code })),
        )
        .await
    }
}

const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

fn code(step: u64) -> String {
    crate::auth::totp_code_for(SECRET, step)
}

/// Owner test 1a: with MFA enrolled, the password alone yields a session
/// that is still waiting for a code; protected endpoints refuse it until a
/// valid TOTP (or recovery code) is given.
#[tokio::test]
async fn login_requires_mfa_when_enabled() {
    let h = Harness::new();
    h.user("mia", "mia-password-1", Some(SECRET));
    let r = h.login("mia", "mia-password-1").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["status"], "mfa_required", "{}", r.json);
    let cookie = r.cookie.expect("pending session cookie");
    let me = h.call("GET", "/me", Some(&cookie), None).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    assert_eq!(me.json["code"], "mfa_required");
    // A wrong code does not activate it.
    let bad = h.mfa(&cookie, "000000").await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        h.call("GET", "/me", Some(&cookie), None).await.status,
        StatusCode::UNAUTHORIZED
    );
    // A valid TOTP does.
    let ok = h.mfa(&cookie, &code(h.step())).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.json);
    let me = h.call("GET", "/me", Some(&cookie), None).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json["user"]["username"], "mia");

    // So does a recovery code, on another pending session.
    let r = h.login("mia", "mia-password-1").await;
    let cookie = r.cookie.unwrap();
    assert_eq!(
        h.call("GET", "/me", Some(&cookie), None).await.status,
        StatusCode::UNAUTHORIZED
    );
    let ok = h.mfa(&cookie, "ABCDE-12345").await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.json);
    assert_eq!(ok.json["used_recovery_code"], true);
    assert_eq!(
        h.call("GET", "/me", Some(&cookie), None).await.status,
        StatusCode::OK
    );
}

/// Owner test 1b: without MFA the password gives an active session at once;
/// there is no code step to take.
#[tokio::test]
async fn login_without_mfa_is_direct() {
    let h = Harness::new();
    h.user("nora", "nora-password-1", None);
    let r = h.login("nora", "nora-password-1").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json["status"], "ok", "{}", r.json);
    let cookie = r.cookie.expect("session cookie");
    let me = h.call("GET", "/me", Some(&cookie), None).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json["user"]["username"], "nora");
    // A TOTP is not a step for this session.
    let r = h.mfa(&cookie, &code(h.step())).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
}

/// Owner test 1c: a wrong password never yields a session or reaches the
/// code step, with or without MFA.
#[tokio::test]
async fn wrong_password_never_reaches_mfa() {
    let h = Harness::new();
    h.user("mia", "mia-password-1", Some(SECRET));
    h.user("nora", "nora-password-1", None);
    for user in ["mia", "nora", "nobody"] {
        let r = h.login(user, "wrong-password").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{user}");
        assert!(r.cookie.is_none(), "{user}: no session cookie");
        assert_ne!(r.json["status"], "mfa_required");
    }
    // Without a pending session the code step is unreachable.
    let r = h
        .call(
            "POST",
            "/auth/mfa",
            None,
            Some(serde_json::json!({ "code": code(h.step()) })),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.json["code"], "login_required");
    assert!(
        h.state.storage.list_sessions(1).unwrap().is_empty(),
        "no session was created"
    );
}

/// Owner test 2 (same process): an accepted code cannot be used again for
/// the same user, on a new sign-in or on other code-checking endpoints;
/// the next step's code is accepted.
#[tokio::test]
async fn totp_code_cannot_be_reused_same_process() {
    let h = Harness::new();
    h.user("mia", "mia-password-1", Some(SECRET));
    let x = code(h.step());
    let first = h.login("mia", "mia-password-1").await.cookie.unwrap();
    assert_eq!(h.mfa(&first, &x).await.status, StatusCode::OK);

    // Same code, new pending session: refused, and the session stays pending.
    let second = h.login("mia", "mia-password-1").await.cookie.unwrap();
    let r = h.mfa(&second, &x).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.json);
    assert_eq!(
        h.call("GET", "/me", Some(&second), None).await.status,
        StatusCode::UNAUTHORIZED
    );
    // An older step (still inside the skew window) is refused as well.
    let r = h.mfa(&second, &code(h.step() - 1)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // Other endpoints that check a code refuse the replay too.
    for path in ["/me/mfa/recovery", "/me/mfa/disable"] {
        let r = h
            .call(
                "POST",
                path,
                Some(&first),
                Some(serde_json::json!({ "code": x })),
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}: {}", r.json);
    }

    // The next time step's code is accepted (once).
    h.advance_steps(1);
    let y = code(h.step());
    assert_eq!(h.mfa(&second, &y).await.status, StatusCode::OK);
    let r = h
        .call(
            "POST",
            "/me/mfa/recovery",
            Some(&first),
            Some(serde_json::json!({ "code": y })),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "y was just used");
    let r = h
        .call(
            "POST",
            "/me/mfa/recovery",
            Some(&first),
            Some(serde_json::json!({ "code": code(h.step() + 1) })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
}

/// M6/M2: each session gets five wrong codes; then it is deleted.
#[tokio::test]
async fn code_attempts_are_limited_per_session() {
    let h = Harness::new();
    h.user("mia", "mia-password-1", Some(SECRET));
    let cookie = h.login("mia", "mia-password-1").await.cookie.unwrap();
    for i in 0..4 {
        let r = h.mfa(&cookie, &format!("{:06}", 100000 + i)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert_ne!(r.json["code"], "login_required", "attempt {i}");
    }
    let r = h.mfa(&cookie, "999999").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        r.json["code"], "login_required",
        "session deleted: {}",
        r.json
    );
    // Even the right code no longer helps on that session.
    let r = h.mfa(&cookie, &code(h.step())).await;
    assert_eq!(r.json["code"], "login_required");
}

/// M6: replacing an enrolled authenticator needs the current factor.
#[tokio::test]
async fn re_enrollment_needs_the_current_factor() {
    let h = Harness::new();
    h.user("mia", "mia-password-1", Some(SECRET));
    let cookie = h.login("mia", "mia-password-1").await.cookie.unwrap();
    assert_eq!(h.mfa(&cookie, &code(h.step())).await.status, StatusCode::OK);
    let r = h
        .call(
            "POST",
            "/me/mfa/start",
            Some(&cookie),
            Some(serde_json::json!({})),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.json);
    let r = h
        .call(
            "POST",
            "/me/mfa/start",
            Some(&cookie),
            Some(serde_json::json!({ "password": "wrong" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = h
        .call(
            "POST",
            "/me/mfa/start",
            Some(&cookie),
            Some(serde_json::json!({ "password": "mia-password-1" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let r = h
        .call(
            "POST",
            "/me/mfa/start",
            Some(&cookie),
            Some(serde_json::json!({ "code": code(h.step() + 1) })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
}

/// M7: changing the own password signs out the user's other sessions (API
/// tokens are not affected); the current session stays.
#[tokio::test]
async fn password_change_revokes_other_sessions() {
    let h = Harness::new();
    h.user("nora", "nora-password-1", None);
    let a = h.login("nora", "nora-password-1").await.cookie.unwrap();
    let b = h.login("nora", "nora-password-1").await.cookie.unwrap();
    let r = h
        .call(
            "PUT",
            "/me/password",
            Some(&a),
            Some(serde_json::json!({ "current_password": "nora-password-1", "new_password": "nora-password-2" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(
        h.call("GET", "/me", Some(&a), None).await.status,
        StatusCode::OK
    );
    assert_eq!(
        h.call("GET", "/me", Some(&b), None).await.status,
        StatusCode::UNAUTHORIZED,
        "the other session is signed out"
    );
    let log = h.state.storage.audit_after(0, 100).unwrap();
    assert!(log
        .iter()
        .any(|e| e.operation == "change_password" && e.action == "session.revoke_others"));
}

/// M2: failures for one account slow it down (429 with Retry-After) before
/// the password is even checked; other accounts are unaffected.
#[tokio::test]
async fn failed_logins_back_off_per_account() {
    let h = Harness::with_backoff(3);
    h.user("nora", "nora-password-1", None);
    h.user("olga", "olga-password-1", None);
    for i in 0..4 {
        let r = h.login("nora", "wrong-password").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "attempt {i}");
    }
    // Now waiting: even the right password is refused, without being checked.
    let r = h.login("nora", "nora-password-1").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.json);
    assert_eq!(r.retry_after.as_deref(), Some("1"));
    assert!(r.cookie.is_none());
    let r = h.login("olga", "olga-password-1").await;
    assert_eq!(r.status, StatusCode::OK, "another account is not affected");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let r = h.login("nora", "nora-password-1").await;
    assert_eq!(r.status, StatusCode::OK, "after the wait: {}", r.json);
}

/// Every mutating operation in the OpenAPI document (so every route: the
/// document is generated from the router) is refused on a read-only
/// standby, except the explicit allowlist, and documents the 409.
#[tokio::test]
async fn read_only_standby_refuses_every_mutating_operation() {
    let h = Harness::new();
    let doc = serde_json::to_value(openapi_doc()).unwrap();
    h.state
        .mutator
        .gate()
        .close("this server is a read-only standby of https://dns1.example.net:8053; make changes on the primary");
    let mut refused = 0;
    let mut allowed = 0;
    for (path, item) in doc["paths"].as_object().unwrap() {
        for method in ["put", "post", "delete", "patch"] {
            let Some(op) = item.get(method) else { continue };
            let upper = method.to_uppercase();
            let concrete = path
                .replace("{zone}", "a.test")
                .replace("{username}", "bob")
                .replace("{name}", "k1.")
                .replace("{type}", "A")
                .replace("{id}", "1");
            assert!(
                !concrete.contains('{'),
                "unhandled path parameter in {path}"
            );
            let r = h
                .call(&upper, &concrete, None, Some(serde_json::json!({})))
                .await;
            let read_only =
                r.status == StatusCode::CONFLICT && r.json["code"] == "read_only_standby";
            if STANDBY_WRITABLE
                .iter()
                .any(|(m, t)| *m == upper && t == path)
            {
                assert!(!read_only, "{upper} {path} is allowed on a standby");
                allowed += 1;
            } else {
                assert!(
                    read_only,
                    "{upper} {path} must be refused on a standby, got {} {}",
                    r.status, r.json
                );
                assert!(r.json["error"]
                    .as_str()
                    .unwrap()
                    .contains("dns1.example.net"));
                let doc409 = op["responses"]["409"]["$ref"].as_str().unwrap_or("");
                assert!(
                    doc409.ends_with("/ReadOnly") || doc409.ends_with("/ConflictOrReadOnly"),
                    "{upper} {path} documents the read-only 409: {doc409}"
                );
                refused += 1;
            }
        }
    }
    assert_eq!(
        allowed,
        STANDBY_WRITABLE.len(),
        "every allowlist entry is a real route"
    );
    assert!(refused >= 25, "refused {refused}");
    // DNS writes are refused below the API too (background writers).
    let err = h
        .state
        .mutator
        .create_zone(
            crate::model::Actor {
                name: "system".into(),
                ip: "expiry".into(),
            },
            crate::model::ZoneInput {
                name: Some("x.test".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, crate::mutation::MutationError::ReadOnly(_)));
    // Reads and sign-in still work.
    let r = h.call("GET", "/health", None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    h.state.mutator.gate().open();
    let r = h
        .call("POST", "/zones", None, Some(serde_json::json!({})))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "writable again");
}

#[test]
fn path_templates_match_single_segments() {
    assert!(path_matches("/me/sessions/{id}", "/me/sessions/12"));
    assert!(!path_matches("/me/sessions/{id}", "/me/sessions/12/x"));
    assert!(!path_matches("/me/sessions/{id}", "/me/sessions/"));
    assert!(path_matches(
        "/tsig/keys/{name}/reveal",
        "/tsig/keys/k1./reveal"
    ));
    assert!(!path_matches(
        "/tsig/keys/{name}/reveal",
        "/tsig/keys/k1./delete"
    ));
    assert!(allowed_when_read_only("GET", "/zones"));
    assert!(!allowed_when_read_only("POST", "/zones"));
    assert!(allowed_when_read_only("POST", "/auth/login"));
}

/// K1: `GET /status` publishes exactly [`STANDBY_WRITABLE`] (the console's
/// client-side guard refuses every other write on a standby), on a primary
/// and on a read-only server alike.
#[tokio::test]
async fn status_publishes_the_standby_allowlist() {
    let h = Harness::new();
    h.user("nora", "nora-password-1", None);
    let cookie = h
        .login("nora", "nora-password-1")
        .await
        .cookie
        .expect("session");
    let want: Vec<serde_json::Value> = STANDBY_WRITABLE
        .iter()
        .map(|(m, p)| serde_json::json!({ "method": m, "path": p }))
        .collect();
    for closed in [false, true] {
        if closed {
            h.state
                .mutator
                .gate()
                .close("this server is a read-only standby of https://dns1.example.net:8053");
        }
        let r = h.call("GET", "/status", Some(&cookie), None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json);
        assert_eq!(
            r.json["replication"]["standby_writable"],
            serde_json::Value::Array(want.clone()),
            "read-only: {closed}"
        );
    }
    for (m, p) in [
        ("POST", "/blocklists/refresh"),
        ("POST", "/blocklists/test"),
    ] {
        assert!(allowed_when_read_only(m, p), "{m} {p}");
    }
    assert!(!allowed_when_read_only("PUT", "/blocklists"));
}

/// B3: while a long write (a large import) holds the write connection, API
/// reads and DNS answers stay fast, also when more account writes than
/// runtime workers are waiting for it. Account writes are synchronous calls
/// from handlers: `Storage::write` hands the worker's other tasks to another
/// thread first (`storage::blocking`), and reads use the read connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_reads_and_dns_stay_fast_during_a_long_write() {
    use crate::mutation::{ExportDoc, ExportRecord, ExportZone, ImportMode};
    use hickory_proto::op::{Message, Query};
    use hickory_proto::rr::{Name, RecordType};

    let h = Arc::new(Harness::new());
    let actor = crate::model::Actor {
        name: "test".into(),
        ip: "127.0.0.1".into(),
    };
    h.state.accounts.sync_root("root", "x", false).unwrap();
    let root = h.state.storage.get_user_by_name("root").unwrap().unwrap();
    let token = "rdns_latency_probe";
    h.state
        .accounts
        .create_token(&actor, &root, "probe", &crate::auth::sha256_hex(token), &[])
        .unwrap();
    h.state
        .mutator
        .create_zone(
            actor.clone(),
            crate::model::ZoneInput {
                name: Some("lat.test".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    h.state
        .mutator
        .create_record(
            actor.clone(),
            "lat.test",
            crate::model::RecordInput {
                name: Some("www".into()),
                rtype: Some(crate::model::RecordType::A),
                value: Some("192.0.2.1".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let mut q = Message::query();
    q.add_query(Query::query(
        Name::from_ascii("www.lat.test.").unwrap(),
        RecordType::A,
    ));
    let dns_req = q.to_vec().unwrap();
    let client: std::net::SocketAddr = "127.0.0.1:5300".parse().unwrap();

    let read = |h: Arc<Harness>| async move {
        let t = Instant::now();
        let req = HttpRequest::builder()
            .uri("/rust-dns/api/zones")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let resp = h.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        t.elapsed()
    };
    let dns = |h: Arc<Harness>, req: Vec<u8>| async move {
        let t = Instant::now();
        match h
            .state
            .dns
            .handle(&req, client, crate::dns::Proto::Udp)
            .await
        {
            crate::dns::Reply::One(b) => {
                let m = Message::from_vec(&b).unwrap();
                assert_eq!(m.answers.len(), 1);
            }
            _ => panic!("no DNS answer"),
        }
        t.elapsed()
    };
    // Warm up (first use of the router and the caches).
    read(h.clone()).await;
    dns(h.clone(), dns_req.clone()).await;

    // The long write: one transaction importing many records (since H1
    // an import is linear: 15,000 records hold it about 1.5 s in a debug
    // build; 1,500 did before).
    let n = 15000;
    let doc = ExportDoc {
        version: 1,
        exported_at: String::new(),
        zones: vec![ExportZone {
            name: "big.test".into(),
            serial: None,
            soa_mname: None,
            soa_rname: None,
            refresh: None,
            retry: None,
            expire: None,
            minimum: None,
            default_ttl: None,
            owner: None,
            overrides: None,
            record_policy: None,
            records: (0..n)
                .map(|i| ExportRecord {
                    name: format!("h{i}"),
                    rtype: crate::model::RecordType::A,
                    value: format!("198.51.{}.{}", i / 250, i % 250 + 1),
                    ttl: None,
                    expires_at: None,
                })
                .collect(),
        }],
    };
    let import_started = Instant::now();
    let m = h.state.mutator.clone();
    let a2 = actor.clone();
    let import = tokio::spawn(async move {
        m.import(a2, doc, ImportMode::Merge, None, None)
            .await
            .unwrap();
        import_started.elapsed()
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    // More account writes than workers, all waiting for the write connection.
    let mut writers = Vec::new();
    for _ in 0..6 {
        let h2 = h.clone();
        let a = actor.clone();
        writers.push(tokio::spawn(async move {
            h2.state.accounts.run(&a, "probe", |_t| Ok(())).unwrap();
            import_started.elapsed()
        }));
    }
    let (mut max_read, mut max_dns, mut probes) = (Duration::ZERO, Duration::ZERO, 0u32);
    while !import.is_finished() {
        let r = tokio::spawn(read(h.clone())).await.unwrap();
        let d = tokio::spawn(dns(h.clone(), dns_req.clone())).await.unwrap();
        max_read = max_read.max(r);
        max_dns = max_dns.max(d);
        probes += 1;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let import_took = import.await.unwrap();
    let mut first_writer = Duration::MAX;
    for w in writers {
        first_writer = first_writer.min(w.await.unwrap());
    }
    eprintln!(
        "B3 latency: import of {n} records held the write connection {import_took:?}; {probes} probes; max API read {max_read:?}, max DNS answer {max_dns:?}; queued account writes finished after {first_writer:?}"
    );
    assert!(
        import_took > Duration::from_millis(400),
        "the import must be long enough to measure: {import_took:?}"
    );
    assert!(probes >= 10, "probes ran during the write: {probes}");
    assert!(
        // (The import's own time also covers the catalog build and the
        // events after its commit, which grow with its size.)
        first_writer >= import_took / 2,
        "the account writes waited for the import"
    );
    assert!(
        max_dns < Duration::from_millis(150),
        "DNS waited: {max_dns:?}"
    );
    assert!(
        max_read < Duration::from_millis(300),
        "API read waited: {max_read:?}"
    );
}

/// M1: a scoped token never has more than its owner (the permission table
/// narrowed by the scope, on every route), and the rights view, the zone
/// list and the changelog show exactly what it may do.
#[tokio::test]
async fn scoped_tokens_never_exceed_their_owner() {
    use serde_json::json;
    let h = Harness::new();
    h.state
        .accounts
        .sync_root(
            "root",
            &crate::auth::hash_password("root-password-1").unwrap(),
            false,
        )
        .unwrap();
    let alice = h.user("alice", "alice-password-1", None);
    let root_c = h
        .login("root", "root-password-1")
        .await
        .cookie
        .expect("root session");
    let alice_c = h
        .login("alice", "alice-password-1")
        .await
        .cookie
        .expect("alice session");
    for (z, owner) in [("a.test", "alice"), ("b.test", "alice"), ("c.test", "root")] {
        let r = h
            .call(
                "POST",
                "/zones",
                Some(&root_c),
                Some(json!({ "name": z, "owner": owner })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
        let r = h
            .call(
                "POST",
                &format!("/zones/{z}/records"),
                Some(&root_c),
                Some(json!({ "name": "www", "type": "A", "value": "192.0.2.1" })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    }
    let token = |c: String, body: serde_json::Value| {
        let h = &h;
        async move {
            let r = h.call("POST", "/tokens", Some(&c), Some(body)).await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
            (
                format!("Bearer {}", r.json["token"].as_str().unwrap()),
                r.json["info"]["id"].as_i64().unwrap(),
            )
        }
    };
    // Validation.
    for (scope, why) in [
        (json!({ "zones": [] }), "no zone"),
        (json!({ "zones": ["not a zone!"] }), "bad name"),
        (json!({ "expires_at": "2001-01-01T00:00:00Z" }), "past"),
        (json!({ "expires_at": "tomorrow" }), "not a time"),
        (json!({ "max_role": "admin" }), "no such role"),
    ] {
        let r = h
            .call(
                "POST",
                "/tokens",
                Some(&alice_c),
                Some(json!({ "name": "bad", "scope": scope })),
            )
            .await;
        assert!(r.status.is_client_error(), "{why}: {} {}", r.status, r.json);
    }

    // Alice: a.test only, viewer.
    let (t1, t1_id) = token(
        alice_c.clone(),
        json!({ "name": "ro", "scope": { "zones": ["A.test."], "max_role": "viewer" } }),
    )
    .await;
    let r = h.call("GET", "/zones", Some(&t1), None).await;
    let zones: Vec<(String, String)> = r.json["zones"]
        .as_array()
        .unwrap()
        .iter()
        .map(|z| {
            (
                z["name"].as_str().unwrap().into(),
                z["role"].as_str().unwrap().into(),
            )
        })
        .collect();
    assert_eq!(zones, vec![("a.test".to_string(), "viewer".to_string())]);
    assert_eq!(
        h.call("GET", "/zones/a.test/records", Some(&t1), None)
            .await
            .status,
        StatusCode::OK
    );
    let rec = json!({ "name": "x", "type": "A", "value": "192.0.2.9" });
    let r = h
        .call(
            "POST",
            "/zones/a.test/records",
            Some(&t1),
            Some(rec.clone()),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    assert!(
        r.json["error"]
            .as_str()
            .unwrap_or_default()
            .contains("scope")
            || r.json.to_string().contains("scope"),
        "{}",
        r.json
    );
    for path in ["/zones/b.test", "/zones/b.test/records", "/zones/c.test"] {
        assert_eq!(
            h.call("GET", path, Some(&t1), None).await.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    // No token management with a scoped token (it could widen itself).
    let r = h
        .call(
            "POST",
            "/tokens",
            Some(&t1),
            Some(json!({ "name": "wider" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    let r = h
        .call(
            "PUT",
            &format!("/tokens/{t1_id}"),
            Some(&t1),
            Some(json!({ "scope": {} })),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    assert_eq!(
        h.call("GET", "/tokens", Some(&t1), None).await.status,
        StatusCode::FORBIDDEN
    );
    // Its rights document: the scope applied.
    let r = h
        .call(
            "GET",
            &format!("/users/{}/rights", alice.id),
            Some(&t1),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["via"], "token");
    assert_eq!(r.json["token"]["id"], t1_id);
    assert_eq!(r.json["token"]["scope"]["zones"], json!(["a.test"]));
    let zr = r.json["zones"].as_array().unwrap();
    assert_eq!(zr.len(), 1, "{}", r.json);
    assert_eq!(zr[0]["zone"], "a.test");
    assert_eq!(zr[0]["role"], "viewer");
    assert_eq!(zr[0]["permissions"], json!(["view", "export"]));
    let own_tokens = r.json["global"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["perm"] == "manage_own_tokens")
        .unwrap()
        .clone();
    assert_eq!(own_tokens["allowed"], false, "{own_tokens}");
    // The same from alice's session with token_id; the session's own rights unchanged.
    let r = h
        .call(
            "GET",
            &format!("/users/{}/rights?token_id={t1_id}", alice.id),
            Some(&alice_c),
            None,
        )
        .await;
    assert_eq!(r.json["zones"].as_array().unwrap().len(), 1, "{}", r.json);
    let r = h
        .call(
            "GET",
            &format!("/users/{}/rights", alice.id),
            Some(&alice_c),
            None,
        )
        .await;
    assert_eq!(r.json["zones"].as_array().unwrap().len(), 2, "{}", r.json);
    assert!(r.json.get("token").is_none());
    // Another user's token id: not found.
    let r = h
        .call(
            "GET",
            &format!("/users/{}/rights?token_id={t1_id}", 1),
            Some(&root_c),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.json);
    // Changelog: only a.test.
    let r = h.call("GET", "/changelog", Some(&t1), None).await;
    let zs: std::collections::BTreeSet<String> = r.json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["zone"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(zs.into_iter().collect::<Vec<_>>(), vec!["a.test"]);

    // Alice: every zone, at most editor: records yes, settings and deletion no.
    let (t2, _) = token(
        alice_c.clone(),
        json!({ "name": "ed", "scope": { "max_role": "editor" } }),
    )
    .await;
    let r = h
        .call(
            "POST",
            "/zones/b.test/records",
            Some(&t2),
            Some(rec.clone()),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    assert_eq!(
        h.call("DELETE", "/zones/b.test", Some(&t2), None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.call(
            "PUT",
            "/zones/b.test",
            Some(&t2),
            Some(json!({ "default_ttl": 600 }))
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    // Root (admin) limited to c.test: no account-wide rights at all.
    let (t3, _) = token(
        root_c.clone(),
        json!({ "name": "c", "scope": { "zones": ["c.test"] } }),
    )
    .await;
    for (m, path) in [
        ("GET", "/users"),
        ("GET", "/audit"),
        ("GET", "/replication/status"),
        ("GET", "/tsig/keys"),
    ] {
        let st = h.call(m, path, Some(&t3), None).await.status;
        assert_eq!(st, StatusCode::FORBIDDEN, "{m} {path}");
    }
    let r = h
        .call(
            "POST",
            "/zones",
            Some(&t3),
            Some(json!({ "name": "d.test" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    let r = h.call("GET", "/zones", Some(&t3), None).await;
    assert_eq!(r.json["zones"].as_array().unwrap().len(), 1, "{}", r.json);
    assert_eq!(
        r.json["zones"][0]["role"], "owner",
        "an admin's role on its zone"
    );
    let r = h.call("GET", "/changelog", Some(&t3), None).await;
    assert!(r.json["entries"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["zone"] == "c.test"));
    let r = h.call("GET", "/status", Some(&t3), None).await;
    assert_eq!(r.json["visible_zones"], 1);

    // Expiry: refused once the time has passed (set directly: the API
    // refuses a time in the past).
    let (t4, t4_id) = token(
        root_c.clone(),
        json!({ "name": "soon", "scope": { "expires_at": "2999-01-01T00:00:00Z" } }),
    )
    .await;
    let r = h.call("GET", "/users", Some(&t4), None).await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "an expiry alone keeps admin rights"
    );
    let actor = crate::model::Actor {
        name: "test".into(),
        ip: "127.0.0.1".into(),
    };
    let root = h.state.storage.get_user_by_name("root").unwrap().unwrap();
    let info = h.state.storage.get_token(t4_id).unwrap().unwrap();
    h.state
        .accounts
        .run(&actor, "update_token", |t| {
            t.update_token(
                &root,
                &info,
                None,
                Some(&crate::model::TokenScope {
                    expires_at: Some("2001-01-01T00:00:00.000Z".into()),
                    ..Default::default()
                }),
            )
        })
        .unwrap();
    let r = h.call("GET", "/zones", Some(&t4), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.json);

    // The owner widens the scope again from a session: the token then has
    // exactly the owner's rights.
    let r = h
        .call(
            "PUT",
            &format!("/tokens/{t1_id}"),
            Some(&alice_c),
            Some(json!({ "scope": {} })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert!(r.json.get("scope").is_none(), "{}", r.json);
    let r = h.call("GET", "/zones", Some(&t1), None).await;
    assert_eq!(r.json["zones"].as_array().unwrap().len(), 2, "{}", r.json);
    // Listed with its scope.
    let r = h.call("GET", "/tokens", Some(&alice_c), None).await;
    let ed = r.json["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "ed")
        .unwrap()
        .clone();
    assert_eq!(ed["scope"], json!({ "max_role": "editor" }));
    // Audited with before/after.
    let r = h.call("GET", "/audit", Some(&root_c), None).await;
    assert!(r.json.to_string().contains("\"scope\""), "{}", r.json);
}

/// M2: the record expiry policy through the API: set by zone owners only
/// (EditSettings), shown on the zone, a too-long expiry is a 400 naming the
/// limit, a record without one gets the default.
#[tokio::test]
async fn zone_record_policy_through_the_api() {
    use serde_json::json;
    let h = Harness::new();
    h.state
        .accounts
        .sync_root(
            "root",
            &crate::auth::hash_password("root-password-1").unwrap(),
            false,
        )
        .unwrap();
    h.user("ed", "ed-password-11", None);
    let root = h
        .login("root", "root-password-1")
        .await
        .cookie
        .expect("root");
    let ed = h.login("ed", "ed-password-11").await.cookie.expect("ed");
    let r = h
        .call(
            "POST",
            "/zones",
            Some(&root),
            Some(json!({ "name": "dyn.test" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let r = h
        .call(
            "PUT",
            "/zones/dyn.test/members/ed",
            Some(&root),
            Some(json!({ "role": "editor" })),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.json);
    let policy =
        json!({ "record_policy": { "default_expiry_secs": 3600, "max_expiry_secs": 86400 } });
    let r = h
        .call("PUT", "/zones/dyn.test", Some(&ed), Some(policy.clone()))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "an editor cannot set it");
    let r = h
        .call(
            "PUT",
            "/zones/dyn.test",
            Some(&root),
            Some(json!({ "record_policy": { "default_expiry_secs": 9, "max_expiry_secs": 8 } })),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
    let r = h
        .call("PUT", "/zones/dyn.test", Some(&root), Some(policy))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["record_policy"]["max_expiry_secs"], 86400);
    let r = h.call("GET", "/zones/dyn.test", Some(&ed), None).await;
    assert_eq!(r.json["record_policy"]["default_expiry_secs"], 3600);
    let r = h
        .call(
            "POST",
            "/zones/dyn.test/records",
            Some(&ed),
            Some(json!({ "name": "pc", "type": "A", "value": "192.0.2.1", "expires_in": 172800 })),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
    assert!(r.json.to_string().contains("86400"), "{}", r.json);
    let r = h
        .call(
            "POST",
            "/zones/dyn.test/records",
            Some(&ed),
            Some(json!({ "name": "pc", "type": "A", "value": "192.0.2.1" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    assert!(r.json["expires_at"].is_string(), "{}", r.json);
    let r = h
        .call(
            "PUT",
            "/zones/dyn.test",
            Some(&root),
            Some(json!({ "record_policy": null })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert!(r.json.get("record_policy").is_none(), "{}", r.json);
}

/// Root with a known password, signed in: its session cookie.
async fn root_session(h: &Harness) -> String {
    h.state
        .accounts
        .sync_root(
            "root",
            &crate::auth::hash_password("root-password-1").unwrap(),
            false,
        )
        .unwrap();
    h.login("root", "root-password-1")
        .await
        .cookie
        .expect("root session")
}

/// A new API token of the session's user: (`Bearer ...`, id).
async fn new_token(h: &Harness, cookie: &str, name: &str) -> (String, i64) {
    let r = h
        .call(
            "POST",
            "/tokens",
            Some(cookie),
            Some(serde_json::json!({ "name": name })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    (
        format!("Bearer {}", r.json["token"].as_str().unwrap()),
        r.json["info"]["id"].as_i64().unwrap(),
    )
}

/// O1: a password change (own, or an administrator's reset) revokes the
/// user's API tokens only when asked; each revocation is a `token_revoked`
/// change with a `token.revoke` audit row.
#[tokio::test]
async fn password_change_can_revoke_api_tokens() {
    use serde_json::json;
    let h = Harness::new();
    let root_c = root_session(&h).await;
    let nora = h.user("nora", "nora-password-1", None);
    let c = h.login("nora", "nora-password-1").await.cookie.unwrap();
    let (t1, _) = new_token(&h, &c, "one").await;
    // Default: tokens keep working.
    let r = h
        .call(
            "PUT",
            "/me/password",
            Some(&c),
            Some(
                json!({ "current_password": "nora-password-1", "new_password": "nora-password-2" }),
            ),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(
        h.call("GET", "/me", Some(&t1), None).await.status,
        StatusCode::OK
    );
    let (t2, _) = new_token(&h, &c, "two").await;
    // Asked: every token of the user is revoked, in the same transaction.
    let r = h
        .call(
            "PUT",
            "/me/password",
            Some(&c),
            Some(json!({ "current_password": "nora-password-2", "new_password": "nora-password-3", "revoke_tokens": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    for t in [&t1, &t2] {
        assert_eq!(
            h.call("GET", "/me", Some(t), None).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        h.call("GET", "/me", Some(&c), None).await.status,
        StatusCode::OK
    );
    let log = h.state.storage.audit_after(0, 1000).unwrap();
    let revoked: Vec<_> = log
        .iter()
        .filter(|e| e.operation == "change_password" && e.action == "token.revoke")
        .collect();
    assert_eq!(revoked.len(), 2);
    assert_eq!(revoked[0].detail["reason"], "password changed");
    let kinds: Vec<String> = h
        .state
        .storage
        .read_tx(|c| {
            let mut st = c.prepare("SELECT payload FROM changelog ORDER BY offset")?;
            let rows = st.query_map([], |r| r.get::<_, String>(0))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .unwrap();
    assert_eq!(
        kinds
            .iter()
            .filter(|p| p.contains("\"token_revoked\""))
            .count(),
        2
    );
    // Administrator reset: same option; without a password it is refused.
    let (t3, _) = new_token(&h, &c, "three").await;
    let path = format!("/users/{}", nora.id);
    let r = h
        .call(
            "PUT",
            &path,
            Some(&root_c),
            Some(json!({ "revoke_tokens": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
    let r = h
        .call(
            "PUT",
            &path,
            Some(&root_c),
            Some(json!({ "password": "nora-password-4" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(
        h.call("GET", "/me", Some(&t3), None).await.status,
        StatusCode::OK,
        "a reset without the option keeps tokens"
    );
    let r = h
        .call(
            "PUT",
            &path,
            Some(&root_c),
            Some(json!({ "password": "nora-password-5", "revoke_tokens": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(
        h.call("GET", "/me", Some(&t3), None).await.status,
        StatusCode::UNAUTHORIZED
    );
}

/// O1: `token_creation_requires_session` refuses token creation with a
/// token (default: allowed); a browser session still can.
#[tokio::test]
async fn token_creation_can_require_a_session() {
    let h = Harness::new();
    let c = root_session(&h).await;
    let (t, _) = new_token(&h, &c, "a").await;
    new_token(&h, &t, "made-with-a-token").await;

    let h = Harness::with_config(1000, "token_creation_requires_session = true");
    let c = root_session(&h).await;
    let (t, _) = new_token(&h, &c, "a").await;
    let r = h
        .call(
            "POST",
            "/tokens",
            Some(&t),
            Some(serde_json::json!({ "name": "b" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    assert!(r.json["error"]
        .as_str()
        .unwrap()
        .contains("token_creation_requires_session"));
}

/// O4: failed passwords and codes are audited (never the secret), and the
/// sign-in log lists every step, filtered by user, address and result.
#[tokio::test]
async fn sign_in_log_lists_successes_and_failures() {
    let h = Harness::new();
    let root_c = root_session(&h).await;
    h.user("mia", "mia-password-1", Some(SECRET));
    h.user("ned", "ned-password-1", None);
    assert_eq!(
        h.login("mia", "not-her-password").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.login("nobody", "whatever-password").await.status,
        StatusCode::UNAUTHORIZED
    );
    let c = h.login("mia", "mia-password-1").await.cookie.unwrap();
    assert_eq!(h.mfa(&c, "000000").await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(h.mfa(&c, &code(h.step())).await.status, StatusCode::OK);
    let n = h.login("ned", "ned-password-1").await.cookie.unwrap();
    assert_eq!(
        h.call("POST", "/auth/logout", Some(&n), None).await.status,
        StatusCode::OK
    );

    let log = |q: &str| {
        let h = &h;
        let root_c = root_c.clone();
        let q = q.to_string();
        async move {
            let r = h
                .call("GET", &format!("/audit/sign-ins{q}"), Some(&root_c), None)
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json);
            r.json["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| {
                    format!(
                        "{} {} {}",
                        e["username"].as_str().unwrap(),
                        e["step"].as_str().unwrap(),
                        e["result"].as_str().unwrap()
                    )
                })
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(
        log("?user=mia").await,
        vec![
            "mia mfa success",
            "mia mfa failure",
            "mia password success",
            "mia password failure"
        ]
    );
    assert_eq!(
        log("?result=failure").await,
        vec![
            "mia mfa failure",
            "nobody password failure",
            "mia password failure"
        ]
    );
    assert_eq!(
        log("?user=ned").await,
        vec!["ned sign_out success", "ned password success"]
    );
    assert!(log("?ip=192.0.2.99").await.is_empty());
    assert_eq!(log("?ip=0.0.0.0&limit=2").await.len(), 2);
    let all = h
        .call("GET", "/audit/sign-ins", Some(&root_c), None)
        .await
        .json
        .to_string();
    for secret in [
        "not-her-password",
        "whatever-password",
        "000000",
        "mia-password-1",
    ] {
        assert!(!all.contains(secret), "{secret} leaked: {all}");
    }
    // Paging: older than the newest entry.
    let first = h
        .call("GET", "/audit/sign-ins?limit=1", Some(&root_c), None)
        .await
        .json["entries"][0]["id"]
        .as_i64()
        .unwrap();
    let older = log(&format!("?before={first}")).await;
    assert!(!older.is_empty() && !older.contains(&"ned sign_out success".to_string()));
    // Administrators only.
    let mc = h.login("ned", "ned-password-1").await.cookie.unwrap();
    assert_eq!(
        h.call("GET", "/audit/sign-ins", Some(&mc), None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

/// O5: an administrator enrolls a user's authenticator; the secret is in
/// the response only (not in the audit log), the user is signed out and
/// then needs a code from it. With enrollment reserved to administrators,
/// a user who must enroll cannot do it at sign-in or from the account
/// page; root is exempt.
#[tokio::test]
async fn administrators_enroll_mfa_for_users() {
    use serde_json::json;
    let h = Harness::new();
    let root_c = root_session(&h).await;
    let pia = h.user("pia", "pia-password-1", None);
    let pia_c = h.login("pia", "pia-password-1").await.cookie.unwrap();
    // Not for non-admins.
    let r = h
        .call(
            "POST",
            &format!("/users/{}/mfa/enroll", pia.id),
            Some(&pia_c),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    let r = h
        .call(
            "POST",
            &format!("/users/{}/mfa/enroll", pia.id),
            Some(&root_c),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let secret = r.json["enroll"]["secret"].as_str().unwrap().to_string();
    assert!(r.json["enroll"]["otpauth_uri"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/"));
    assert!(r.json["enroll"]["qr_svg"]
        .as_str()
        .unwrap()
        .starts_with("<svg"));
    assert_eq!(r.json["user"]["mfa_enrolled"], true);
    assert_eq!(r.json["user"]["mfa_required"], true);
    assert_eq!(
        h.call("GET", "/me", Some(&pia_c), None).await.status,
        StatusCode::UNAUTHORIZED,
        "signed out everywhere"
    );
    let audit = serde_json::to_string(&h.state.storage.audit_after(0, 1000).unwrap()).unwrap();
    assert!(!audit.contains(&secret), "the secret is not audited");
    assert!(audit.contains("mfa.admin_enroll"));
    let r = h.login("pia", "pia-password-1").await;
    assert_eq!(r.json["status"], "mfa_required", "{}", r.json);
    let c = r.cookie.unwrap();
    let ok = h
        .mfa(&c, &crate::auth::totp_code_for(&secret, h.step()))
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.json);

    // Enrollment reserved to administrators.
    let r = h
        .call(
            "PUT",
            "/settings/security",
            Some(&root_c),
            Some(json!({ "mfa_enrollment": "admin" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["settings"]["mfa_enrollment"], "admin");
    assert_eq!(r.json["source"], "console");
    let quinn = h.user("quinn", "quinn-password-1", None);
    let qc = h.login("quinn", "quinn-password-1").await.cookie.unwrap();
    let r = h.call("POST", "/me/mfa/start", Some(&qc), None).await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "no voluntary self-enrollment: {}",
        r.json
    );
    let r = h
        .call(
            "PUT",
            &format!("/users/{}", quinn.id),
            Some(&root_c),
            Some(json!({ "mfa_required": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = h.login("quinn", "quinn-password-1").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    assert!(r.cookie.is_none());
    // Root keeps self-service (its MFA comes from the config file).
    h.state
        .accounts
        .sync_root(
            "root",
            &crate::auth::hash_password("root-password-1").unwrap(),
            true,
        )
        .unwrap();
    let r = h.login("root", "root-password-1").await;
    assert_eq!(r.json["status"], "enroll_required", "{}", r.json);
    // Back to self-service: quinn enrolls at sign-in again.
    let r = h
        .call("DELETE", "/settings/security", Some(&root_c), None)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["source"], "config");
    let r = h.login("quinn", "quinn-password-1").await;
    assert_eq!(r.json["status"], "enroll_required", "{}", r.json);
}

/// O6: the password policy (length, character classes, history) applies
/// to new passwords (own change, administrator reset, new users); the
/// lockout locks an account after N failures from anywhere, and an
/// administrator's password reset lifts it.
#[tokio::test]
async fn password_policy_and_lockout() {
    use serde_json::json;
    let h = Harness::new();
    let root_c = root_session(&h).await;
    let r = h
        .call(
            "PUT",
            "/settings/security",
            Some(&root_c),
            Some(json!({ "password_min_length": 7 })),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "validated: {}", r.json);
    let r = h
        .call(
            "PUT",
            "/settings/security",
            Some(&root_c),
            Some(json!({ "password_min_length": 12, "password_min_classes": 3, "password_history": 2, "lockout_after": 3, "lockout_minutes": 10 })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    // New users.
    for (pw, why) in [("short-1A", "length"), ("longbutonlylower", "classes")] {
        let r = h
            .call(
                "POST",
                "/users",
                Some(&root_c),
                Some(json!({ "username": "rita", "password": pw })),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{why}: {}", r.json);
    }
    let r = h
        .call(
            "POST",
            "/users",
            Some(&root_c),
            Some(json!({ "username": "rita", "password": "Rita-password-1" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    let rita_id = r.json["id"].as_i64().unwrap();
    let c = h.login("rita", "Rita-password-1").await.cookie.unwrap();
    let change = |cur: &str, new: &str| {
        let (h, c) = (&h, c.clone());
        let body = json!({ "current_password": cur, "new_password": new });
        async move { h.call("PUT", "/me/password", Some(&c), Some(body)).await }
    };
    let r = change("Rita-password-1", "Rita-password-1").await;
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "the current one: {}",
        r.json
    );
    assert!(r.json["error"].as_str().unwrap().contains("used before"));
    assert_eq!(
        change("Rita-password-1", "Rita-password-2").await.status,
        StatusCode::OK
    );
    assert_eq!(
        change("Rita-password-2", "Rita-password-1").await.status,
        StatusCode::BAD_REQUEST,
        "within the last 2"
    );
    assert_eq!(
        change("Rita-password-2", "Rita-password-3").await.status,
        StatusCode::OK
    );
    assert_eq!(
        change("Rita-password-3", "Rita-password-1").await.status,
        StatusCode::OK,
        "older than the last 2: allowed again"
    );
    // The administrator's reset follows the policy too.
    let r = h
        .call(
            "PUT",
            &format!("/users/{rita_id}"),
            Some(&root_c),
            Some(json!({ "password": "Rita-password-3" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);

    // Lockout: 3 failures (from different addresses) lock the account.
    for _ in 0..3 {
        assert_eq!(
            h.login("rita", "wrong-password-X1").await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    let r = h.login("rita", "Rita-password-1").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.json);
    let wait: u64 = r.retry_after.unwrap().parse().unwrap();
    assert!(wait > 500, "the lockout, not the back-off: {wait}");
    let r = h
        .call(
            "PUT",
            &format!("/users/{rita_id}"),
            Some(&root_c),
            Some(json!({ "password": "Rita-password-9" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(
        h.login("rita", "Rita-password-9").await.status,
        StatusCode::OK,
        "a reset lifts the lockout"
    );
}

/// O7: a cookie write needs the session's CSRF token in `X-CSRF-Token` as
/// well as `X-Requested-With`; the token comes with the sign-in response,
/// its cookie and `/auth/session`. Bearer tokens need neither. With
/// `csrf_token_required = false` only `X-Requested-With` is checked.
#[tokio::test]
async fn cookie_writes_need_the_csrf_token() {
    async fn raw(
        h: &Harness,
        cookie: &str,
        csrf: Option<&str>,
        bearer: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut b = HttpRequest::builder()
            .method("POST")
            .uri("/rust-dns/api/zones")
            .header("x-requested-with", "rust-dns")
            .header("content-type", "application/json");
        if !cookie.is_empty() {
            b = b.header("cookie", cookie);
        }
        if let Some(c) = csrf {
            b = b.header("x-csrf-token", c);
        }
        if let Some(t) = bearer {
            b = b.header("authorization", t);
        }
        let name = format!(
            "c{}.test",
            crate::auth::random_token(4).to_ascii_lowercase()
        );
        let req = b
            .body(Body::from(serde_json::json!({ "name": name }).to_string()))
            .unwrap();
        let resp = h.app.clone().oneshot(req).await.unwrap();
        let st = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (st, serde_json::from_slice(&bytes).unwrap_or_default())
    }
    let h = Harness::new();
    h.state
        .accounts
        .sync_root(
            "root",
            &crate::auth::hash_password("root-password-1").unwrap(),
            false,
        )
        .unwrap();
    let r = h.login("root", "root-password-1").await;
    let cookie = r.cookie.clone().unwrap();
    let csrf = r.json["csrf_token"].as_str().unwrap().to_string();
    let (st, v) = raw(&h, &cookie, None, None).await;
    assert_eq!(
        (st, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("csrf")),
        "{v}"
    );
    let (st, _) = raw(&h, &cookie, Some("0000"), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "a wrong token");
    let (st, v) = raw(&h, &cookie, Some(&csrf), None).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    // The same token from /auth/session; another session's token is wrong.
    let si = h.call("GET", "/auth/session", Some(&cookie), None).await;
    assert_eq!(si.json["csrf_token"], csrf.as_str());
    let other = h.login("root", "root-password-1").await;
    let other_csrf = other.json["csrf_token"].as_str().unwrap();
    assert_ne!(other_csrf, csrf);
    let (st, _) = raw(&h, &cookie, Some(other_csrf), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "another session's token");
    assert!(h
        .call("GET", "/auth/session", None, None)
        .await
        .json
        .get("csrf_token")
        .is_none());
    // Bearer tokens: no CSRF token needed.
    let (t, _) = new_token(&h, &cookie, "csrf").await;
    let (st, v) = raw(&h, "", None, Some(&t)).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");

    let h = Harness::with_config(1000, "csrf_token_required = false");
    h.state
        .accounts
        .sync_root(
            "root",
            &crate::auth::hash_password("root-password-1").unwrap(),
            false,
        )
        .unwrap();
    let cookie = h.login("root", "root-password-1").await.cookie.unwrap();
    let (st, v) = raw(&h, &cookie, None, None).await;
    assert_eq!(st, StatusCode::CREATED, "switched off: {v}");
}

/// O9: search across zones finds records by name, value and type, only in
/// zones the caller may view (a viewer of one zone sees only that zone;
/// a token scoped to one zone only that one), with the role on each.
#[tokio::test]
async fn search_across_zones_respects_rights() {
    use serde_json::json;
    let h = Harness::new();
    let root_c = root_session(&h).await;
    h.user("vic", "vic-password-1", None);
    for z in ["s1.test", "s2.test"] {
        let r = h
            .call("POST", "/zones", Some(&root_c), Some(json!({ "name": z })))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
        for (n, t, v) in [
            ("www", "A", "192.0.2.10"),
            ("mail", "MX", "10 mx.example.net."),
        ] {
            let r = h
                .call(
                    "POST",
                    &format!("/zones/{z}/records"),
                    Some(&root_c),
                    Some(json!({ "name": n, "type": t, "value": v })),
                )
                .await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
        }
    }
    let r = h
        .call(
            "PUT",
            "/zones/s2.test/members/vic",
            Some(&root_c),
            Some(json!({ "role": "viewer" })),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.json);
    let find = |who: String, q: &str| {
        let h = &h;
        let q = q.to_string();
        async move {
            let r = h
                .call("GET", &format!("/search?{q}"), Some(&who), None)
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json);
            r.json["hits"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| {
                    format!(
                        "{} {} {} {}",
                        x["zone"].as_str().unwrap(),
                        x["record"]["name"].as_str().unwrap(),
                        x["record"]["type"].as_str().unwrap(),
                        x["role"].as_str().unwrap()
                    )
                })
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(
        find(root_c.clone(), "q=192.0.2").await,
        vec!["s1.test www A owner", "s2.test www A owner"]
    );
    assert_eq!(
        find(root_c.clone(), "type=mx").await,
        vec!["s1.test mail MX owner", "s2.test mail MX owner"]
    );
    assert_eq!(
        find(root_c.clone(), "q=WWW&zone=s2.test").await,
        vec!["s2.test www A owner"]
    );
    let vic = h.login("vic", "vic-password-1").await.cookie.unwrap();
    assert_eq!(
        find(vic.clone(), "q=192.0.2").await,
        vec!["s2.test www A viewer"],
        "a viewer of s2 sees only s2"
    );
    assert!(find(vic.clone(), "q=www&zone=s1.test").await.is_empty());
    let r = h
        .call(
            "POST",
            "/tokens",
            Some(&root_c),
            Some(json!({ "name": "one", "scope": { "zones": ["s1.test"], "max_role": "viewer" } })),
        )
        .await;
    let tok = format!("Bearer {}", r.json["token"].as_str().unwrap());
    assert_eq!(
        find(tok, "q=www").await,
        vec!["s1.test www A viewer"],
        "a scoped token: its zones and role only"
    );
    let r = h.call("GET", "/search", Some(&root_c), None).await;
    assert_eq!(r.json["total"], 4, "no filter: every visible record");
    let r = h
        .call("GET", "/search?q=www&limit=1", Some(&root_c), None)
        .await;
    assert_eq!(
        (
            r.json["hits"].as_array().unwrap().len(),
            r.json["total"].as_i64()
        ),
        (1, Some(2))
    );
}

/// O10: a bulk edit is one transaction: a preview shows the outcome and
/// changes nothing; any bad line or delete applies nothing and names the
/// line; a clean edit commits every change (one serial bump, one txn).
#[tokio::test]
async fn bulk_record_edit_is_one_transaction() {
    use serde_json::json;
    let h = Harness::new();
    let root_c = root_session(&h).await;
    let r = h
        .call(
            "POST",
            "/zones",
            Some(&root_c),
            Some(json!({ "name": "b.test" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let old = h
        .call(
            "POST",
            "/zones/b.test/records",
            Some(&root_c),
            Some(json!({ "name": "old", "type": "A", "value": "192.0.2.9" })),
        )
        .await
        .json["id"]
        .as_i64()
        .unwrap();
    let records = || async {
        let mut v: Vec<String> = h
            .call("GET", "/zones/b.test/records", Some(&root_c), None)
            .await
            .json["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                format!(
                    "{} {} {}",
                    r["name"].as_str().unwrap(),
                    r["type"].as_str().unwrap(),
                    r["value"].as_str().unwrap()
                )
            })
            .collect();
        v.sort();
        v
    };
    let serial = || async {
        h.call("GET", "/zones/b.test", Some(&root_c), None)
            .await
            .json["serial"]
            .as_i64()
            .unwrap()
    };
    let s0 = serial().await;
    let body =
        |preview: bool, add: &str| json!({ "delete": [old], "add": add, "preview": preview });
    let good = "a 300 A 192.0.2.1\n; note\nb IN AAAA 2001:db8::1\n";
    let r = h
        .call(
            "POST",
            "/zones/b.test/records/bulk",
            Some(&root_c),
            Some(body(true, good)),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["applied"], false);
    assert_eq!(r.json["added"].as_array().unwrap().len(), 2);
    assert_eq!(r.json["deleted"].as_array().unwrap().len(), 1);
    assert_eq!(
        records().await,
        vec!["old A 192.0.2.9"],
        "preview changed nothing"
    );
    // Errors: a bad value, an unknown type, an unknown record id.
    let r = h
        .call(
            "POST",
            "/zones/b.test/records/bulk",
            Some(&root_c),
            Some(json!({ "delete": [old, 999999], "add": "a A 192.0.2.1\nc A not-an-ip\nd FOO 1\n" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["applied"], false);
    let lines: Vec<i64> = r.json["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["line"].as_i64().unwrap())
        .collect();
    assert_eq!(lines, vec![0, 2, 3], "{}", r.json);
    assert_eq!(records().await, vec!["old A 192.0.2.9"], "nothing applied");
    assert_eq!(serial().await, s0);
    // Applied.
    let r = h
        .call(
            "POST",
            "/zones/b.test/records/bulk",
            Some(&root_c),
            Some(body(false, good)),
        )
        .await;
    assert_eq!(r.json["applied"], true, "{}", r.json);
    assert_eq!(records().await, vec!["a A 192.0.2.1", "b AAAA 2001:db8::1"]);
    assert_eq!(serial().await, s0 + 1, "one serial bump for the whole edit");
    let txns: Vec<String> = h
        .state
        .storage
        .read_tx(|c| {
            let mut st =
                c.prepare("SELECT DISTINCT txn FROM changelog WHERE command = 'bulk_records'")?;
            let rows = st.query_map([], |r| r.get::<_, String>(0))?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .unwrap();
    assert_eq!(txns.len(), 1, "one transaction");
    // A viewer cannot.
    h.user("val", "val-password-1", None);
    h.call(
        "PUT",
        "/zones/b.test/members/val",
        Some(&root_c),
        Some(json!({ "role": "viewer" })),
    )
    .await;
    let vc = h.login("val", "val-password-1").await.cookie.unwrap();
    let r = h
        .call(
            "POST",
            "/zones/b.test/records/bulk",
            Some(&vc),
            Some(body(true, good)),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

/// Delete by name / type / value matches exactly, and replacing a record set
/// changes only what differs, in one transaction with one serial bump.
#[tokio::test]
async fn records_are_deleted_by_tuple_and_rrsets_replaced() {
    use serde_json::json;
    let h = Harness::new();
    let root_c = root_session(&h).await;
    let r = h
        .call(
            "POST",
            "/zones",
            Some(&root_c),
            Some(json!({ "name": "c.test" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    for (n, t, v) in [
        ("www", "A", "192.0.2.1"),
        ("www", "A", "192.0.2.10"),
        ("www", "AAAA", "2001:db8::1"),
        ("www", "TXT", "keep"),
        ("www2", "A", "192.0.2.1"),
    ] {
        let r = h
            .call(
                "POST",
                "/zones/c.test/records",
                Some(&root_c),
                Some(json!({ "name": n, "type": t, "value": v, "ttl": 120 })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    }
    let records = || async {
        let mut v: Vec<String> = h
            .call("GET", "/zones/c.test/records", Some(&root_c), None)
            .await
            .json["records"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["type"] != "NS" && r["type"] != "SOA")
            .map(|r| {
                format!(
                    "{} {} {} {}",
                    r["name"].as_str().unwrap(),
                    r["type"].as_str().unwrap(),
                    r["value"].as_str().unwrap(),
                    r["ttl"]
                )
            })
            .collect();
        v.sort();
        v
    };
    let serial = || async {
        h.call("GET", "/zones/c.test", Some(&root_c), None)
            .await
            .json["serial"]
            .as_i64()
            .unwrap()
    };

    // Exact match: 192.0.2.1 does not match 192.0.2.10, www not www2.
    let r = h
        .call(
            "DELETE",
            "/zones/c.test/records?name=www&type=a&value=192.0.2.1",
            Some(&root_c),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["deleted"].as_array().unwrap().len(), 1);
    assert_eq!(
        records().await,
        vec![
            "www A 192.0.2.10 120",
            "www AAAA 2001:db8::1 120",
            "www TXT keep 120",
            "www2 A 192.0.2.1 120",
        ]
    );
    // Gone now: 404. A value without a type: 400. Unknown type: 400.
    for (q, want) in [
        ("name=www&type=A&value=192.0.2.1", StatusCode::NOT_FOUND),
        ("name=www&value=192.0.2.10", StatusCode::BAD_REQUEST),
        ("name=www&type=BOGUS", StatusCode::BAD_REQUEST),
        ("name=nothere", StatusCode::NOT_FOUND),
    ] {
        let r = h
            .call(
                "DELETE",
                &format!("/zones/c.test/records?{q}"),
                Some(&root_c),
                None,
            )
            .await;
        assert_eq!(r.status, want, "{q}: {}", r.json);
    }
    // Normalised value, fully qualified name.
    let r = h
        .call(
            "DELETE",
            "/zones/c.test/records?name=www.c.test.&type=AAAA&value=2001:DB8:0::1",
            Some(&root_c),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);

    // Replace the A set: one kept, one added; TXT untouched; TTL inherited.
    let s0 = serial().await;
    let r = h
        .call(
            "PUT",
            "/zones/c.test/rrsets/www/A",
            Some(&root_c),
            Some(json!({ "values": ["192.0.2.10", "192.0.2.20", "192.0.2.20"] })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["unchanged"].as_array().unwrap().len(), 1);
    assert_eq!(r.json["added"].as_array().unwrap().len(), 1);
    assert_eq!(r.json["deleted"].as_array().unwrap().len(), 0);
    assert_eq!(serial().await, s0 + 1);
    // Change the address: the old one goes, the new one comes, new TTL for all.
    let r = h
        .call(
            "PUT",
            "/zones/c.test/rrsets/www/a",
            Some(&root_c),
            Some(json!({ "values": ["192.0.2.30"], "ttl": 600 })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["deleted"].as_array().unwrap().len(), 2);
    assert_eq!(serial().await, s0 + 2, "one serial bump per replace");
    assert_eq!(
        records().await,
        vec![
            "www A 192.0.2.30 600",
            "www TXT keep 120",
            "www2 A 192.0.2.1 120",
        ]
    );
    // Refused: empty set, bad value (nothing changes), CNAME beside data.
    for (path, body, want) in [
        (
            "/zones/c.test/rrsets/www/A",
            json!({ "values": [] }),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/zones/c.test/rrsets/www/A",
            json!({ "values": ["192.0.2.31", "not-an-ip"] }),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/zones/c.test/rrsets/www/CNAME",
            json!({ "values": ["x.example.com."] }),
            StatusCode::CONFLICT,
        ),
    ] {
        let r = h.call("PUT", path, Some(&root_c), Some(body)).await;
        assert_eq!(r.status, want, "{path}: {}", r.json);
    }
    assert_eq!(
        records().await,
        vec![
            "www A 192.0.2.30 600",
            "www TXT keep 120",
            "www2 A 192.0.2.1 120",
        ],
        "failed replaces changed nothing"
    );
    // A new set at a new name.
    let r = h
        .call(
            "PUT",
            "/zones/c.test/rrsets/new.c.test./AAAA",
            Some(&root_c),
            Some(json!({ "values": ["2001:db8::5"] })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["added"][0]["name"], "new");

    // A viewer can do neither.
    h.user("vic", "vic-password-1", None);
    h.call(
        "PUT",
        "/zones/c.test/members/vic",
        Some(&root_c),
        Some(json!({ "role": "viewer" })),
    )
    .await;
    let vc = h.login("vic", "vic-password-1").await.cookie.unwrap();
    let r = h
        .call("DELETE", "/zones/c.test/records?name=www", Some(&vc), None)
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = h
        .call(
            "PUT",
            "/zones/c.test/rrsets/www/A",
            Some(&vc),
            Some(json!({ "values": ["192.0.2.1"] })),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

/// O11: clone copies settings and records (not expired ones, not signing);
/// rename keeps records and members and is a typed change; a signed zone
/// cannot be renamed while the parent may publish a DS (here: unknown, no
/// upstream), and the clone/rename need `create_zones`.
#[tokio::test]
async fn zones_can_be_cloned_and_renamed() {
    use serde_json::json;
    let h = Harness::new();
    let root_c = root_session(&h).await;
    let ana = h.user("ana", "ana-password-1", None);
    let mk = |b: serde_json::Value| {
        let (h, c) = (&h, root_c.clone());
        async move { h.call("POST", "/zones", Some(&c), Some(b)).await }
    };
    assert_eq!(
        mk(json!({ "name": "src.test", "default_ttl": 120 }))
            .await
            .status,
        StatusCode::CREATED
    );
    for (n, t, v) in [("www", "A", "192.0.2.1"), ("@", "MX", "10 mail.src.test.")] {
        h.call(
            "POST",
            "/zones/src.test/records",
            Some(&root_c),
            Some(json!({ "name": n, "type": t, "value": v })),
        )
        .await;
    }
    h.call(
        "PUT",
        "/zones/src.test/members/ana",
        Some(&root_c),
        Some(json!({ "role": "editor" })),
    )
    .await;
    let r = h
        .call(
            "POST",
            "/zones/src.test/clone",
            Some(&root_c),
            Some(json!({ "name": "dst.test" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    let d = h
        .call("GET", "/zones/dst.test", Some(&root_c), None)
        .await
        .json;
    assert_eq!(d["default_ttl"], 120);
    assert_eq!(
        d["soa_rname"], "hostmaster.dst.test.",
        "contacts inside the zone follow"
    );
    assert_eq!(d["records"].as_array().unwrap().len(), 2);
    assert!(
        d["members"].as_array().unwrap().is_empty(),
        "members are not copied"
    );
    let r = h
        .call(
            "POST",
            "/zones/src.test/clone",
            Some(&root_c),
            Some(json!({ "name": "dst.test" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    // A non-admin owner cannot rename or clone (create_zones).
    let ac = h.login("ana", "ana-password-1").await.cookie.unwrap();
    let r = h
        .call(
            "POST",
            "/zones/src.test/rename",
            Some(&ac),
            Some(json!({ "name": "x.test" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Rename.
    let id = h
        .call("GET", "/zones/src.test", Some(&root_c), None)
        .await
        .json["id"]
        .clone();
    let r = h
        .call(
            "POST",
            "/zones/src.test/rename",
            Some(&root_c),
            Some(json!({ "name": "moved.test" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(
        h.call("GET", "/zones/src.test", Some(&root_c), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let m = h
        .call("GET", "/zones/moved.test", Some(&root_c), None)
        .await
        .json;
    assert_eq!(m["id"], id);
    assert_eq!(m["records"].as_array().unwrap().len(), 2);
    assert_eq!(m["members"][0]["username"], "ana");
    assert_eq!(
        h.call("GET", "/zones/moved.test", Some(&ac), None)
            .await
            .status,
        StatusCode::OK,
        "the member keeps access"
    );
    let _ = ana;
    // The change is a zone_updated with the new name (replays on a standby).
    let last: String = h
        .state
        .storage
        .read_tx(|c| {
            Ok(c.query_row(
                "SELECT payload FROM changelog WHERE command = 'rename_zone' AND entity = 'zone'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert!(
        last.contains("\"kind\":\"zone_updated\"") && last.contains("moved.test"),
        "{last}"
    );
    // The DNS catalog serves the new name only.
    let cat = h.state.cache.load();
    assert!(cat.zones.contains_key("moved.test.") && !cat.zones.contains_key("src.test."));
    // A signed zone: refused while a DS cannot be ruled out.
    let r = h
        .call(
            "PUT",
            "/zones/moved.test/dnssec",
            Some(&root_c),
            Some(json!({ "enabled": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let r = h
        .call(
            "POST",
            "/zones/moved.test/rename",
            Some(&root_c),
            Some(json!({ "name": "again.test" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json);
    assert_eq!(r.json["code"], "ds_published");
}

/// O15: rate limiting set from the console applies at once to this
/// server's limiter (limit, slip, cookie exemption), is validated, needs
/// `server_admin`, is audited, and a reset brings the file's values back.
#[tokio::test]
async fn rate_limit_settings_apply_at_once() {
    use serde_json::json;
    let h = Harness::new();
    let root_c = root_session(&h).await;
    let r = h
        .call("GET", "/settings/rate-limit", Some(&root_c), None)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["source"], "config");
    let file_limit = r.json["file"]["max_resolutions_per_second_per_address"].clone();
    assert_eq!(
        r.json["in_effect"]["exempt_valid_cookies"], false,
        "off by default"
    );
    let r = h
        .call(
            "PUT",
            "/settings/rate-limit",
            Some(&root_c),
            Some(json!({ "slip": 11 })),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
    let r = h
        .call(
            "PUT",
            "/settings/rate-limit",
            Some(&root_c),
            Some(json!({ "max_resolutions_per_second_per_address": 7, "exempt_valid_cookies": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["source"], "console");
    assert_eq!(
        r.json["in_effect"]["max_resolutions_per_second_per_address"],
        7
    );
    assert_eq!(
        r.json["in_effect"]["slip"], r.json["file"]["slip"],
        "null keeps the file's"
    );
    assert_eq!(h.state.dns.limiter.limit(), 7);
    assert!(h
        .state
        .dns
        .cookie_exempt
        .load(std::sync::atomic::Ordering::Relaxed));
    let audit = h.call("GET", "/audit", Some(&root_c), None).await;
    assert!(
        audit
            .json
            .to_string()
            .contains("settings.rate_limit.update"),
        "{}",
        audit.json
    );
    // A non-administrator may not read or change it.
    let r = h
        .call(
            "POST",
            "/users",
            Some(&root_c),
            Some(json!({ "username": "olga", "password": "olga-password-1" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    let olga = h.login("olga", "olga-password-1").await.cookie.unwrap();
    for (m, body) in [
        ("GET", None),
        ("PUT", Some(json!({ "slip": 0 }))),
        ("DELETE", None),
    ] {
        let r = h.call(m, "/settings/rate-limit", Some(&olga), body).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{m}");
    }
    let r = h
        .call("DELETE", "/settings/rate-limit", Some(&root_c), None)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["source"], "config");
    assert_eq!(
        r.json["in_effect"]["max_resolutions_per_second_per_address"],
        file_limit
    );
    assert_eq!(
        Some(h.state.dns.limiter.limit() as u64),
        file_limit.as_u64()
    );
}

/// O16: a zone's own settings are set by a server administrator only,
/// validated (CIDRs, NOTIFY addresses, TSIG keys that exist and cover the
/// zone), applied to the served catalog at once without a serial bump,
/// cleared by an empty object, and refused for override zones.
#[tokio::test]
async fn zone_settings_through_the_api() {
    use serde_json::json;
    let h = Harness::new();
    let root_c = root_session(&h).await;
    h.user("zoe", "zoe-password-1", None);
    let r = h
        .call(
            "POST",
            "/zones",
            Some(&root_c),
            Some(json!({ "name": "zs.test", "owner": "zoe" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    let serial = r.json["serial"].clone();
    for (name, zone) in [("zs-key.", "zs.test"), ("other-key.", "other.test")] {
        let r = h
            .call(
                "POST",
                "/tsig/keys",
                Some(&root_c),
                Some(json!({ "name": name, "zones": [zone] })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    }
    let put = |c: String, b: serde_json::Value| {
        let h = &h;
        async move {
            h.call("PUT", "/zones/zs.test/settings", Some(&c), Some(b))
                .await
        }
    };
    // The zone's owner is not a server administrator.
    let zoe = h.login("zoe", "zoe-password-1").await.cookie.unwrap();
    let r = put(zoe, json!({ "auto_ptr": false })).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    for (body, why) in [
        (json!({ "transfer_allow": ["nope"] }), "not an address"),
        (
            json!({ "notify": [{ "address": "ns.example." }] }),
            "notify",
        ),
        (
            json!({ "notify": [{ "address": "127.0.0.1", "key": "missing." }] }),
            "does not exist",
        ),
        (
            json!({ "notify": [{ "address": "127.0.0.1", "key": "other-key." }] }),
            "not allowed",
        ),
    ] {
        let r = put(root_c.clone(), body).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
        assert!(
            r.json["error"].as_str().unwrap().contains(why),
            "{}",
            r.json
        );
    }
    let r = put(
        root_c.clone(),
        json!({ "auto_ptr": false, "transfer_allow": ["127.0.0.1"], "require_tsig": true, "notify": [{ "address": "127.0.0.1:5399", "key": "ZS-Key" }] }),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(
        r.json["settings"],
        json!({ "auto_ptr": false, "transfer_allow": ["127.0.0.1/32"], "require_tsig": true, "notify": [{ "address": "127.0.0.1:5399", "key": "zs-key." }] })
    );
    assert_eq!(r.json["serial"], serial, "no serial bump");
    let served = h.state.dns.cache.load();
    let z = served.zones.get("zs.test.").expect("served");
    assert_eq!(
        z.zone.settings.as_ref().and_then(|s| s.notify_targets()),
        Some(vec![(
            "127.0.0.1:5399".parse().unwrap(),
            Some("zs-key.".to_string())
        )])
    );
    let r = h.call("GET", "/zones/zs.test", Some(&root_c), None).await;
    assert_eq!(r.json["settings"]["require_tsig"], true, "{}", r.json);
    // An empty object: the server's settings again.
    let r = put(root_c.clone(), json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert!(r.json.get("settings").is_none(), "{}", r.json);
    // Override zones have none.
    let r = h
        .call(
            "POST",
            "/zones",
            Some(&root_c),
            Some(json!({ "name": "ov.test", "override": { "mode": "static" } })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    let r = h
        .call(
            "PUT",
            "/zones/ov.test/settings",
            Some(&root_c),
            Some(json!({ "auto_ptr": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
}
