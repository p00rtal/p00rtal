//! The onion-service fallback: a static form and one POST endpoint, on `tiny_http` (the
//! faucet's server stack). C tor serves it as a v3 onion service (`infra/signup/`).
//!
//! | Request | Body | Reply |
//! |---|---|---|
//! | `GET /` | — | the form (no JavaScript, no external resources) |
//! | `POST /v1/apply` | form field `application=p00r2…` (v2, hybrid box) or `p00r1…` (v1), or JSON `{"application": "…"}`, or the bare text | `200 {"ok": "new"\|"replaced"\|"duplicate"}`; `400 {"error": "malformed"\|"stale_ts"\|"bad_signature"\|"bad_pow"}`; `503 busy` |
//! | `GET /healthz` | — | `{"ok": true}` |
//!
//! It accepts exactly what the memo channel accepts (same parser, same verification, same
//! queue, same dedup by key). Privacy: the peer address is never read (behind tor it is
//! 127.0.0.1 anyway), URLs with a query string get a 400, nothing but event counts is logged,
//! and replies carry `no-store`, `no-referrer` and a CSP that allows no script.

use crate::config::Config;
use crate::format::{Application, Refusal};
use crate::queue::{Added, Queue};
use serde_json::json;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A v2 (hybrid) application's text is 4,553 characters (PQ11); a v1 one at most 506.
pub const MAX_BODY: usize = 8192;
/// Form submissions must be signed within this window (a day; plus 10 min of clock skew).
pub const FORM_MAX_AGE: u64 = 86_400;
const FORM: &str = include_str!("../../../infra/signup/form.html");

/// The only log sink: counts and event names, with URLs and IP-like tokens redacted.
pub fn log(msg: &str) {
    eprintln!("{}", p00r_faucet::server::line("p00r-signup", msg));
}

pub struct App {
    pub signup_id: String,
    pub queue: Queue,
    pub page: String,
    /// Argon2 verifications in flight (each holds 16 MiB); above `max_verify` → 503.
    verifying: AtomicUsize,
    max_verify: usize,
    pub pow_difficulty: u8,
    pub now: Box<dyn Fn() -> u64 + Send + Sync>,
}

fn esc(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric() || "-_.:".contains(*c)).collect()
}

impl App {
    pub fn new(cfg: &Config) -> Self {
        let mut a = Self::with(cfg.signup_id.clone(), Queue::open(cfg.queue.clone()), form_page(cfg));
        a.pow_difficulty = cfg.pow_difficulty;
        a
    }

    pub fn with(signup_id: String, queue: Queue, page: String) -> Self {
        Self { signup_id, queue, page, verifying: AtomicUsize::new(0), max_verify: 2, pow_difficulty: crate::format::POW.difficulty, now: Box::new(p00r_faucet::proto::now_unix) }
    }

    /// `(status, content type, body)`.
    pub fn handle(&self, method: &str, url: &str, content_type: &str, body: &[u8]) -> (u16, &'static str, String) {
        const J: &str = "application/json";
        const H: &str = "text/html; charset=utf-8";
        let form = content_type.starts_with("application/x-www-form-urlencoded");
        let reply = |status: u16, code: &str| -> (u16, &'static str, String) {
            if form {
                let msg = match code {
                    "new" | "replaced" => "Received. If you are approved, the result arrives as a memo to the reply address inside your application.",
                    "duplicate" => "Already received.",
                    "busy" => "Busy, try again in a minute.",
                    _ => "Refused: the application is not valid (check the text, and that it was made in the last 24 hours).",
                };
                (status, H, format!("<!doctype html><meta charset=utf-8><title>p00rtal sign-up</title><p>{msg}</p><p>code: {code}</p><p><a href=\"/\">back</a></p>"))
            } else if status == 200 {
                (200, J, json!({"ok": code}).to_string())
            } else {
                (status, J, json!({"error": code}).to_string())
            }
        };
        if url.contains('?') {
            return (400, J, json!({"error": "query_string_refused"}).to_string());
        }
        match (method, url) {
            ("GET", "/") | ("GET", "/index.html") => (200, H, self.page.clone()),
            ("GET", "/healthz") => (200, J, json!({"ok": true}).to_string()),
            ("POST", "/v1/apply") => {
                let Some(text) = extract(content_type, body) else { return reply(400, Refusal::Malformed.code()) };
                let app = match Application::from_text(&text) {
                    Ok(a) => a,
                    Err(e) => {
                        log("form: refused (malformed)");
                        return reply(400, e.code());
                    }
                };
                if self.verifying.fetch_add(1, Ordering::SeqCst) >= self.max_verify {
                    self.verifying.fetch_sub(1, Ordering::SeqCst);
                    return reply(503, "busy");
                }
                let r = app.verify(&self.signup_id, (self.now)(), FORM_MAX_AGE, self.pow_difficulty);
                self.verifying.fetch_sub(1, Ordering::SeqCst);
                if let Err(e) = r {
                    log(&format!("form: refused ({})", e.code()));
                    return reply(400, e.code());
                }
                match self.queue.add(&app, "form", (self.now)() / 86_400) {
                    Ok(a) => {
                        let code = match a {
                            Added::New => "new",
                            Added::Replaced => "replaced",
                            Added::Duplicate => "duplicate",
                        };
                        log(&format!("form: {code}"));
                        reply(200, code)
                    }
                    Err(e) => {
                        log(&format!("form: queue write failed: {e}"));
                        reply(503, "busy")
                    }
                }
            }
            _ => (404, J, json!({"error": "not_found"}).to_string()),
        }
    }
}

/// The form with this deployment's values. Without a hybrid key (`seal_pk_v2`) the command has no
/// `--seal-pk-v2` line, and makes a v1 (classical) application.
pub fn form_page(cfg: &Config) -> String {
    let form = match &cfg.seal_pk_v2 {
        Some(k) => FORM.replace("{{SEAL_PK_V2}}", &p00r_faucet::hex::encode(&k.to_bytes())),
        None => FORM.replace("  --seal-pk-v2 {{SEAL_PK_V2}} \\\n", ""),
    };
    form.replace("{{SIGNUP_ID}}", &esc(&cfg.signup_id))
        .replace("{{SEAL_PK}}", &p00r_faucet::hex::encode(&cfg.seal_pk))
        .replace("{{INTAKE_UA}}", &esc(&cfg.intake_ua))
        .replace("{{NETWORK}}", &esc(&cfg.network))
}

fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// The application text from a form, JSON or plain body.
fn extract(content_type: &str, body: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(body).ok()?;
    if content_type.starts_with("application/x-www-form-urlencoded") {
        return s.split('&').find_map(|kv| kv.strip_prefix("application=")).and_then(pct_decode).map(|t| t.trim().to_string());
    }
    if content_type.starts_with("application/json") {
        let v: serde_json::Value = serde_json::from_str(s).ok()?;
        return v["application"].as_str().map(|t| t.trim().to_string());
    }
    Some(s.trim().to_string())
}

/// Serves `app` with `threads` request threads. Blocks.
pub fn serve(app: Arc<App>, server: tiny_http::Server, threads: usize) {
    let server = Arc::new(server);
    log(&format!("form listening ({threads} threads)"));
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let (server, app) = (server.clone(), app.clone());
            std::thread::spawn(move || {
                loop {
                    let Ok(mut req) = server.recv() else { return };
                    let method = req.method().as_str().to_string();
                    let url = req.url().to_string();
                    let ct = req.headers().iter().find(|h| h.field.equiv("Content-Type")).map(|h| h.value.as_str().to_ascii_lowercase()).unwrap_or_default();
                    let (status, ctype, body) = if req.body_length().is_some_and(|n| n > MAX_BODY) {
                        (413, "application/json", json!({"error": "body_too_large"}).to_string())
                    } else {
                        let mut body = Vec::new();
                        match req.as_reader().take(MAX_BODY as u64 + 1).read_to_end(&mut body) {
                            Ok(_) if body.len() <= MAX_BODY => app.handle(&method, &url, &ct, &body),
                            _ => (400, "application/json", json!({"error": "bad_body"}).to_string()),
                        }
                    };
                    let h = |k: &str, v: &str| tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()).unwrap();
                    let resp = tiny_http::Response::from_string(body)
                        .with_status_code(status)
                        .with_header(h("Content-Type", ctype))
                        .with_header(h("Cache-Control", "no-store"))
                        .with_header(h("Referrer-Policy", "no-referrer"))
                        .with_header(h("X-Content-Type-Options", "nosniff"))
                        .with_header(h("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"));
                    let _ = req.respond(resp);
                }
            })
        })
        .collect();
    for h in hs {
        let _ = h.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extraction() {
        assert_eq!(extract("application/x-www-form-urlencoded", b"a=1&application=p00r1abc%0D%0A+").unwrap(), "p00r1abc");
        assert_eq!(extract("application/json", br#"{"application":" p00r1x "}"#).unwrap(), "p00r1x");
        assert_eq!(extract("text/plain", b"p00r1y\n").unwrap(), "p00r1y");
        assert!(extract("application/x-www-form-urlencoded", b"other=1").is_none());
        assert!(pct_decode("%zz").is_none());
    }
}
