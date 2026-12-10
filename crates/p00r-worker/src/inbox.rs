//! A tiny blocking HTTP/1.1 JSON inbox (one thread, small bodies, rare requests): the dispute
//! inbox (src/dispute.rs, `DISPUTE_LISTEN`) and the challenge relay (src/relay.rs,
//! `RELAY_LISTEN`). Put an onion service or a TLS terminator in front of it. Bodies are capped
//! at 16 KiB, errors are short `[a-z_]` codes, and nothing but counts is logged.

use anyhow::{Context, Result};
use std::io::{BufRead, BufReader, Read, Write};

pub const MAX_BODY: usize = 16 * 1024;

/// Serves `POST …<path>` on `listen`; `handle(body)` returns Ok (200 `{"ok":true}`) or an error
/// code (400 `{"error":code}`). Runs on its own thread named `name`.
pub fn serve(listen: &str, name: &'static str, path: &'static str, handle: Box<dyn Fn(&[u8]) -> std::result::Result<(), &'static str> + Send>) -> Result<()> {
    let l = std::net::TcpListener::bind(listen).with_context(|| format!("{name}: bind"))?;
    std::thread::Builder::new().name(name.into()).spawn(move || {
        let (mut ok, mut refused) = (0u64, 0u64);
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(20)));
            let res = read_request(&s, path).and_then(|body| handle(&body));
            let (code, body) = match res {
                Ok(()) => {
                    ok += 1;
                    ("200 OK", "{\"ok\":true}".to_string())
                }
                Err(e) => {
                    refused += 1;
                    ("400 Bad Request", format!("{{\"error\":\"{e}\"}}"))
                }
            };
            let mut w = &s;
            let _ = write!(w, "HTTP/1.1 {code}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
            if (ok + refused) % 10 == 1 {
                crate::log_line(name, &format!("{ok} accepted, {refused} refused"));
            }
        }
    })?;
    Ok(())
}

/// Reads one `POST …<path>` request and returns its body (1 to [`MAX_BODY`] bytes). Also the
/// swap desk's (src/swapdesk.rs), over TCP or a unix socket.
pub(crate) fn read_request<R: Read>(s: R, path: &str) -> std::result::Result<Vec<u8>, &'static str> {
    read_request_capped(s, path, MAX_BODY)
}

/// [`read_request`] with its own cap: the pool relayer's (src/poolrelay.rs, `MAX_BODY`, for a
/// hash-based pool's ~102 KB transact).
pub(crate) fn read_request_capped<R: Read>(s: R, path: &str, max: usize) -> std::result::Result<Vec<u8>, &'static str> {
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).map_err(|_| "bad_request")?;
    let mut it = line.split_whitespace();
    if it.next() != Some("POST") || !it.next().is_some_and(|p| p.ends_with(path)) {
        return Err("not_found");
    }
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).map_err(|_| "bad_request")? == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().map_err(|_| "bad_request")?;
            }
        }
    }
    if len == 0 || len > max {
        return Err("too_large");
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(|_| "bad_request")?;
    Ok(body)
}

/// Is `url` an acceptable remote endpoint: `https://…`, or `http://` to loopback or a `.onion`.
pub fn acceptable_url(d: &str) -> bool {
    let host = d.strip_prefix("http://").map(|r| r.split(['/', ':']).next().unwrap_or(""));
    match host {
        _ if d.starts_with("https://") => true,
        Some(h) => matches!(h, "127.0.0.1" | "localhost") || h.ends_with(".onion"),
        None => false,
    }
}

/// The host of an `http://` or `https://` URL (brackets kept off an IPv6 literal), lowercased.
pub fn url_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let auth = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    let host = match auth.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => auth.split(':').next().unwrap_or(""),
    };
    Some(host.to_ascii_lowercase())
}

/// Does `url` stay on this box: `localhost`, `127.0.0.0/8` or `::1`? A `.onion` or any other
/// host is remote (its transport's key exchange is classical: TLS with X25519, or Tor's ntor).
pub fn is_loopback_url(url: &str) -> bool {
    url_host(url).is_some_and(|h| h == "localhost" || h.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback()))
}

/// POSTs `body` over the send route; Ok on 200, else the server's error code.
pub fn post(url: &str, what: &str, body: &serde_json::Value) -> Result<()> {
    post_bytes(url, what, "application/json", body.to_string().into_bytes())
}

/// POSTs raw bytes (a PQ4 sealed box is `application/octet-stream`); as [`post`].
pub fn post_bytes(url: &str, what: &str, content_type: &str, body: Vec<u8>) -> Result<()> {
    let mut resp = crate::net::send_agent_for(url)
        .post(url)
        .config()
        .http_status_as_error(false)
        .build()
        .header("content-type", content_type)
        .send(&body[..])
        .map_err(|e| anyhow::anyhow!("{what}: {}", crate::net::redact(&e.to_string())))?;
    let st = resp.status().as_u16();
    let v: serde_json::Value = resp.body_mut().with_config().limit(4096).read_json().unwrap_or_default();
    anyhow::ensure!(st == 200, "{what} refused it: {}", v["error"].as_str().filter(|c| c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')).unwrap_or("unknown"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serves_posts_and_refuses_the_rest() {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let addr = format!("127.0.0.1:{port}");
        serve(&addr, "test-inbox", "/v1/x", Box::new(|b: &[u8]| if b == b"{\"a\":1}" { Ok(()) } else { Err("bad_json") })).unwrap();
        let send = |req: String| -> String {
            let mut s = std::net::TcpStream::connect(&addr).unwrap();
            s.write_all(req.as_bytes()).unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        };
        let body = "{\"a\":1}";
        assert!(send(format!("POST /v1/x HTTP/1.1\r\ncontent-length: {}\r\n\r\n{body}", body.len())).contains("{\"ok\":true}"));
        assert!(send("POST /v1/x HTTP/1.1\r\ncontent-length: 3\r\n\r\n{b}".into()).contains("bad_json"));
        assert!(send("GET /v1/x HTTP/1.1\r\n\r\n".into()).contains("not_found"));
        assert!(send(format!("POST /v1/x HTTP/1.1\r\ncontent-length: {}\r\n\r\n", MAX_BODY + 1)).contains("too_large"));
        assert!(acceptable_url("https://relay.example/v1/challenge"));
        assert!(acceptable_url("http://127.0.0.1:8621/v1/challenge"));
        assert!(acceptable_url("http://abc.onion/v1/challenge"));
        assert!(!acceptable_url("http://relay.example/v1/challenge"), "no cleartext to a public host");
    }

    #[test]
    fn loopback_urls_and_the_rest() {
        for u in ["http://127.0.0.1:8620/v1/dispute", "http://localhost/v1/dispute", "https://127.0.0.2/x", "http://[::1]:8620/v1/dispute", "http://LOCALHOST:1"] {
            assert!(is_loopback_url(u), "{u}");
        }
        for u in ["https://verifier.example/v1/dispute", "http://abc.onion/v1/dispute", "https://127.0.0.1.example/x", "https://user@verifier.example/x", "http://[2001:db8::1]/x", "/var/disputes", "ftp://127.0.0.1/x"] {
            assert!(!is_loopback_url(u), "{u}");
        }
        assert_eq!(url_host("https://u:p@Host.Example:443/v1?a=b").as_deref(), Some("host.example"));
    }
}
