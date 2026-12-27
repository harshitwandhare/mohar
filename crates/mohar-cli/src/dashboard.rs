//! `mohar dashboard`: the team dashboard for this machine's own log.
//!
//! It serves the page the site shows on a sample log, with the site's own stylesheets and script built
//! into the binary, and points it at the local daemon. `/api/log` asks the daemon for its newest
//! receipts, for every trust standing and for who is who (`/v1/people`: names, titles and teams from the
//! people directory, and the person each agent runs for), checks each receipt's signature against the log's public
//! key and the hash chain between them, and hands the page the receipts in canonical form so the page
//! can check the chain again. Anything that can't be read or checked is an error the page shows in
//! place of figures.
//!
//! It listens on loopback only, answers GET only, and refuses any request whose Host header isn't its
//! own address, so a web page from elsewhere can't reach the log through it by rebinding a name to
//! 127.0.0.1.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mohar_core::{ChainVerifier, Receipt, VerifyingKey, canonical_bytes, public_key_string};
use serde_json::{Value, json};

use crate::hook;

/// The page, its stylesheets, script and mark, exactly as the site serves them.
const PAGE: &str = include_str!("../../../site/dashboard.html");
const FILES: [(&str, &str, &[u8]); 7] = [
    (
        "/dashboard.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../../../site/dashboard.js"),
    ),
    (
        "/dashboard.css",
        "text/css; charset=utf-8",
        include_bytes!("../../../site/dashboard.css"),
    ),
    (
        "/tokens.css",
        "text/css; charset=utf-8",
        include_bytes!("../../../site/tokens.css"),
    ),
    (
        "/styles.css",
        "text/css; charset=utf-8",
        include_bytes!("../../../site/styles.css"),
    ),
    (
        "/assets/brand/mohar-mark-96.png",
        "image/png",
        include_bytes!("../../../site/assets/brand/mohar-mark-96.png"),
    ),
    (
        "/theme.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../../../site/theme.js"),
    ),
    (
        "/assets/brand/mohar-seal-512.png",
        "image/png",
        include_bytes!("../../../site/assets/brand/mohar-seal-512.png"),
    ),
];
/// The site's response headers, so the page runs under the same Content-Security-Policy here.
const VERCEL: &str = include_str!("../../../vercel.json");
/// Where the page's links to the rest of the site go. Following a link is a navigation the person
/// chooses; the page itself loads nothing from anywhere but this server.
const SITE: &str = "https://mohar-liard.vercel.app/";
/// The daemon keeps this many receipts in memory, and the page shows all of them.
const WINDOW: usize = 1_000;
const MAX_HEAD: usize = 8 * 1024;
const MAX_INFLIGHT: usize = 32;

pub struct Config {
    /// Loopback address to listen on.
    pub addr: SocketAddr,
    /// The daemon to read from.
    pub daemon: String,
    /// The log's public key: every receipt the daemon hands over must verify against it.
    pub key: VerifyingKey,
    /// The log directory, for the page to name.
    pub log_dir: String,
}

struct Server {
    cfg: Config,
    /// The Host headers a request may carry: this server's own address, by number or as localhost.
    hosts: [String; 2],
    page: String,
    headers: Vec<(String, String)>,
    inflight: AtomicUsize,
}

/// Serve until the process is stopped. Prints `listening on http://ADDR/` once bound.
pub fn serve(cfg: Config) -> Result<(), String> {
    if !cfg.addr.ip().is_loopback() {
        return Err(format!(
            "{} is not a loopback address; the dashboard only listens on this machine",
            cfg.addr
        ));
    }
    let headers = site_headers()?;
    let listener = TcpListener::bind(cfg.addr).map_err(|e| format!("{}: {e}", cfg.addr))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    let mut out = std::io::stdout();
    let _ = writeln!(out, "listening on http://{local}/");
    let _ = out.flush();
    let server = Arc::new(Server {
        hosts: [local.to_string(), format!("localhost:{}", local.port())],
        page: live_page(),
        headers,
        inflight: AtomicUsize::new(0),
        cfg,
    });
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        if server.inflight.fetch_add(1, Ordering::SeqCst) >= MAX_INFLIGHT {
            server.inflight.fetch_sub(1, Ordering::SeqCst);
            let body = json!({"error": "too many requests at once"}).to_string();
            respond(
                &mut stream,
                &server.headers,
                503,
                "application/json",
                body.as_bytes(),
            );
            continue;
        }
        let server = Arc::clone(&server);
        std::thread::spawn(move || {
            handle(&mut stream, &server);
            server.inflight.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

/// The headers vercel.json gives every page, less Strict-Transport-Security, which means nothing on
/// plain HTTP to this machine.
fn site_headers() -> Result<Vec<(String, String)>, String> {
    let v: Value = serde_json::from_str(VERCEL).map_err(|e| format!("vercel.json: {e}"))?;
    let all = v["headers"]
        .as_array()
        .and_then(|h| h.iter().find(|h| h["source"] == "/(.*)"))
        .and_then(|h| h["headers"].as_array())
        .ok_or("vercel.json has no headers for every page")?;
    let mut out = Vec::new();
    for h in all {
        let (Some(k), Some(v)) = (h["key"].as_str(), h["value"].as_str()) else {
            return Err("vercel.json has a header without a key and value".into());
        };
        if k != "Strict-Transport-Security" {
            out.push((k.to_string(), v.to_string()));
        }
    }
    if !out.iter().any(|(k, _)| k == "Content-Security-Policy") {
        return Err("vercel.json sets no Content-Security-Policy".into());
    }
    Ok(out)
}

/// The site's dashboard page, set to read the live log: no web fonts (the page falls back to the
/// system's), no icons or manifest, the sample-data notes swapped for a line the script fills in, and
/// links to the rest of the site made absolute.
pub(crate) fn live_page() -> String {
    let mut out = String::with_capacity(PAGE.len());
    for line in PAGE.lines() {
        let t = line.trim_start();
        if ["fonts.googleapis.com", "fonts.gstatic.com"]
            .iter()
            .any(|f| t.contains(f))
            || [
                "rel=\"icon\"",
                "rel=\"apple-touch-icon\"",
                "rel=\"manifest\"",
            ]
            .iter()
            .any(|r| t.contains(r))
        {
            continue;
        }
        let line = if t.starts_with("<p class=\"sample-flag\">") {
            "    <p class=\"live-flag\" id=\"live-flag\">Your own log, read from the daemon on this machine.</p>".to_string()
        } else if t.starts_with("<p class=\"credits\">") {
            "  <p class=\"credits\">Apache-2.0. Served by mohar dashboard from your own log, on this machine only.</p>".to_string()
        } else if t == "<body>" {
            "<body data-source=\"live\">".to_string()
        } else {
            absolute_links(line)
        };
        out.push_str(&line);
        out.push('\n');
    }
    out.replace("from a sample receipt log", "from your own receipt log")
}

/// Rewrite the `href` of every `<a>` that points within the site: the dashboard itself becomes `/`,
/// everything else the published page.
fn absolute_links(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(i) = rest.find("href=\"") {
        let (before, after) = rest.split_at(i + 6);
        out.push_str(before);
        let is_anchor = before
            .rfind('<')
            .is_some_and(|j| before[j..].starts_with("<a "));
        let end = after.find('"').unwrap_or(after.len());
        let target = &after[..end];
        let local =
            !target.starts_with("http") && !target.starts_with('#') && !target.starts_with('/');
        if is_anchor && local {
            match target {
                "dashboard.html" => out.push('/'),
                "./" => out.push_str(SITE),
                _ => {
                    out.push_str(SITE);
                    out.push_str(target);
                }
            }
        } else {
            out.push_str(target);
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn handle(stream: &mut TcpStream, s: &Server) {
    let (status, kind, body): (u16, &str, Vec<u8>) = match read_head(stream) {
        Err((status, msg)) => (status, "application/json", error(msg)),
        Ok((method, _, _)) if method != "GET" => {
            (405, "application/json", error("only GET is accepted"))
        }
        Ok((_, _, host)) if !s.hosts.iter().any(|h| Some(h.as_str()) == host.as_deref()) => (
            403,
            "application/json",
            error("the Host header must be this server's own address"),
        ),
        Ok((_, path, _)) => route(s, path.split('?').next().unwrap_or("")),
    };
    respond(stream, &s.headers, status, kind, &body);
}

fn route(s: &Server, path: &str) -> (u16, &'static str, Vec<u8>) {
    match path {
        "/" | "/dashboard.html" => (200, "text/html; charset=utf-8", s.page.clone().into_bytes()),
        "/api/log" => {
            let (status, v) = log_answer(&s.cfg);
            (status, "application/json", v.to_string().into_bytes())
        }
        _ => match FILES.iter().find(|(p, _, _)| *p == path) {
            Some((_, kind, bytes)) => (200, kind, bytes.to_vec()),
            None => (404, "application/json", error("no such page")),
        },
    }
}

fn error(msg: &str) -> Vec<u8> {
    json!({ "error": msg }).to_string().into_bytes()
}

type Head = (String, String, Option<String>);

/// Read a request head: method, path and Host. Bodies aren't read; nothing here takes one.
fn read_head(stream: &mut TcpStream) -> Result<Head, (u16, &'static str)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD {
            return Err((431, "request head too large"));
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|_| (408, "timed out reading the request"))?;
        if n == 0 {
            return Err((400, "connection closed before the request was complete"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| (400, "request head is not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (Some(method), Some(path), Some("HTTP/1.1" | "HTTP/1.0")) =
        (first.next(), first.next(), first.next())
    else {
        return Err((400, "not an HTTP request"));
    };
    let mut host = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or((400, "malformed header"))?;
        if name.trim().eq_ignore_ascii_case("host") {
            if host.is_some() {
                return Err((400, "more than one Host header"));
            }
            host = Some(value.trim().to_string());
        }
    }
    Ok((method.to_string(), path.to_string(), host))
}

fn respond(
    stream: &mut TcpStream,
    headers: &[(String, String)],
    status: u16,
    kind: &str,
    body: &[u8],
) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        _ => "Service Unavailable",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

/// What `/api/log` answers: the daemon's newest receipts, checked, and its trust standings; or 502
/// with a sentence saying what went wrong.
pub(crate) fn log_answer(cfg: &Config) -> (u16, Value) {
    match read_log(cfg) {
        Ok(v) => (200, v),
        Err(e) => (502, json!({ "error": e })),
    }
}

fn ask(cfg: &Config, path: &str, body: &Value) -> Result<Value, String> {
    match hook::post_large(&cfg.daemon, path, body) {
        Ok((200, v)) => Ok(v),
        Ok((status, v)) => Err(format!(
            "The daemon at {} answered {status} to {path}: {}.",
            cfg.daemon,
            v["error"].as_str().unwrap_or("no reason given")
        )),
        Err(e) => Err(format!(
            "The daemon at {} did not answer ({e}). Start it with mohar daemon in the project; nothing is shown until it answers.",
            cfg.daemon
        )),
    }
}

fn read_log(cfg: &Config) -> Result<Value, String> {
    let page = ask(cfg, "/v1/receipts", &json!({ "limit": WINDOW }))?;
    let trust = ask(cfg, "/v1/trust", &json!({}))?;
    let receipts: Vec<Receipt> = page["receipts"]
        .as_array()
        .ok_or("The daemon's answer has no receipts list.")?
        .iter()
        .map(|r| serde_json::from_value(r["receipt"].clone()))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("The daemon sent a receipt that isn't in the receipt format: {e}."))?;
    let mut lines = Vec::with_capacity(receipts.len());
    if let Some(first) = receipts.first() {
        // The window starts wherever the daemon's memory does. Its first link is taken as given; `mohar
        // verify` checks the log from the start.
        let mut chain = ChainVerifier::resume(&cfg.key, first.seq, first.prev.clone());
        for r in &receipts {
            chain.push(r).map_err(|b| {
                format!(
                    "Receipt {} doesn't verify against the log's public key in {} ({:?}). Is the daemon running on another log? Nothing is shown.",
                    r.seq, cfg.log_dir, b.kind
                )
            })?;
            let bytes = canonical_bytes(r).map_err(|e| e.to_string())?;
            lines.push(String::from_utf8(bytes).map_err(|e| e.to_string())?);
        }
    }
    let mut agents: Vec<&str> = receipts.iter().map(|r| r.agent.id.as_str()).collect();
    agents.sort_unstable();
    agents.dedup();
    let people = ask(cfg, "/v1/people", &json!({ "agents": agents }))?;
    Ok(json!({
        "daemon": cfg.daemon,
        "dir": cfg.log_dir,
        "key": public_key_string(&cfg.key),
        "log": page["log"],
        "oldest": page["oldest"],
        "receipts": lines,
        "at": trust["at"],
        "trust": trust["trust"],
        "people": people,
    }))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_live_page_loads_nothing_from_another_host() {
        let page = live_page();
        for banned in [
            "fonts.g",
            "rel=\"icon\"",
            "rel=\"manifest\"",
            "sample-flag",
            "Sample data",
        ] {
            assert!(!page.contains(banned), "{banned} left in the live page");
        }
        assert!(page.contains("<body data-source=\"live\">"));
        assert!(page.contains("id=\"live-flag\""));
        // Scripts, stylesheets and images come from this server; only links the person follows go out.
        for attr in ["src=\"", "<link rel=\"stylesheet\" href=\""] {
            for (i, _) in page.match_indices(attr) {
                let value = &page[i + attr.len()..];
                assert!(
                    !value.starts_with("http") && !value.starts_with("//"),
                    "{}",
                    &value[..40]
                );
            }
        }
        assert!(page.contains(&format!("<a href=\"{SITE}design.html\">Design</a>")));
        assert!(page.contains("<a href=\"/\" aria-current=\"page\">Dashboard</a>"));
        assert!(page.contains("<link rel=\"stylesheet\" href=\"tokens.css\">"));
    }

    #[test]
    fn every_file_the_page_asks_for_is_built_in() {
        let page = live_page();
        for attr in ["src=\"", "stylesheet\" href=\""] {
            for (i, _) in page.match_indices(attr) {
                let value = &page[i + attr.len()..];
                let path = format!("/{}", &value[..value.find('"').expect("quote")]);
                assert!(
                    FILES.iter().any(|(p, _, _)| *p == path),
                    "{path} isn't served"
                );
            }
        }
    }

    #[test]
    fn every_picture_the_stylesheets_name_is_built_in() {
        // The specimen page's glass panel is the one picture the dashboard never shows.
        let elsewhere = ["assets/brand/mohar-seal-1024.png"];
        for (path, _, bytes) in &FILES[..4] {
            let css = std::str::from_utf8(bytes).expect("utf8");
            for (i, _) in css.match_indices("url(") {
                let url = &css[i + 4..];
                let url = &url[..url.find(')').expect("paren")];
                if elsewhere.contains(&url) || url.starts_with("data:") {
                    continue;
                }
                let served = format!("/{url}");
                assert!(
                    FILES.iter().any(|(p, _, _)| *p == served),
                    "{path} names {url}, not served"
                );
            }
        }
    }

    #[test]
    fn the_headers_are_the_sites_with_the_same_policy() {
        let headers = site_headers().expect("headers");
        let v: Value = serde_json::from_str(VERCEL).expect("json");
        let csp = v["headers"][0]["headers"]
            .as_array()
            .expect("list")
            .iter()
            .find(|h| h["key"] == "Content-Security-Policy")
            .expect("csp")["value"]
            .as_str()
            .expect("str")
            .to_string();
        assert!(headers.contains(&("Content-Security-Policy".into(), csp)));
        assert!(
            !headers
                .iter()
                .any(|(k, _)| k == "Strict-Transport-Security")
        );
    }

    #[test]
    fn links_outside_anchors_and_off_site_are_left_alone() {
        assert_eq!(
            absolute_links(
                r##"<link rel="stylesheet" href="a.css"><a href="https://x.dev/">x</a><a href="#y">y</a><a class="b" href="roadmap.html">r</a>"##
            ),
            format!(
                r##"<link rel="stylesheet" href="a.css"><a href="https://x.dev/">x</a><a href="#y">y</a><a class="b" href="{SITE}roadmap.html">r</a>"##
            )
        );
        assert_eq!(
            absolute_links(r#"<a href="./">h</a> <a href="/x">"#),
            format!(r#"<a href="{SITE}">h</a> <a href="/x">"#)
        );
        assert_eq!(
            absolute_links(r#"<a href="open"#),
            format!(r#"<a href="{SITE}open"#)
        );
    }
}
