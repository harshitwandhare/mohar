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
//! `/api/export` hands the project lead the folder `mohar export` writes, as one tar file: the daemon
//! signs a checkpoint over the log as it stands, then the same code as the command builds and verifies
//! the folder for the days asked, up to that checkpoint.
//!
//! It listens on loopback only, answers GET only, and refuses any request whose Host header isn't its
//! own address, so a web page from elsewhere can't reach the log through it by rebinding a name to
//! 127.0.0.1. The export also needs a header only the page's own script sends, since a page elsewhere
//! can make a browser send a plain GET here and each export has the daemon write a checkpoint.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use mohar_core::{ChainVerifier, Receipt, VerifyingKey, canonical_bytes, public_key_string};
use serde_json::{Value, json};

use crate::{export, hook};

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
/// The header the page's script sends with an export request. A cross-site page can't add it without
/// a CORS preflight, which this server never answers.
const EXPORT_HEADER: &str = "x-mohar-export";
/// Numbers each export's temporary folder, so two at once never share one.
static EXPORTS: AtomicU64 = AtomicU64::new(0);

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
                None,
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
        } else if t.starts_with("<p class=\"fine\" id=\"export-note\">") {
            absolute_links(
                "    <p class=\"fine\" id=\"export-note\">The button has the daemon sign a checkpoint, then builds the folder for the days shown with the same code as <code>mohar export</code> and checks it before the download starts. Unpack the .tar and run <code>mohar verify</code> in the folder. Its README has the exact command. This is an engineering map of the AI Act, not legal advice. The <a href=\"compliance.html\">compliance page</a> has the details.</p>",
            )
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

/// An answer: status, content type, body, and for a download the file name to save it as.
type Answer = (u16, &'static str, Vec<u8>, Option<String>);

fn handle(stream: &mut TcpStream, s: &Server) {
    let (status, kind, body, file): Answer = match read_head(stream) {
        Err((status, msg)) => (status, "application/json", error(msg), None),
        Ok(head) if head.method != "GET" => {
            (405, "application/json", error("only GET is accepted"), None)
        }
        Ok(head)
            if !s
                .hosts
                .iter()
                .any(|h| Some(h.as_str()) == head.host.as_deref()) =>
        {
            (
                403,
                "application/json",
                error("the Host header must be this server's own address"),
                None,
            )
        }
        Ok(head) => route(s, &head),
    };
    respond(stream, &s.headers, status, kind, &body, file.as_deref());
}

fn route(s: &Server, head: &Head) -> Answer {
    let (path, query) = head.path.split_once('?').unwrap_or((&head.path, ""));
    match path {
        "/" | "/dashboard.html" => (
            200,
            "text/html; charset=utf-8",
            s.page.clone().into_bytes(),
            None,
        ),
        "/api/log" => {
            let (status, v) = log_answer(&s.cfg);
            (status, "application/json", v.to_string().into_bytes(), None)
        }
        "/api/export" if !head.export => (
            403,
            "application/json",
            error("an export is asked for by the dashboard page's own button"),
            None,
        ),
        "/api/export" => match export_answer(&s.cfg, query) {
            Ok((file, tar)) => (200, "application/x-tar", tar, Some(file)),
            Err((status, msg)) => (status, "application/json", error(&msg), None),
        },
        _ => match FILES.iter().find(|(p, _, _)| *p == path) {
            Some((_, kind, bytes)) => (200, kind, bytes.to_vec(), None),
            None => (404, "application/json", error("no such page"), None),
        },
    }
}

/// What `/api/export?from=YYYY-MM-DD&to=YYYY-MM-DD` answers: the file name and the tar, or a status
/// and the sentence saying why there is none. Nothing is downloaded unless the folder verified.
pub(crate) fn export_answer(cfg: &Config, query: &str) -> Result<(String, Vec<u8>), (u16, String)> {
    let asked = "An export takes from and to, each once, as a day like 2026-12-01.";
    let (mut from, mut to) = (None, None);
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("from", v)) if from.is_none() => from = Some(v),
            Some(("to", v)) if to.is_none() => to = Some(v),
            _ => return Err((400, asked.into())),
        }
    }
    // Checked here as well as by the export itself: the days name a folder on disk.
    let (Some(from), Some(to)) = (from, to) else {
        return Err((400, asked.into()));
    };
    if !export::is_date(from) || !export::is_date(to) {
        return Err((400, asked.into()));
    }
    let made = ask(cfg, "/v1/checkpoint", &json!({})).map_err(|e| (502, e))?;
    let count = made["checkpoint"]["count"]
        .as_u64()
        .ok_or((502, "The daemon's checkpoint has no count.".to_string()))?;
    let name = format!("mohar-evidence-{from}-to-{to}");
    let tmp = std::env::temp_dir().join(format!(
        "mohar-dashboard-export-{}-{}",
        std::process::id(),
        EXPORTS.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).map_err(|e| (500, format!("{}: {e}", tmp.display())))?;
    let out = tmp.join(&name);
    let built = export::run(&export::Request {
        dir: Path::new(&cfg.log_dir),
        from,
        to,
        out: &out,
        upto: Some(count),
    })
    .map_err(|e| (409, e))
    .and_then(|_| export::tar(&out, &name).map_err(|e| (500, e)));
    let _ = std::fs::remove_dir_all(&tmp);
    built.map(|tar| (format!("{name}.tar"), tar))
}

fn error(msg: &str) -> Vec<u8> {
    json!({ "error": msg }).to_string().into_bytes()
}

/// What a request head says that matters here.
struct Head {
    method: String,
    path: String,
    host: Option<String>,
    /// Whether it carries the export header.
    export: bool,
}

/// Read a request head: method, path, Host and the export header. Bodies aren't read; nothing here
/// takes one.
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
    let (mut host, mut export) = (None, false);
    for line in lines {
        let (name, value) = line.split_once(':').ok_or((400, "malformed header"))?;
        if name.trim().eq_ignore_ascii_case("host") {
            if host.is_some() {
                return Err((400, "more than one Host header"));
            }
            host = Some(value.trim().to_string());
        } else if name.trim().eq_ignore_ascii_case(EXPORT_HEADER) {
            export = value.trim() == "1";
        }
    }
    Ok(Head {
        method: method.to_string(),
        path: path.to_string(),
        host,
        export,
    })
}

fn respond(
    stream: &mut TcpStream,
    headers: &[(String, String)],
    status: u16,
    kind: &str,
    body: &[u8],
    file: Option<&str>,
) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        _ => "Service Unavailable",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(file) = file {
        // The name is built from two checked dates, so it needs no quoting beyond the quotes.
        head.push_str(&format!(
            "Content-Disposition: attachment; filename=\"{file}\"\r\n"
        ));
    }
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
        // The live export line says what the button does and links the compliance page on the site.
        assert!(!page.contains("issues/359"));
        assert!(page.contains("same code as <code>mohar export</code>"));
        assert!(page.contains(&format!(
            "<a href=\"{SITE}compliance.html\">compliance page</a>"
        )));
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

    /// A daemon that answers one request with `body`, whatever was asked.
    fn one_answer(body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            // Read the whole request first: closing on unread bytes resets the connection.
            let (mut got, mut chunk) = (Vec::new(), [0u8; 1024]);
            let done = |got: &[u8]| {
                let text = String::from_utf8_lossy(got);
                text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                    head.lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|n| n.trim().parse::<usize>())
                        })
                        .and_then(Result::ok)
                        .is_some_and(|n| body.len() >= n)
                })
            };
            while !done(&got) {
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&chunk[..n]),
                }
            }
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        });
        url
    }

    #[test]
    fn the_export_stops_at_the_checkpoint_the_daemon_just_signed() {
        use mohar_core::store::FileLog;
        use mohar_core::{Action, Decision, Entry};
        let dir = std::env::temp_dir().join(format!("mohar-dash-upto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut log = FileLog::init(&dir).expect("init");
        let entry = |target: &str| Entry {
            ts: "2026-11-02T10:00:00.000Z".to_string(),
            agent_id: "agent:a".to_string(),
            action: Action {
                capability: "fs.read".to_string(),
                tool: "Read".to_string(),
                target: target.to_string(),
                args_sha256: "0".repeat(64),
            },
            decision: Decision {
                result: "allow".to_string(),
                level: 0,
                by: "score".to_string(),
                review: false,
                to: Vec::new(),
            },
            person: None,
            verification: None,
        };
        log.append(entry("a")).expect("0");
        log.append(entry("b")).expect("1");
        log.checkpoint("2026-11-02T10:00:01.000Z")
            .expect("checkpoint");
        // Written between the daemon's checkpoint and the export, as a busy daemon would.
        log.append(entry("c")).expect("2");
        let cfg = Config {
            addr: "127.0.0.1:0".parse().expect("addr"),
            daemon: one_answer(r#"{"checkpoint": {"count": 2}}"#),
            key: log.verifying_key(),
            log_dir: dir.display().to_string(),
        };
        drop(log);
        let (file, tar) = export_answer(&cfg, "from=2026-11-02&to=2026-11-02").expect("export");
        assert_eq!(file, "mohar-evidence-2026-11-02-to-2026-11-02.tar");
        let text = String::from_utf8_lossy(&tar);
        assert!(text.contains("\"target\":\"b\""));
        assert!(
            !text.contains("\"target\":\"c\""),
            "receipt 2 came after the checkpoint"
        );
        let cfg = Config {
            daemon: one_answer(r#"{"checkpoint": {}}"#),
            ..cfg
        };
        let (status, msg) =
            export_answer(&cfg, "from=2026-11-02&to=2026-11-02").expect_err("no count");
        assert_eq!(
            (status, msg.as_str()),
            (502, "The daemon's checkpoint has no count.")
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
