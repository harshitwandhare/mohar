//! `mohar mcp-proxy --listen <addr> --url <server>`: the same gate as the stdio proxy, in front of an
//! MCP server that speaks Streamable HTTP.
//!
//! The client is given this proxy's address instead of the server's. Each request is read whole,
//! checked, and sent on as a new request the proxy writes itself, so nothing about the client's own
//! framing reaches the server. A POST body goes through [`Proxy::on_client`], which asks the daemon
//! about every tool call. Sessions, protocol versions and tokens stay between the client and the
//! server: their headers pass through, which is what lets one proxy carry the 2025-03-26 to 2026-07-28
//! revisions of the transport. Answers are relayed as they arrive, so event streams keep streaming, and
//! the answer to a forwarded call is recorded as a host outcome once it has been passed on.
//!
//! Both sides are loopback only. The proxy has no TLS, and tool arguments and tokens must not cross a
//! network in the clear.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};

use crate::mcp::{FromClient, MAX_LINE, Proxy, rpc_error};

/// Largest request or response head. Bearer tokens can be several kilobytes.
const MAX_HEAD: usize = 32 * 1024;
/// Connections handled at once; past this the proxy answers 503. An open event stream holds one.
const MAX_INFLIGHT: usize = 64;
/// How long the client may take to send its request or to accept more of the answer, and the server to
/// accept a connection or the request. The server may take as long as it likes to answer.
const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a silent server's connection is put aside to see whether the client is still there.
const POLL: Duration = Duration::from_millis(500);
/// The error code MCP 2026-07-28 gives a header that doesn't match the body.
const HEADER_MISMATCH: i64 = -32020;

/// An HTTP status and the reason to put in the JSON-RPC error.
type Failure = (u16, &'static str);

/// The MCP server behind the proxy.
#[derive(Debug)]
struct Upstream {
    /// Resolved once at start, so a later DNS answer can't move it off this machine.
    addrs: Vec<SocketAddr>,
    authority: String,
    path: String,
}

impl Upstream {
    fn parse(url: &str) -> Result<Self, String> {
        let Some(rest) = url.strip_prefix("http://") else {
            return Err(format!(
                "--url {url:?} must start with http://; the proxy has no TLS yet, so it reaches \
                 servers on this machine only"
            ));
        };
        if !rest.bytes().all(|b| b.is_ascii_graphic()) || rest.contains(['#', '@']) {
            return Err(format!(
                "--url {url:?} can't hold spaces, a fragment or a user name"
            ));
        }
        let at = rest.find('/').unwrap_or(rest.len());
        let (authority, path) = rest.split_at(at);
        let addrs: Vec<SocketAddr> = authority
            .to_socket_addrs()
            .or_else(|_| format!("{authority}:80").to_socket_addrs())
            .map_err(|e| format!("--url {url:?}: {e}"))?
            .collect();
        if addrs.is_empty() || !addrs.iter().all(|a| a.ip().is_loopback()) {
            return Err(format!(
                "--url {url:?} is not on this machine; without TLS its tool calls would cross the \
                 network in the clear"
            ));
        }
        Ok(Self {
            addrs,
            authority: authority.to_string(),
            path: if path.is_empty() { "/" } else { path }.to_string(),
        })
    }

    /// `localhost` can be two addresses with the server on only one of them, so each is tried.
    fn connect(&self) -> Option<TcpStream> {
        let s = self
            .addrs
            .iter()
            .find_map(|a| TcpStream::connect_timeout(a, IO_TIMEOUT).ok())?;
        s.set_write_timeout(Some(IO_TIMEOUT)).ok()?;
        s.set_read_timeout(Some(POLL)).ok()?;
        Some(s)
    }
}

/// What the proxy keeps of a request's head.
#[derive(Debug, Default)]
struct Head {
    method: String,
    length: usize,
    /// Headers to send on, in order.
    pass: Vec<(String, String)>,
    /// `Mcp-Method` and `Mcp-Name`, which repeat fields of the body.
    mcp_method: Option<String>,
    mcp_name: Option<String>,
}

/// Whether `host[:port]` names this machine.
fn is_local(authority: &str) -> bool {
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Fill a header that may be given once. Two would let the proxy read one and the server the other.
fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), Failure> {
    match slot.replace(value) {
        None => Ok(()),
        Some(_) => Err((400, "a header was given twice")),
    }
}

/// Check a request's head. Anything two HTTP parsers could read differently is refused.
fn parse_head(head: &str, path: &str) -> Result<Head, Failure> {
    let mut lines = head.split("\r\n");
    let first: Vec<&str> = lines.next().unwrap_or("").split(' ').collect();
    let [method, target, "HTTP/1.1"] = first[..] else {
        return Err((400, "not an HTTP/1.1 request"));
    };
    if !matches!(method, "POST" | "GET" | "DELETE") {
        return Err((405, "only POST, GET and DELETE are accepted"));
    }
    if target != path {
        return Err((404, "this proxy serves one path, the one in its --url"));
    }
    let mut out = Head {
        method: method.to_string(),
        ..Head::default()
    };
    let (mut host, mut length, mut named) = (None, None, Vec::new());
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err((400, "malformed header"));
        };
        let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        if name.is_empty()
            || !name.bytes().all(token)
            || !value
                .bytes()
                .all(|b| b == b'\t' || b == b' ' || b.is_ascii_graphic())
        {
            return Err((400, "malformed header"));
        }
        let value = value.trim();
        // Servers that hand headers to a program as variables read `_` and `-` as the same.
        let key = name.to_ascii_lowercase().replace('_', "-");
        match key.as_str() {
            "host" => once(&mut host, value)?,
            "content-length" => {
                let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
                let n = value.parse::<usize>().ok().filter(|_| digits);
                once(&mut length, n.ok_or((400, "bad Content-Length"))?)?;
            }
            "transfer-encoding" => return Err((411, "send a Content-Length, not chunks")),
            "content-encoding" => return Err((415, "compressed bodies are not accepted")),
            // A web page the user has open can send requests here; its origin gives it away.
            "origin" => {
                let site = value
                    .strip_prefix("http://")
                    .or_else(|| value.strip_prefix("https://"));
                if !site.is_some_and(is_local) {
                    return Err((403, "requests from web pages elsewhere are not accepted"));
                }
            }
            "connection" => named.extend(value.split(',').map(|t| t.trim().to_ascii_lowercase())),
            // About this connection, or written again for the next one.
            "content-type"
            | "accept-encoding"
            | "expect"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "upgrade" => {}
            _ => {
                match key.as_str() {
                    "mcp-method" => once(&mut out.mcp_method, value.to_string())?,
                    "mcp-name" => once(&mut out.mcp_name, value.to_string())?,
                    _ => {}
                }
                out.pass.push((name.to_string(), value.to_string()));
            }
        }
    }
    // A name that only resolves here by DNS rebinding is still in Host.
    if !host.is_some_and(is_local) {
        return Err((403, "the Host header must name this machine"));
    }
    out.pass
        .retain(|(name, _)| !named.contains(&name.to_ascii_lowercase()));
    out.length = match (method, length) {
        ("POST", None) => return Err((411, "Content-Length is required")),
        ("POST", Some(n)) if n > MAX_LINE => return Err((413, "body too large")),
        ("POST", Some(n)) => n,
        (_, None | Some(0)) => 0,
        _ => return Err((400, "only POST takes a body")),
    };
    Ok(out)
}

/// The end of a head in `buf`: where it stops and where the body starts.
fn head_end(buf: &[u8]) -> Option<(usize, usize)> {
    let i = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((i, i + 4))
}

fn read_request(client: &mut impl Read, path: &str) -> Result<(Head, Vec<u8>), Failure> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut more = |buf: &mut Vec<u8>| match client.read(&mut chunk) {
        Ok(0) => Err((400, "connection closed before the request was complete")),
        Ok(n) => {
            buf.extend_from_slice(&chunk[..n]);
            Ok(())
        }
        Err(_) => Err((408, "timed out reading the request")),
    };
    let (end, start) = loop {
        match head_end(&buf) {
            Some((end, _)) if end > MAX_HEAD => return Err((431, "request head too large")),
            Some(found) => break found,
            None if buf.len() > MAX_HEAD => return Err((431, "request head too large")),
            None => more(&mut buf)?,
        }
    };
    let text = std::str::from_utf8(&buf[..end]).map_err(|_| (400, "malformed header"))?;
    let head = parse_head(text, path)?;
    let mut body = buf.split_off(start);
    while body.len() < head.length {
        more(&mut body)?;
    }
    if body.len() > head.length {
        return Err((400, "more bytes than Content-Length"));
    }
    Ok((head, body))
}

/// MCP's form for a header value that isn't plain ASCII.
fn base64_header(text: &str) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::from("=?base64?");
    for part in text.as_bytes().chunks(3) {
        let at = |i: usize| u32::from(part.get(i).copied().unwrap_or(0));
        let bits = at(0) << 16 | at(1) << 8 | at(2);
        for i in 0..4 {
            if i <= part.len() {
                out.push(ABC[(bits >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out + "?="
}

/// Refuse a POST whose MCP headers name another method or tool than its body. The decision is about the
/// body, and a server or gateway that reads the headers would otherwise act on something else.
fn mismatch(head: &Head, body: &[u8]) -> Option<String> {
    if head.mcp_method.is_none() && head.mcp_name.is_none() {
        return None;
    }
    // A body that isn't JSON is refused by `on_client`.
    let msg = serde_json::from_slice::<Value>(body).ok()?;
    let refuse = |what: &str| {
        Some(rpc_error(
            &msg["id"],
            HEADER_MISMATCH,
            &format!("{what} does not match the message body, so Mohar did not forward it"),
        ))
    };
    if let Some(method) = &head.mcp_method
        && msg["method"] != method.as_str()
    {
        return refuse("the Mcp-Method header");
    }
    if let Some(name) = &head.mcp_name
        && msg["method"] == "tools/call"
    {
        let tool = msg["params"]["name"].as_str().unwrap_or("");
        // A plain value in the encoded form would be decoded by the server into another name.
        let coded = name.starts_with("=?base64?") && name.ends_with("?=");
        let plain = name == tool && !coded;
        if !plain && *name != base64_header(tool) {
            return refuse("the Mcp-Name header");
        }
    }
    None
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        _ => "Service Unavailable",
    }
}

fn respond(client: &mut TcpStream, status: u16, text: &str) {
    let _ = write!(
        client,
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        reason_phrase(status),
        text.len()
    );
    // Take what the client is still sending, briefly, so that closing doesn't reset the connection
    // before it has read the answer.
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = client.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = std::io::copy(&mut client.take(MAX_LINE as u64), &mut std::io::sink());
}

/// Where a response's body is, so the proxy knows when it is over and what it said.
#[derive(Debug, PartialEq)]
enum Body {
    /// This many bytes are left.
    Length(u64),
    /// Everything until the server closes.
    Close,
    /// Chunked: in a size line.
    Size(Vec<u8>),
    /// Chunked: in a chunk with this many bytes left.
    Data(u64),
    /// Chunked: in the line end after a chunk.
    DataEnd,
    /// Chunked: in the trailer, with the bytes of the current line.
    Trailer(Vec<u8>),
    Done,
    /// The chunks made no sense. The bytes still go to the client, but nothing is read from them.
    Lost,
}

impl Body {
    /// Take bytes as they came and add the body's own bytes to `out`.
    fn feed(&mut self, mut raw: &[u8], out: &mut Vec<u8>) {
        while !raw.is_empty() {
            match self {
                Body::Length(left) | Body::Data(left) => {
                    let n = usize::try_from(*left).map_or(raw.len(), |l| l.min(raw.len()));
                    out.extend_from_slice(&raw[..n]);
                    raw = &raw[n..];
                    *left -= n as u64;
                    if *left == 0 {
                        *self = match self {
                            Body::Data(_) => Body::DataEnd,
                            _ => Body::Done,
                        };
                    }
                }
                Body::Close => {
                    out.extend_from_slice(raw);
                    return;
                }
                Body::DataEnd => {
                    match raw[0] {
                        b'\r' => {}
                        b'\n' => *self = Body::Size(Vec::new()),
                        _ => *self = Body::Lost,
                    }
                    raw = &raw[1..];
                }
                Body::Size(line) | Body::Trailer(line) => {
                    let byte = raw[0];
                    raw = &raw[1..];
                    if byte != b'\n' {
                        line.push(byte);
                        if line.len() > MAX_HEAD {
                            *self = Body::Lost;
                        }
                        continue;
                    }
                    let text = String::from_utf8_lossy(line).trim().to_string();
                    *self = match self {
                        Body::Trailer(_) if text.is_empty() => Body::Done,
                        Body::Trailer(_) => Body::Trailer(Vec::new()),
                        _ => {
                            let size = text.split(';').next().unwrap_or("").trim();
                            match u64::from_str_radix(size, 16) {
                                Ok(0) => Body::Trailer(Vec::new()),
                                Ok(n) => Body::Data(n),
                                Err(_) => Body::Lost,
                            }
                        }
                    };
                }
                Body::Done | Body::Lost => return,
            }
        }
    }

    /// Whether all of it has arrived, when only the server closing can end it.
    fn complete_at_close(&self) -> bool {
        matches!(self, Body::Done | Body::Close)
    }
}

/// Finds the JSON-RPC messages in a response: the whole body, or the data of each event.
#[derive(Default)]
struct Messages {
    events: bool,
    /// The body so far, or the current line of an event stream.
    buf: Vec<u8>,
    /// The current event's data.
    data: Vec<u8>,
    /// Past the size cap, after which nothing more is read.
    over: bool,
}

impl Messages {
    fn feed(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut found = Vec::new();
        for &b in bytes {
            if self.over {
                break;
            }
            if self.events && b == b'\n' {
                let line = std::mem::take(&mut self.buf);
                let line = line.strip_suffix(b"\r").unwrap_or(&line);
                if line.is_empty() {
                    if !self.data.is_empty() {
                        found.push(std::mem::take(&mut self.data));
                    }
                } else if let Some(d) = line.strip_prefix(b"data:") {
                    self.data.extend_from_slice(d);
                    self.data.push(b'\n');
                }
            } else {
                self.buf.push(b);
            }
            self.over = self.buf.len() + self.data.len() > MAX_LINE;
        }
        found
    }

    /// The message in a body that is one JSON object, once the body is complete.
    fn finish(self) -> Option<Vec<u8>> {
        (!self.events && !self.over && !self.buf.is_empty()).then_some(self.buf)
    }
}

/// What came of waiting for the server.
enum Got {
    Bytes(usize),
    End,
    ClientGone,
}

/// Whether the client has closed its side. `client` has a short read timeout by now.
fn gone(client: &TcpStream) -> bool {
    match client.peek(&mut [0]) {
        Ok(n) => n == 0,
        Err(e) => !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
    }
}

/// Read more from the server, however long it takes, unless the client leaves. In MCP over HTTP the
/// client cancels by closing, so the server has to see that.
fn read_server(server: &mut TcpStream, client: &TcpStream, chunk: &mut [u8]) -> Got {
    loop {
        match server.read(chunk) {
            Ok(0) => return Got::End,
            Ok(n) => return Got::Bytes(n),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if gone(client) {
                    return Got::ClientGone;
                }
            }
            Err(_) => return Got::End,
        }
    }
}

/// Read a response head: the head to pass on, where its body is and whether that is an event stream.
fn parse_response(head: &str) -> Option<(u16, String, Body, bool)> {
    let mut lines = head.split("\r\n");
    let (version, rest) = lines.next()?.split_once(' ')?;
    let status: u16 = rest.get(..3)?.parse().ok()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    let mut out = format!("HTTP/1.1 {rest}\r\n");
    let (mut body, mut chunked, mut events) = (Body::Close, false, false);
    for line in lines {
        let (name, value) = line.split_once(':')?;
        let value_lower = value.trim().to_ascii_lowercase();
        match name.to_ascii_lowercase().as_str() {
            "connection" | "keep-alive" | "proxy-connection" => continue,
            "content-length" => body = Body::Length(value_lower.parse().ok()?),
            "transfer-encoding" => chunked = value_lower.ends_with("chunked"),
            "content-type" => events = value_lower.starts_with("text/event-stream"),
            _ => {}
        }
        out += line;
        out += "\r\n";
    }
    if chunked {
        body = Body::Size(Vec::new());
    }
    if matches!(status, 204 | 304) || body == Body::Length(0) {
        body = Body::Done;
    }
    Some((status, out + "Connection: close\r\n\r\n", body, events))
}

/// Pass the server's answer to the client as it arrives, and record the outcome of a forwarded call
/// once its answer has been passed on.
fn relay(client: &mut TcpStream, server: &mut TcpStream, proxy: &Proxy) -> Result<(), Failure> {
    const BAD: Failure = (502, "the MCP server's answer was not usable HTTP");
    // From here the client is only asked whether it is still there.
    let _ = client.set_read_timeout(Some(Duration::from_millis(1)));
    let mut chunk = [0u8; 8192];
    let mut buf = Vec::new();
    let (head, mut body, events) = loop {
        if let Some((end, start)) = head_end(&buf) {
            let text = std::str::from_utf8(&buf[..end]).map_err(|_| BAD)?;
            let (status, head, body, events) = parse_response(text).ok_or(BAD)?;
            buf.drain(..start);
            // 1xx answers come before the real one.
            if status >= 200 {
                break (head, body, events);
            }
            continue;
        }
        if buf.len() > MAX_HEAD {
            return Err(BAD);
        }
        match read_server(server, client, &mut chunk) {
            Got::Bytes(n) => buf.extend_from_slice(&chunk[..n]),
            Got::End => return Err((502, "the MCP server closed without answering")),
            Got::ClientGone => return Ok(()),
        }
    };
    if client.write_all(head.as_bytes()).is_err() {
        return Ok(());
    }
    let mut messages = Messages {
        events,
        ..Messages::default()
    };
    let record = |message: &[u8]| {
        if let Some((call, evidence)) = proxy.on_server(message) {
            proxy.record(&call, &evidence);
        }
    };
    loop {
        if client.write_all(&buf).is_err() {
            return Ok(());
        }
        let mut plain = Vec::new();
        body.feed(&buf, &mut plain);
        if proxy.waiting() {
            messages.feed(&plain).iter().for_each(|m| record(m));
        }
        if body == Body::Done {
            break;
        }
        buf.clear();
        match read_server(server, client, &mut chunk) {
            Got::Bytes(n) => buf.extend_from_slice(&chunk[..n]),
            Got::End => break,
            Got::ClientGone => return Ok(()),
        }
    }
    // The client has everything; let it go before the daemon is told.
    let _ = client.shutdown(std::net::Shutdown::Write);
    if body.complete_at_close()
        && let Some(m) = messages.finish()
    {
        record(&m);
    }
    Ok(())
}

/// Handle one connection: one request, one answer.
fn handle(client: &mut TcpStream, proxy: &Proxy, upstream: &Upstream) -> Result<(), Failure> {
    let (head, body) = read_request(client, &upstream.path)?;
    // JSON-RPC ids are the client's own, and two clients both start at 1, so each request keeps its
    // own list of calls waiting for an answer.
    let proxy = proxy.for_request();
    let mut content = String::new();
    if head.method == "POST" {
        if let Some(answer) = mismatch(&head, &body) {
            respond(client, 400, &answer);
            return Ok(());
        }
        content = match proxy.on_client(&body) {
            FromClient::Forward(text) => text,
            FromClient::Reply(text) => {
                // A refused call is a tool result the model reads; the rest are protocol errors.
                let refused = serde_json::from_str::<Value>(&text)
                    .is_ok_and(|answer| answer.get("result").is_some());
                respond(client, if refused { 200 } else { 400 }, &text);
                return Ok(());
            }
            FromClient::Drop => return Err((400, "a tools/call needs an id")),
        };
    }
    let mut request = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        head.method, upstream.path, upstream.authority
    );
    for (name, value) in &head.pass {
        request += &format!("{name}: {value}\r\n");
    }
    if head.method == "POST" {
        request += &format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            content.len()
        );
    }
    request += "\r\n";
    request += &content;
    let mut server = upstream
        .connect()
        .ok_or((502, "the MCP server can't be reached"))?;
    // A server may answer (an early 401, say) without reading all of the request, so a failed write is
    // not the end: whatever it said is passed on.
    let _ = server.write_all(request.as_bytes());
    relay(client, &mut server, &proxy)
}

fn accept(listener: &TcpListener, proxy: Proxy, upstream: Upstream, max_inflight: usize) {
    let shared = Arc::new((proxy, upstream, AtomicUsize::new(0)));
    for client in listener.incoming() {
        let Ok(mut client) = client else { continue };
        let _ = client.set_read_timeout(Some(IO_TIMEOUT));
        let _ = client.set_write_timeout(Some(IO_TIMEOUT));
        let busy = shared.2.fetch_add(1, Ordering::SeqCst) >= max_inflight;
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || {
            let (proxy, upstream, inflight) = &*shared;
            let done = if busy {
                Err((503, "too many requests in flight"))
            } else {
                handle(&mut client, proxy, upstream)
            };
            if let Err((status, why)) = done {
                let why = format!("Mohar's MCP proxy: {why}");
                respond(&mut client, status, &rpc_error(&json!(null), -32600, &why));
            }
            inflight.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// Run the proxy until the process is stopped. Prints the address to give the client, so callers that
/// ask for port 0 learn the real port.
pub fn run(
    daemon: &str,
    server: &str,
    agent: &str,
    listen: SocketAddr,
    url: &str,
    exit_on_stdin_eof: bool,
) -> Result<ExitCode, String> {
    let proxy = Proxy::new(daemon, server, agent)?;
    if !listen.ip().is_loopback() {
        return Err(format!(
            "--listen {listen} is not a loopback address; the proxy only serves this machine"
        ));
    }
    let upstream = Upstream::parse(url)?;
    let listener = TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    // Nobody may be reading stdout; the proxy must not die over that.
    let mut out = std::io::stdout();
    let _ = writeln!(out, "listening on http://{local}{}", upstream.path);
    let _ = out.flush();
    if exit_on_stdin_eof {
        std::thread::spawn(|| {
            let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
            std::process::exit(0);
        });
    }
    accept(&listener, proxy, upstream, MAX_INFLIGHT);
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
#[path = "mcp_http_tests.rs"]
mod tests;
