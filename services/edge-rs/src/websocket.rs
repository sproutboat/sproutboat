//! WebSockets through the edge (port of `websocket.ts`). A client's upgrade is
//! answered once the sprout accepts a WebSocket of its own: the edge opens the
//! upstream socket first (so a refusal is a plain HTTP error and any cold start
//! has already happened), then upgrades the client and relays messages and
//! closes both ways. Text stays text, binary stays binary, and the subprotocol
//! the sprout picked is the one the client gets.

use crate::util::header_joined;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use hyper::header::{HeaderMap, HeaderName};
use hyper::Method;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

/// Largest message (and frame) relayed in either direction.
pub const WS_MAX_PAYLOAD: usize = 4 * 1024 * 1024;
/// Relayed sockets open at once, process-wide.
pub const WS_MAX_SOCKETS: usize = 2048;

#[derive(Default)]
struct Counts {
    apps: HashMap<String, usize>,
    ips: HashMap<IpAddr, usize>,
}

/// Why a socket was not given a slot.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum WsRefusal {
    /// The process is at its limit.
    Total,
    /// This app holds as many as it may.
    App,
    /// This client address holds as many as it may.
    Ip,
}

/// Who holds the relayed sockets: a process-wide budget, and a count per app and per client
/// address, so one app or one client cannot take every slot. A limit of 0 is off.
pub struct WsLimits {
    total: Arc<Semaphore>,
    counts: Arc<Mutex<Counts>>,
    per_app: usize,
    per_ip: usize,
}

/// One relayed socket's place; the counts are given back when it drops.
pub struct WsSlot {
    _permit: OwnedSemaphorePermit,
    counts: Arc<Mutex<Counts>>,
    app: String,
    ip: IpAddr,
}

/// What one client counts as: an IPv4 address, or an IPv6 /64 (a subscriber gets a whole /64, so each
/// address in it would be a fresh budget).
fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(octets.into())
        }
        v4 => v4,
    }
}

impl WsLimits {
    pub fn new(total: usize, per_app: usize, per_ip: usize) -> WsLimits {
        WsLimits {
            total: Arc::new(Semaphore::new(total)),
            counts: Arc::new(Mutex::new(Counts::default())),
            per_app,
            per_ip,
        }
    }

    /// A slot for one more socket of `app` from `ip`. The client and app caps are asked first, so a
    /// flood from one address is told so before the shared budget is touched.
    pub fn take(&self, app: &str, ip: IpAddr) -> Result<WsSlot, WsRefusal> {
        let ip = client_key(ip);
        let mut counts = crate::app::lock(&self.counts);
        if self.per_ip > 0 && counts.ips.get(&ip).copied().unwrap_or(0) >= self.per_ip {
            return Err(WsRefusal::Ip);
        }
        if self.per_app > 0 && counts.apps.get(app).copied().unwrap_or(0) >= self.per_app {
            return Err(WsRefusal::App);
        }
        let permit = self
            .total
            .clone()
            .try_acquire_owned()
            .map_err(|_| WsRefusal::Total)?;
        *counts.ips.entry(ip).or_insert(0) += 1;
        *counts.apps.entry(app.to_string()).or_insert(0) += 1;
        Ok(WsSlot {
            _permit: permit,
            counts: self.counts.clone(),
            app: app.to_string(),
            ip,
        })
    }
}

impl Drop for WsSlot {
    fn drop(&mut self) {
        let mut counts = crate::app::lock(&self.counts);
        if let Some(n) = counts.ips.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                counts.ips.remove(&self.ip);
            }
        }
        if let Some(n) = counts.apps.get_mut(&self.app) {
            *n -= 1;
            if *n == 0 {
                counts.apps.remove(&self.app);
            }
        }
    }
}
/// How long the sprout has to accept the socket.
pub const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A client socket with no frames at all for this long is closed.
pub const WS_IDLE: Duration = Duration::from_secs(120);

const DROPPED_REQUEST_HEADERS: [&str; 8] = [
    "connection",
    "upgrade",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-extensions",
    "sec-websocket-protocol",
    "content-length",
    "transfer-encoding",
];

pub fn is_websocket_upgrade(method: &Method, headers: &HeaderMap) -> bool {
    if method != Method::GET {
        return false;
    }
    let upgrade = header_joined(headers, "upgrade")
        .unwrap_or_default()
        .to_lowercase();
    let connection = header_joined(headers, "connection")
        .unwrap_or_default()
        .to_lowercase();
    upgrade == "websocket" && connection.split(',').any(|token| token.trim() == "upgrade")
}

/// The subprotocols a client offered, in order.
pub fn offered_protocols(headers: &HeaderMap) -> Vec<String> {
    header_joined(headers, "sec-websocket-protocol")
        .unwrap_or_default()
        .split(',')
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Headers for the edge's own upgrade request to the sprout: the client's, without its handshake.
pub fn upstream_headers(forwarded: &HeaderMap) -> Vec<(HeaderName, Vec<u8>)> {
    forwarded
        .iter()
        .filter(|(name, _)| !DROPPED_REQUEST_HEADERS.contains(&name.as_str()))
        .map(|(name, value)| (name.clone(), value.as_bytes().to_vec()))
        .collect()
}

/// A close code a server may send: 1000, 1001-1003 and 1007-1014 or 3000-4999; else none.
pub fn sendable_close_code(code: u16) -> Option<u16> {
    (code == 1000
        || (1001..=1003).contains(&code)
        || (1007..=1014).contains(&code)
        || (3000..=4999).contains(&code))
    .then_some(code)
}

fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(WS_MAX_PAYLOAD))
        .max_frame_size(Some(WS_MAX_PAYLOAD))
}

/// `Sec-WebSocket-Accept` for a client's key, and the validity of its handshake.
pub fn accept_key_for(headers: &HeaderMap) -> Option<String> {
    let key = headers.get("sec-websocket-key")?;
    // A key is 16 random bytes in base64: 24 characters ending in "==".
    let kb = key.as_bytes();
    if kb.len() != 24
        || !kb.ends_with(b"==")
        || !kb[..22]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
    {
        return None;
    }
    let version = headers.get("sec-websocket-version")?;
    if version.as_bytes() != b"13" {
        return None;
    }
    Some(derive_accept_key(key.as_bytes()))
}

pub struct Upstream {
    pub socket: WebSocketStream<TcpStream>,
    /// The subprotocol the sprout picked, if any.
    pub protocol: Option<String>,
}

/// Opens the sprout's end. `Err` when the sprout refuses, closes at once, or takes too long.
pub async fn connect_upstream(
    authority: &str,
    path_and_query: &str,
    headers: &HeaderMap,
    protocols: &[String],
    timeout: Duration,
) -> Result<Upstream, String> {
    tokio::time::timeout(
        timeout,
        handshake(authority, path_and_query, headers, protocols),
    )
    .await
    .map_err(|_| "timed out waiting for the sprout to accept the WebSocket".to_string())?
}

async fn handshake(
    authority: &str,
    path_and_query: &str,
    headers: &HeaderMap,
    protocols: &[String],
) -> Result<Upstream, String> {
    fn refused<T>(_: T) -> String {
        "the sprout did not accept the WebSocket".to_string()
    }
    let mut stream = TcpStream::connect(authority).await.map_err(refused)?;
    let _ = stream.set_nodelay(true);
    let key = generate_key();
    let mut request: Vec<u8> = Vec::with_capacity(512);
    request.extend_from_slice(format!("GET {path_and_query} HTTP/1.1\r\n").as_bytes());
    let forwarded = upstream_headers(headers);
    // The original Host goes through unchanged (the sprout sees the client's Host).
    if !forwarded.iter().any(|(n, _)| n == "host") {
        request.extend_from_slice(format!("host: {authority}\r\n").as_bytes());
    }
    for (name, value) in &forwarded {
        request.extend_from_slice(name.as_str().as_bytes());
        request.extend_from_slice(b": ");
        request.extend_from_slice(value);
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(
        format!("connection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: {key}\r\n")
            .as_bytes(),
    );
    if !protocols.is_empty() {
        request.extend_from_slice(
            format!("sec-websocket-protocol: {}\r\n", protocols.join(", ")).as_bytes(),
        );
    }
    request.extend_from_slice(b"\r\n");
    stream.write_all(&request).await.map_err(refused)?;

    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    loop {
        let mut chunk = [0u8; 2048];
        let n = stream.read(&mut chunk).await.map_err(refused)?;
        if n == 0 || buf.len() > 64 * 1024 {
            return Err(refused(()));
        }
        buf.extend_from_slice(&chunk[..n]);
        let mut storage = [httparse::EMPTY_HEADER; 64];
        let mut response = httparse::Response::new(&mut storage);
        match response.parse(&buf) {
            Ok(httparse::Status::Complete(len)) => {
                if response.code != Some(101) {
                    return Err(refused(()));
                }
                let header = |name: &str| {
                    response
                        .headers
                        .iter()
                        .find(|h| h.name.eq_ignore_ascii_case(name))
                        .map(|h| String::from_utf8_lossy(h.value).trim().to_string())
                };
                if header("sec-websocket-accept").as_deref()
                    != Some(derive_accept_key(key.as_bytes()).as_str())
                {
                    return Err(refused(()));
                }
                let protocol = header("sec-websocket-protocol");
                // A spec-compliant client (Bun's WebSocket) fails when it offered protocols and the
                // server picked none, or one it did not offer.
                if protocol.as_ref().is_some_and(|p| !protocols.contains(p))
                    || (protocol.is_none() && !protocols.is_empty())
                {
                    return Err(refused(()));
                }
                let leftover = buf[len..].to_vec();
                let socket = WebSocketStream::from_partially_read(
                    stream,
                    leftover,
                    Role::Client,
                    Some(config()),
                )
                .await;
                return Ok(Upstream { socket, protocol });
            }
            Ok(httparse::Status::Partial) => continue,
            Err(_) => return Err(refused(())),
        }
    }
}

fn close_message(code: Option<u16>, reason: &str) -> Message {
    match code {
        Some(code) => Message::Close(Some(CloseFrame {
            code: CloseCode::from(code),
            reason: reason.into(),
        })),
        // Bun closes a socket whose peer sent no usable code with a normal 1000.
        None => Message::Close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: reason.into(),
        })),
    }
}

/// How a relayed socket ended, for the close log line.
pub struct Closed {
    /// Who or what ended it: `client`, `upstream`, `client-lost`, `client-error`,
    /// `upstream-error`, `idle` or `shutdown`.
    pub by: &'static str,
    /// The close code carried by the ending frame (or sent by the edge); none when the transport just dropped.
    pub code: Option<u16>,
    /// Text and binary payload bytes received from the client.
    pub from_client: u64,
    /// Text and binary payload bytes sent to the client.
    pub to_client: u64,
}

fn payload_len(message: &Message) -> u64 {
    match message {
        Message::Text(t) => t.len() as u64,
        Message::Binary(b) => b.len() as u64,
        _ => 0,
    }
}

/// Relays messages and closes between the client's socket and the sprout's until either ends.
pub async fn relay<C>(
    client: WebSocketStream<C>,
    upstream: WebSocketStream<TcpStream>,
    keep_alive: impl Fn(),
    mut shutdown: watch::Receiver<bool>,
) -> Closed
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut client_tx, mut client_rx) = client.split();
    let (mut up_tx, mut up_rx) = upstream.split();
    let mut keep = tokio::time::interval(Duration::from_secs(30));
    keep.tick().await;
    let mut ping = tokio::time::interval(WS_IDLE / 2);
    ping.tick().await;
    let mut last_client_frame = Instant::now();
    let mut closed = Closed {
        by: "client",
        code: None,
        from_client: 0,
        to_client: 0,
    };
    loop {
        tokio::select! {
            incoming = client_rx.next() => {
                last_client_frame = Instant::now();
                match incoming {
                    Some(Ok(message @ (Message::Text(_) | Message::Binary(_)))) => {
                        closed.from_client += payload_len(&message);
                        if up_tx.send(message).await.is_err() {
                            let _ = client_tx.send(close_message(Some(1011), "the sprout's WebSocket failed")).await;
                            (closed.by, closed.code) = ("upstream-error", Some(1011));
                            break;
                        }
                    }
                    Some(Ok(Message::Close(frame))) => {
                        let sendable = frame.as_ref().and_then(|f| sendable_close_code(u16::from(f.code)));
                        let reason = frame.as_ref().map_or("", |f| f.reason.as_str()).to_string();
                        let _ = up_tx.send(close_message(sendable, &reason)).await;
                        (closed.by, closed.code) = ("client", frame.as_ref().map(|f| u16::from(f.code)));
                        break;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(WsError::Capacity(_))) => {
                        let _ = client_tx.send(close_message(Some(1009), "Received too big message")).await;
                        let _ = up_tx.send(Message::Close(None)).await;
                        (closed.by, closed.code) = ("client-error", Some(1009));
                        break;
                    }
                    Some(Err(_)) | None => {
                        let _ = up_tx.send(Message::Close(None)).await;
                        closed.by = "client-lost";
                        break;
                    }
                }
            }
            incoming = up_rx.next() => {
                match incoming {
                    Some(Ok(message @ (Message::Text(_) | Message::Binary(_)))) => {
                        let len = payload_len(&message);
                        if client_tx.send(message).await.is_err() {
                            closed.by = "client-lost";
                            break;
                        }
                        closed.to_client += len;
                    }
                    Some(Ok(Message::Close(frame))) => {
                        let sendable = frame.as_ref().and_then(|f| sendable_close_code(u16::from(f.code)));
                        let reason = frame.as_ref().map_or("", |f| f.reason.as_str()).to_string();
                        let _ = client_tx.send(close_message(sendable, &reason)).await;
                        (closed.by, closed.code) = ("upstream", frame.as_ref().map(|f| u16::from(f.code)));
                        break;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) => {
                        let _ = client_tx.send(close_message(Some(1011), "the sprout's WebSocket failed")).await;
                        (closed.by, closed.code) = ("upstream-error", Some(1011));
                        break;
                    }
                    None => {
                        let _ = client_tx.send(close_message(None, "")).await;
                        closed.by = "upstream";
                        break;
                    }
                }
            }
            _ = keep.tick() => keep_alive(),
            _ = ping.tick() => {
                if client_tx.send(Message::Ping(Bytes::new())).await.is_err() {
                    closed.by = "client-lost";
                    break;
                }
            }
            _ = tokio::time::sleep_until(last_client_frame + WS_IDLE) => {
                let _ = client_tx.send(close_message(Some(1001), "idle timeout")).await;
                let _ = up_tx.send(Message::Close(None)).await;
                (closed.by, closed.code) = ("idle", Some(1001));
                break;
            }
            _ = shutdown.changed() => {
                let _ = client_tx.send(close_message(Some(1001), "going away")).await;
                let _ = up_tx.send(close_message(Some(1001), "going away")).await;
                (closed.by, closed.code) = ("shutdown", Some(1001));
                break;
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        let _ = client_tx.close().await;
        let _ = up_tx.close().await;
    })
    .await;
    closed
}

pub fn server_config() -> WebSocketConfig {
    config()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn handshake_helpers() {
        let h = headers(&[
            ("connection", "keep-alive, Upgrade"),
            ("upgrade", "WebSocket"),
            ("sec-websocket-protocol", "a, b ,c"),
        ]);
        assert!(is_websocket_upgrade(&Method::GET, &h));
        assert!(!is_websocket_upgrade(&Method::POST, &h));
        assert!(!is_websocket_upgrade(
            &Method::GET,
            &headers(&[("upgrade", "h2c"), ("connection", "upgrade")])
        ));
        assert!(!is_websocket_upgrade(
            &Method::GET,
            &headers(&[("upgrade", "websocket")])
        ));
        assert_eq!(offered_protocols(&h), ["a", "b", "c"]);
        assert!(offered_protocols(&HeaderMap::new()).is_empty());
    }

    #[test]
    fn upstream_headers_drop_the_clients_handshake() {
        let kept: Vec<String> = upstream_headers(&headers(&[
            ("host", "a.example"),
            ("connection", "Upgrade"),
            ("sec-websocket-key", "k"),
            ("sec-websocket-extensions", "permessage-deflate"),
            ("content-length", "0"),
            ("cookie", "s=1"),
        ]))
        .into_iter()
        .map(|(n, _)| n.to_string())
        .collect();
        assert_eq!(kept, ["host", "cookie"]);
    }

    #[test]
    fn sendable_close_codes() {
        let got: Vec<_> = [
            1000, 1001, 1005, 1006, 1015, 4001, 2999, 1004, 1014, 3000, 4999, 5000,
        ]
        .map(sendable_close_code)
        .to_vec();
        assert_eq!(
            got,
            [
                Some(1000),
                Some(1001),
                None,
                None,
                None,
                Some(4001),
                None,
                None,
                Some(1014),
                Some(3000),
                Some(4999),
                None
            ]
        );
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn socket_slots_run_out() {
        let limits = WsLimits::new(2, 0, 0);
        let a = limits.take("a", ip("10.0.0.1"));
        let b = limits.take("b", ip("10.0.0.2"));
        assert!(a.is_ok() && b.is_ok());
        assert_eq!(
            limits.take("c", ip("10.0.0.3")).err(),
            Some(WsRefusal::Total)
        );
        drop(a);
        assert!(limits.take("c", ip("10.0.0.3")).is_ok());
    }

    #[test]
    fn one_app_cannot_take_every_slot() {
        let limits = WsLimits::new(10, 3, 0);
        let held: Vec<_> = (0..3)
            .map(|i| limits.take("busy", ip(&format!("10.0.0.{i}"))).unwrap())
            .collect();
        assert_eq!(
            limits.take("busy", ip("10.0.1.1")).err(),
            Some(WsRefusal::App)
        );
        // another app still gets in, and a freed slot of the busy one is usable again
        assert!(limits.take("quiet", ip("10.0.1.1")).is_ok());
        drop(held);
        assert!(limits.take("busy", ip("10.0.1.1")).is_ok());
    }

    #[test]
    fn one_client_cannot_take_every_slot_across_apps() {
        let limits = WsLimits::new(100, 0, 2);
        let a = limits.take("one", ip("192.0.2.7")).unwrap();
        let _b = limits.take("two", ip("192.0.2.7")).unwrap();
        assert_eq!(
            limits.take("three", ip("192.0.2.7")).err(),
            Some(WsRefusal::Ip)
        );
        // an IPv4-mapped IPv6 address is the same client
        assert_eq!(
            limits.take("three", ip("::ffff:192.0.2.7")).err(),
            Some(WsRefusal::Ip)
        );
        assert!(limits.take("three", ip("192.0.2.8")).is_ok());
        drop(a);
        assert!(limits.take("three", ip("192.0.2.7")).is_ok());
    }

    #[test]
    fn an_ipv6_client_counts_by_its_64() {
        let limits = WsLimits::new(100, 0, 2);
        let _a = limits.take("one", ip("2001:db8:1:2::1")).unwrap();
        let _b = limits
            .take("one", ip("2001:db8:1:2:ffff:ffff:ffff:ffff"))
            .unwrap();
        // a third address of the same /64 is the same client; the next /64 is not
        assert_eq!(
            limits.take("one", ip("2001:db8:1:2::99")).err(),
            Some(WsRefusal::Ip)
        );
        assert!(limits.take("one", ip("2001:db8:1:3::1")).is_ok());
    }

    #[test]
    fn a_refused_socket_takes_nothing_and_counts_are_given_back() {
        let limits = WsLimits::new(1, 5, 5);
        let a = limits.take("a", ip("10.0.0.1")).unwrap();
        assert_eq!(
            limits.take("a", ip("10.0.0.1")).err(),
            Some(WsRefusal::Total)
        );
        drop(a);
        let c = crate::app::lock(&limits.counts);
        assert!(c.apps.is_empty() && c.ips.is_empty());
    }

    #[test]
    fn limits_of_zero_are_off() {
        let limits = WsLimits::new(1000, 0, 0);
        let held: Vec<_> = (0..500)
            .map(|_| limits.take("a", ip("10.0.0.1")).unwrap())
            .collect();
        assert_eq!(held.len(), 500);
    }

    #[test]
    fn frames_and_messages_are_capped_at_4_mib() {
        let c = server_config();
        assert_eq!(c.max_message_size, Some(4 * 1024 * 1024));
        assert_eq!(c.max_frame_size, Some(4 * 1024 * 1024));
    }

    #[test]
    fn accept_key_needs_a_key_and_version_13() {
        let ok = headers(&[
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
        ]);
        assert_eq!(
            accept_key_for(&ok).as_deref(),
            Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        );
        assert_eq!(
            accept_key_for(&headers(&[("sec-websocket-key", "k")])),
            None
        );
        for bad in ["dGhlIHNhbXBsZSBub25jZQ", "dGhlIHNhbXBsZSBub25jZ!==", ""] {
            assert_eq!(
                accept_key_for(&headers(&[
                    ("sec-websocket-key", bad),
                    ("sec-websocket-version", "13")
                ])),
                None,
                "{bad}"
            );
        }
        assert_eq!(
            accept_key_for(&headers(&[
                ("sec-websocket-key", "k"),
                ("sec-websocket-version", "8")
            ])),
            None
        );
    }
}
