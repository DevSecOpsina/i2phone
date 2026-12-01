//! Authenticated NTCP2 peer transport. The operator explicitly configures every TCP endpoint.
use axum::{
    Router,
    extract::{
        Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Semaphore,
    time::timeout,
};

#[derive(Clone)]
pub struct Policy {
    hosts: HashSet<String>,
    origins: HashSet<String>,
    token: String,
    targets: Arc<RwLock<HashSet<SocketAddr>>>,
    permits: Arc<Semaphore>,
}

impl Policy {
    pub fn new(
        hosts: Vec<String>,
        origins: Vec<String>,
        token: String,
        targets: Vec<SocketAddr>,
        limit: usize,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !hosts.is_empty() && !origins.is_empty() && limit > 0,
            "missing access policy"
        );
        anyhow::ensure!(
            token.len() == 43
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "invalid capability"
        );
        anyhow::ensure!(!targets.is_empty(), "missing NTCP2 peer allowlist");
        Ok(Self {
            hosts: hosts.into_iter().collect(),
            origins: origins.into_iter().collect(),
            token,
            targets: Arc::new(RwLock::new(targets.into_iter().collect())),
            permits: Arc::new(Semaphore::new(limit)),
        })
    }

    pub fn set_targets(&self, peers: Vec<SocketAddr>) -> anyhow::Result<()> {
        anyhow::ensure!(!peers.is_empty(), "empty peer list");
        *self.targets.write().expect("peer list lock") = peers.into_iter().collect();
        Ok(())
    }

    fn authorize(
        &self,
        headers: &HeaderMap,
        target: Option<&str>,
    ) -> Result<(SocketAddr, String), StatusCode> {
        let single = |name| {
            let mut values = headers.get_all(name).iter();
            let value = values.next()?.to_str().ok()?;
            values.next().is_none().then_some(value)
        };
        if !single("host").is_some_and(|s| self.hosts.contains(s))
            || !single("origin").is_some_and(|s| self.origins.contains(s))
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let protocol = single("sec-websocket-protocol").ok_or(StatusCode::FORBIDDEN)?;
        let (name, token) = protocol.rsplit_once('.').ok_or(StatusCode::FORBIDDEN)?;
        if !matches!(name, "gipny.ntcp2.v1" | "i2phone.ntcp2.v1")
            || !bool::from(token.as_bytes().ct_eq(self.token.as_bytes()))
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let address = target
            .ok_or(StatusCode::FORBIDDEN)?
            .parse::<SocketAddr>()
            .map_err(|_| StatusCode::FORBIDDEN)?;
        if !self
            .targets
            .read()
            .expect("peer list lock")
            .contains(&address)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok((address, protocol.to_owned()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dial {
    target: Option<String>,
}

async fn open(
    State(policy): State<Arc<Policy>>,
    Query(query): Query<Dial>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, StatusCode> {
    let (address, protocol) = policy.authorize(&headers, query.target.as_deref())?;
    let permit = policy
        .permits
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    // Carry the permit across the upgrade. Acquire it before allocating a TCP socket.
    let tcp = timeout(Duration::from_secs(5), TcpStream::connect(address))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    tcp.set_nodelay(true).map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(ws
        .protocols([protocol])
        .max_frame_size(65536)
        .max_message_size(65536)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            relay(socket, tcp).await;
        })
        .into_response())
}

const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Both directions run concurrently: a peer that stops reading stalls only its
/// own direction until the write timeout, never the opposite one. Either
/// direction ending, or 120 s without payload in both, closes the pair.
async fn relay(socket: WebSocket, tcp: TcpStream) {
    let (mut tx, mut rx) = socket.split();
    let (mut reader, mut writer) = tcp.into_split();
    let started = tokio::time::Instant::now();
    let last_payload = AtomicU64::new(0);
    let touch = || last_payload.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
    let upstream = async {
        loop {
            match rx.next().await {
                Some(Ok(Message::Binary(bytes))) if !bytes.is_empty() => {
                    if !matches!(
                        timeout(WRITE_TIMEOUT, writer.write_all(&bytes)).await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                    touch();
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                _ => break,
            }
        }
    };
    let downstream = async {
        let mut buf = [0; 16384];
        loop {
            match reader.read(&mut buf).await {
                Ok(n) if n > 0 => {
                    let frame = Message::Binary(buf[..n].to_vec().into());
                    if !matches!(timeout(WRITE_TIMEOUT, tx.send(frame)).await, Ok(Ok(()))) {
                        break;
                    }
                    touch();
                }
                _ => break,
            }
        }
    };
    let idle = async {
        loop {
            let deadline = started
                + Duration::from_millis(last_payload.load(Ordering::Relaxed))
                + IDLE_TIMEOUT;
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep_until(deadline).await;
        }
    };
    // Dropping the other futures on the first exit is the shared cancellation.
    tokio::select! {
        _ = upstream => {}
        _ = downstream => {}
        _ = idle => {}
    }
}

pub fn router(policy: Policy) -> Router {
    Router::new()
        .route("/stream", get(open))
        .with_state(Arc::new(policy))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use tokio::net::TcpListener;
    use tokio_tungstenite::{
        connect_async,
        tungstenite::{Message as ClientMessage, client::IntoClientRequest},
    };

    fn policy(peer: SocketAddr, host: &str) -> Policy {
        Policy::new(
            vec![host.into()],
            vec!["https://phone.test".into()],
            "a".repeat(43),
            vec![peer],
            16,
        )
        .unwrap()
    }

    fn headers(host: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_str(host).unwrap());
        h.insert("origin", HeaderValue::from_static("https://phone.test"));
        h.insert(
            "sec-websocket-protocol",
            HeaderValue::from_str(&format!("gipny.ntcp2.v1.{}", "a".repeat(43))).unwrap(),
        );
        h
    }

    #[test]
    fn validates_all_boundaries_before_dial() {
        let policy = policy("192.0.2.1:21334".parse().unwrap(), "phone.test");
        let mut h = headers("phone.test");
        assert!(policy.authorize(&h, Some("192.0.2.1:21334")).is_ok());
        assert!(policy.authorize(&h, None).is_err());
        let mut direct = h.clone();
        direct.insert(
            "sec-websocket-protocol",
            HeaderValue::from_str(&format!("i2phone.v1.{}", "a".repeat(43))).unwrap(),
        );
        assert!(policy.authorize(&direct, Some("192.0.2.1:21334")).is_err());
        for target in ["127.0.0.1:22", "example.com:80", "192.0.2.1:22"] {
            assert!(policy.authorize(&h, Some(target)).is_err());
        }
        for field in ["origin", "host", "sec-websocket-protocol"] {
            let mut bad = h.clone();
            bad.insert(field, HeaderValue::from_static("wrong"));
            assert!(policy.authorize(&bad, Some("192.0.2.1:21334")).is_err());
        }
        h.append("origin", HeaderValue::from_static("https://other.test"));
        assert!(policy.authorize(&h, Some("192.0.2.1:21334")).is_err());
    }

    #[tokio::test]
    async fn websocket_tcp_round_trip() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway = tcp.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let app = router(policy(gateway, &host));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let echo = tokio::spawn(async move {
            let (mut socket, _) = tcp.accept().await.unwrap();
            let mut bytes = [0; 5];
            socket.read_exact(&mut bytes).await.unwrap();
            socket.write_all(&bytes).await.unwrap();
        });
        let mut request = format!("ws://{host}/stream?target={gateway}")
            .into_client_request()
            .unwrap();
        request.headers_mut().extend(headers(&host));
        let (mut ws, _) = connect_async(request).await.unwrap();
        ws.send(ClientMessage::binary(&b"voice"[..])).await.unwrap();
        assert_eq!(ws.next().await.unwrap().unwrap().into_data(), &b"voice"[..]);
        echo.await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn blocked_websocket_sink_does_not_stall_the_opposite_direction() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway = tcp.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let app = router(policy(gateway, &host));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let (blocked_tx, blocked_rx) = tokio::sync::oneshot::channel();
        let backend = tokio::spawn(async move {
            let (socket, _) = tcp.accept().await.unwrap();
            let (mut reader, mut writer) = socket.into_split();
            // Flood the client, which never reads, until every buffer on the
            // gateway to browser path is full and the relay sink is blocked.
            let chunk = vec![0x55; 65536];
            let mut flooded = 0usize;
            while timeout(Duration::from_millis(500), writer.write_all(&chunk))
                .await
                .is_ok()
            {
                flooded += chunk.len();
                assert!(flooded < 1 << 30, "the sink never blocked");
            }
            blocked_tx.send(flooded).unwrap();
            let mut voice = [0; 5];
            timeout(Duration::from_secs(3), reader.read_exact(&mut voice))
                .await
                .expect("browser to gateway audio stalled behind the blocked sink")
                .unwrap();
            voice
        });
        let mut request = format!("ws://{host}/stream?target={gateway}")
            .into_client_request()
            .unwrap();
        request.headers_mut().extend(headers(&host));
        let (mut ws, _) = connect_async(request).await.unwrap();
        assert!(blocked_rx.await.unwrap() > 0);
        // Well inside the 10 s write timeout of the stalled direction.
        ws.send(ClientMessage::binary(&b"voice"[..])).await.unwrap();
        assert_eq!(&backend.await.unwrap(), b"voice");
        server.abort();
    }
}
