//! In-process `libcfd` origins and Trojan-over-WebSocket TCP relay.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::{Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use libcfd::{
    Body, HttpOrigin, HttpResponder, Request, Response, Stream, StreamOrigin, WebSocketConnection,
    WebSocketResponder, websocket_accept,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_util::compat::TokioAsyncReadCompatExt;

use crate::trojan::{
    HASH_LEN, MAX_HEADER_LEN, ParseStatus, TargetAddr, TrojanRequest, parse_request,
};

const DUPLEX_BUF_SIZE: usize = 32 * 1024;
const WS_IO_BUF_SIZE: usize = 16 * 1024;
const WS_MAX_WRITE_BUF_SIZE: usize = 64 * 1024;
const WS_MAX_MESSAGE_SIZE: usize = 2 * 1024 * 1024;
const WS_MAX_FRAME_SIZE: usize = 1024 * 1024;
const TCP_READ_BUF_SIZE: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Minimal HTTP origin for non-WebSocket requests reaching the tunnel.
#[derive(Clone, Default)]
pub struct FallbackHttpOrigin;

impl HttpOrigin for FallbackHttpOrigin {
    fn handle(&self, _request: Request, respond: HttpResponder) {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/plain"),
        );
        respond.send(Response::new(
            http::StatusCode::NOT_FOUND,
            headers,
            Body::from_bytes(b"404 page not found\n".to_vec()),
        ));
    }
}

/// WebSocket origin that verifies the path, completes the 101 handshake in-process,
/// authenticates Trojan `CONNECT` frames, and relays directly to the target TCP endpoint.
#[derive(Clone)]
pub struct TrojanWsOrigin {
    ws_path: Arc<str>,
    password_hash: [u8; HASH_LEN],
}

impl TrojanWsOrigin {
    /// Creates a new Trojan WebSocket origin handler.
    pub fn new(ws_path: String, password_hash: [u8; HASH_LEN]) -> Self {
        Self {
            ws_path: Arc::from(ws_path),
            password_hash,
        }
    }
}

impl StreamOrigin<WebSocketResponder> for TrojanWsOrigin {
    fn connect(&self, request: Request, respond: WebSocketResponder) {
        let path = request.uri.path();
        if path != self.ws_path.as_ref() {
            tracing::debug!(path, expected = %self.ws_path, "rejecting websocket request on unexpected path");
            respond.fail("not found");
            return;
        }

        let Some(key) = request
            .headers
            .get("sec-websocket-key")
            .and_then(|v| v.to_str().ok())
            .filter(|k| !k.is_empty())
        else {
            tracing::debug!("rejecting websocket request without sec-websocket-key");
            respond.fail("missing sec-websocket-key");
            return;
        };

        let accept = websocket_accept(key);
        let Ok(accept_header) = http::HeaderValue::from_str(&accept) else {
            respond.fail("invalid sec-websocket-accept");
            return;
        };

        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("Upgrade"),
        );
        headers.insert(
            http::header::UPGRADE,
            http::HeaderValue::from_static("websocket"),
        );
        headers.insert("sec-websocket-accept", accept_header);

        let (server_end, edge_end) = tokio::io::duplex(DUPLEX_BUF_SIZE);
        let password_hash = self.password_hash;
        tokio::spawn(async move {
            if let Err(err) = handle_websocket_session(server_end, password_hash).await {
                tracing::debug!(error = %err, "trojan websocket session ended");
            }
        });

        respond.upgrade(WebSocketConnection {
            response: Response::new(
                http::StatusCode::SWITCHING_PROTOCOLS,
                headers,
                Body::empty(),
            ),
            origin: Stream::from_io(edge_end.compat()),
        });
    }
}

fn ws_config() -> WebSocketConfig {
    let mut config = WebSocketConfig::default();
    config.read_buffer_size = WS_IO_BUF_SIZE;
    config.write_buffer_size = WS_IO_BUF_SIZE;
    config.max_write_buffer_size = WS_MAX_WRITE_BUF_SIZE;
    config.max_message_size = Some(WS_MAX_MESSAGE_SIZE);
    config.max_frame_size = Some(WS_MAX_FRAME_SIZE);
    config
}

/// Runs a single Trojan-over-WebSocket server session over an already-upgraded byte stream.
pub async fn handle_websocket_session<S>(io: S, password_hash: [u8; HASH_LEN]) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut ws = WebSocketStream::from_raw_socket(io, Role::Server, Some(ws_config())).await;

    let req = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        read_trojan_request(&mut ws, &password_hash),
    )
    .await
    .context("timed out waiting for Trojan header")??;

    tracing::debug!(target = %req.target, initial_len = req.initial_payload.len(), "dialing target");
    let mut tcp = tokio::time::timeout(DIAL_TIMEOUT, dial_target(&req.target))
        .await
        .with_context(|| format!("timed out dialing {}", req.target))?
        .with_context(|| format!("failed to dial {}", req.target))?;

    if let Err(err) = tcp.set_nodelay(true) {
        tracing::debug!(error = %err, "failed to enable TCP_NODELAY");
    }

    if !req.initial_payload.is_empty() {
        tcp.write_all(&req.initial_payload)
            .await
            .context("failed to write initial Trojan payload to target")?;
    }

    relay_ws_tcp(ws, tcp).await
}

async fn read_trojan_request<S>(
    ws: &mut WebSocketStream<S>,
    password_hash: &[u8; HASH_LEN],
) -> Result<TrojanRequest>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut header_buf = BytesMut::new();
    while let Some(item) = ws.next().await {
        let msg = item.context("websocket read error during Trojan handshake")?;
        match msg {
            Message::Binary(chunk) => {
                if header_buf.is_empty() {
                    match parse_request(&chunk, password_hash) {
                        Ok(ParseStatus::Complete(req)) => return Ok(req),
                        Ok(ParseStatus::Incomplete) => {
                            if chunk.len() > MAX_HEADER_LEN {
                                close_ws_quietly(ws).await;
                                bail!("Trojan header exceeds maximum length");
                            }
                            header_buf.extend_from_slice(&chunk);
                        }
                        Err(err) => {
                            close_ws_quietly(ws).await;
                            return Err(err.into());
                        }
                    }
                } else {
                    header_buf.extend_from_slice(&chunk);
                    match parse_request(&header_buf, password_hash) {
                        Ok(ParseStatus::Complete(req)) => return Ok(req),
                        Ok(ParseStatus::Incomplete) => {
                            if header_buf.len() >= MAX_HEADER_LEN {
                                close_ws_quietly(ws).await;
                                bail!("Trojan header exceeds maximum length");
                            }
                        }
                        Err(err) => {
                            close_ws_quietly(ws).await;
                            return Err(err.into());
                        }
                    }
                }
            }
            Message::Ping(_) | Message::Pong(_) => {
                // tungstenite automatically queues a Pong for incoming Ping frames.
            }
            Message::Close(_) => bail!("client closed websocket before Trojan header"),
            Message::Text(_) => {
                close_ws_quietly(ws).await;
                bail!("unexpected text websocket frame during Trojan handshake");
            }
            Message::Frame(_) => {}
        }
    }
    bail!("websocket ended before complete Trojan header")
}

async fn close_ws_quietly<S>(ws: &mut WebSocketStream<S>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Err(err) = ws.close(None).await {
        tracing::debug!(error = %err, "websocket close error");
    }
}

async fn dial_target(target: &TargetAddr) -> std::io::Result<TcpStream> {
    match target {
        TargetAddr::Ip(addr) => TcpStream::connect(addr).await,
        TargetAddr::Domain(host, port) => TcpStream::connect((host.as_str(), *port)).await,
    }
}

async fn relay_ws_tcp<S>(ws: WebSocketStream<S>, tcp: TcpStream) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ws_sink, mut ws_stream) = ws.split();
    let (mut tcp_read, mut tcp_write) = tcp.into_split();

    let ws_to_tcp = async {
        while let Some(item) = ws_stream.next().await {
            let msg = item.context("websocket read error")?;
            match msg {
                Message::Binary(data) => {
                    if !data.is_empty() {
                        tcp_write
                            .write_all(&data)
                            .await
                            .context("target TCP write error")?;
                    }
                }
                Message::Close(_) => break,
                Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
                Message::Text(_) => bail!("unexpected text frame on Trojan binary stream"),
            }
        }
        if let Err(err) = tcp_write.shutdown().await {
            tracing::debug!(error = %err, "target TCP half-close error");
        }
        Ok::<(), anyhow::Error>(())
    };

    let tcp_to_ws = async {
        let mut buf = vec![0u8; TCP_READ_BUF_SIZE];
        loop {
            let n = tcp_read
                .read(&mut buf)
                .await
                .context("target TCP read error")?;
            if n == 0 {
                break;
            }
            ws_sink
                .send(Message::Binary(Bytes::copy_from_slice(&buf[..n])))
                .await
                .context("websocket write error")?;
        }
        if let Err(err) = ws_sink.close().await {
            tracing::debug!(error = %err, "websocket sink close error");
        }
        Ok::<(), anyhow::Error>(())
    };

    tokio::pin!(ws_to_tcp);
    tokio::pin!(tcp_to_ws);

    tokio::select! {
        res = &mut ws_to_tcp => {
            res?;
            // Clean client half-close: allow target to finish flushing its response.
            match tokio::time::timeout(DRAIN_TIMEOUT, &mut tcp_to_ws).await {
                Ok(other) => other,
                Err(_) => Ok(()),
            }
        }
        res = &mut tcp_to_ws => {
            res?;
            // Target closed first and WS Close was sent: briefly drain client's close ack.
            match tokio::time::timeout(DRAIN_TIMEOUT, &mut ws_to_tcp).await {
                Ok(other) => other,
                Err(_) => Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trojan::hash_password;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn end_to_end_trojan_ws_tcp_echo_and_fragmented_header() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (mut r, mut w) = sock.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });

        let password = "test-password";
        let hash = hash_password(password);
        let (server_io, client_io) = tokio::io::duplex(32 * 1024);

        let server_task = tokio::spawn(handle_websocket_session(server_io, hash));
        let mut client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;

        let mut header = Vec::new();
        header.extend_from_slice(&hash);
        header.extend_from_slice(b"\r\n");
        header.push(0x01); // CONNECT
        header.push(0x01); // IPv4
        let std::net::SocketAddr::V4(v4) = addr else {
            panic!("expected IPv4 loopback");
        };
        header.extend_from_slice(&v4.ip().octets());
        header.extend_from_slice(&v4.port().to_be_bytes());
        header.extend_from_slice(b"\r\n");
        header.extend_from_slice(b"hello ");

        // Deliberately split header across two WS binary frames.
        client_ws
            .send(Message::Binary(Bytes::copy_from_slice(&header[..30])))
            .await
            .unwrap();
        client_ws
            .send(Message::Binary(Bytes::copy_from_slice(&header[30..])))
            .await
            .unwrap();
        client_ws
            .send(Message::Binary(Bytes::from_static(b"trojan!")))
            .await
            .unwrap();

        let mut received = Vec::new();
        while received.len() < b"hello trojan!".len() {
            match client_ws.next().await.unwrap().unwrap() {
                Message::Binary(chunk) => received.extend_from_slice(&chunk),
                other => panic!("unexpected ws message: {other:?}"),
            }
        }
        assert_eq!(received, b"hello trojan!");

        client_ws.close(None).await.unwrap();
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn rejects_wrong_password_on_websocket() {
        let (server_io, client_io) = tokio::io::duplex(8 * 1024);
        let server_task = tokio::spawn(handle_websocket_session(
            server_io,
            hash_password("right-password"),
        ));

        let mut client_ws = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        let mut bad = Vec::new();
        bad.extend_from_slice(&hash_password("wrong-password"));
        bad.extend_from_slice(b"\r\n\x01\x01\x7f\x00\x00\x01\x00\x50\r\n");
        client_ws
            .send(Message::Binary(Bytes::from(bad)))
            .await
            .unwrap();

        let err = server_task.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("invalid Trojan password"));
    }
}
