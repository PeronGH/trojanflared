//! In-process `libcfd` origins for the tunnel.

use libcfd::{
    Body, HttpOrigin, HttpResponder, Request, Response, Stream, StreamOrigin, WebSocketConnection,
    WebSocketResponder, websocket_accept,
};

use crate::session::TrojanSession;
use crate::trojan::HASH_LEN;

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

/// WebSocket origin that completes the 101 handshake in-process and hands the upgraded
/// stream to a [`TrojanSession`].
#[derive(Clone)]
pub struct TrojanWsOrigin {
    password_hash: [u8; HASH_LEN],
}

impl TrojanWsOrigin {
    /// Creates a new Trojan WebSocket origin handler.
    pub fn new(password_hash: [u8; HASH_LEN]) -> Self {
        Self { password_hash }
    }
}

impl StreamOrigin<WebSocketResponder> for TrojanWsOrigin {
    fn connect(&self, request: Request, respond: WebSocketResponder) {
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

        respond.upgrade(WebSocketConnection {
            response: Response::new(
                http::StatusCode::SWITCHING_PROTOCOLS,
                headers,
                Body::empty(),
            ),
            origin: Stream::from_io(TrojanSession::new(self.password_hash)),
        });
    }
}
