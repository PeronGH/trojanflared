//! Poll-driven Trojan-over-WebSocket session relaying straight to its upstream target.
//!
//! The edge pump writes raw client WebSocket bytes into the session and reads raw server
//! WebSocket bytes out of it, so frames are decoded and encoded in place without an
//! intermediate pipe, task, or per-read allocation.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use tokio::time::{Instant, Sleep};

use crate::frame::{
    FIN, FrameDecoder, MAX_CONTROL_PAYLOAD, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG, invalid,
    push_unmasked,
};
use crate::trojan::{Command, HASH_LEN, MAX_HEADER_LEN, ParseStatus, parse_request};
use crate::upstream::Upstream;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Queued Pong bytes beyond which further Pings go unanswered.
const MAX_CONTROL_BACKLOG: usize = 1024;
/// Space reserved in front of relayed data for a 16-bit-length frame header.
const DATA_HEADER_LEN: usize = 4;

type DialFuture = Pin<Box<dyn Future<Output = io::Result<Upstream>> + Send>>;

enum Phase {
    /// Accumulating the Trojan request header.
    Handshake(Vec<u8>),
    Dialing(DialFuture),
    Relay(Upstream),
    /// The client is gone; buffered bytes are flushed to the target before closing.
    Finishing(Upstream),
    Closed,
}

/// One Trojan-over-WebSocket connection, exposed to the tunnel as a raw byte stream.
///
/// Writes carry client WebSocket bytes: the session authenticates the Trojan header,
/// dials the `CONNECT` target or opens a UDP association, and forwards unmasked payload. Reads yield server WebSocket
/// bytes framing whatever the target sends back.
pub struct TrojanSession {
    password_hash: [u8; HASH_LEN],
    phase: Phase,
    /// Handshake deadline, re-armed as the drain deadline once the client is gone.
    deadline: Pin<Box<Sleep>>,
    frame: FrameDecoder,
    pending: Vec<u8>,
    pending_pos: usize,
    /// Encoded control frames (Pong, Close) awaiting the next read.
    outbound: Vec<u8>,
    outbound_pos: usize,
    target_eof: bool,
    close_queued: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl TrojanSession {
    /// Creates a session awaiting a Trojan header authenticated by `password_hash`.
    ///
    /// Must be called from within a Tokio runtime, which owns the session's timers.
    pub fn new(password_hash: [u8; HASH_LEN]) -> Self {
        Self {
            password_hash,
            phase: Phase::Handshake(Vec::new()),
            deadline: Box::pin(tokio::time::sleep(HANDSHAKE_TIMEOUT)),
            frame: FrameDecoder::default(),
            pending: Vec::new(),
            pending_pos: 0,
            outbound: Vec::new(),
            outbound_pos: 0,
            target_eof: false,
            close_queued: false,
            read_waker: None,
            write_waker: None,
        }
    }

    /// Wakes both halves: a transition made while polling one may unblock the other.
    fn wake(&mut self) {
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.write_waker.take() {
            waker.wake();
        }
    }

    fn queue_close(&mut self) {
        if !self.close_queued {
            self.close_queued = true;
            self.outbound.extend_from_slice(&[FIN | OP_CLOSE, 0]);
        }
    }

    fn fail(&mut self, error: &io::Error) {
        tracing::debug!(%error, "trojan websocket session ended");
        self.phase = Phase::Closed;
        self.queue_close();
        self.wake();
    }

    /// Stops relaying because the client closed, keeping the target only long enough to
    /// flush what the client already sent.
    fn finish(&mut self) {
        self.phase = match std::mem::replace(&mut self.phase, Phase::Closed) {
            Phase::Relay(upstream) => {
                self.deadline.as_mut().reset(Instant::now() + DRAIN_TIMEOUT);
                Phase::Finishing(upstream)
            }
            Phase::Finishing(upstream) => Phase::Finishing(upstream),
            _ => Phase::Closed,
        };
        self.queue_close();
        self.wake();
    }

    fn poll_dial(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Phase::Dialing(dial) = &mut self.phase else {
            return Poll::Ready(());
        };
        match ready!(dial.as_mut().poll(cx)) {
            Ok(upstream) => {
                self.phase = Phase::Relay(upstream);
                self.wake();
            }
            Err(error) => self.fail(&error),
        }
        Poll::Ready(())
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Phase::Relay(upstream) = &mut self.phase else {
            return Poll::Ready(Ok(()));
        };
        let result = ready!(upstream.poll_send(cx, &mut self.pending, &mut self.pending_pos));
        if let Err(error) = &result {
            self.fail(error);
        }
        Poll::Ready(result)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Phase::Finishing(upstream) = &mut self.phase else {
            return Poll::Ready(());
        };
        let flushed = match upstream.poll_send(cx, &mut self.pending, &mut self.pending_pos) {
            Poll::Ready(Ok(())) => upstream.poll_shutdown(cx),
            other => other,
        };
        match flushed {
            Poll::Pending if self.deadline.as_mut().poll(cx).is_pending() => return Poll::Pending,
            Poll::Ready(Err(error)) => tracing::debug!(%error, "target half-close error"),
            _ => {}
        }
        self.phase = Phase::Closed;
        self.wake();
        Poll::Ready(())
    }

    /// Reads target bytes into `buffer` behind a WebSocket header, returning the frame
    /// length. Zero means nothing was framed in place: the target reached EOF or the frame
    /// was queued in `outbound`.
    fn poll_target(&mut self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        let Phase::Relay(upstream) = &mut self.phase else {
            return Poll::Ready(Ok(0));
        };
        if buffer.len() <= DATA_HEADER_LEN {
            let mut small = [0u8; MAX_CONTROL_PAYLOAD];
            let n = ready!(upstream.poll_recv(cx, &mut small))?;
            let data = &small[..n];
            if data.is_empty() {
                self.target_eof = true;
                self.queue_close();
            } else {
                self.outbound
                    .extend_from_slice(&[FIN | OP_BINARY, data.len() as u8]);
                self.outbound.extend_from_slice(data);
            }
            return Poll::Ready(Ok(0));
        }

        let limit = buffer.len().min(DATA_HEADER_LEN + usize::from(u16::MAX));
        let n = ready!(upstream.poll_recv(cx, &mut buffer[DATA_HEADER_LEN..limit]))?;
        if n == 0 {
            self.target_eof = true;
            self.queue_close();
            return Poll::Ready(Ok(0));
        }
        buffer[0] = FIN | OP_BINARY;
        if n <= MAX_CONTROL_PAYLOAD {
            // Lengths up to 125 must use the 2-byte header, so close the 2-byte gap.
            buffer.copy_within(DATA_HEADER_LEN..DATA_HEADER_LEN + n, 2);
            buffer[1] = n as u8;
            Poll::Ready(Ok(n + 2))
        } else {
            buffer[1] = 126;
            buffer[2..DATA_HEADER_LEN].copy_from_slice(&(n as u16).to_be_bytes());
            Poll::Ready(Ok(n + DATA_HEADER_LEN))
        }
    }

    /// Decodes client frames from `input`, returning how many bytes were consumed.
    fn decode(&mut self, input: &[u8]) -> io::Result<usize> {
        let mut consumed = 0;
        while consumed < input.len() && matches!(self.phase, Phase::Handshake(_) | Phase::Relay(_))
        {
            if self.frame.remaining == 0 {
                let (n, complete) = self.frame.read_head(&input[consumed..])?;
                consumed += n;
                if !complete {
                    break;
                }
            }
            if self.frame.remaining > 0 {
                let rest = &input[consumed..];
                let len = usize::try_from(self.frame.remaining)
                    .unwrap_or(usize::MAX)
                    .min(rest.len());
                let n = self.take_payload(&rest[..len])?;
                if n == 0 {
                    break;
                }
                consumed += n;
                self.frame.remaining -= n as u64;
                self.frame.mask.rotate_left(n % 4);
                if self.frame.remaining > 0 {
                    continue;
                }
            }
            match self.frame.opcode {
                OP_PING if self.outbound.len() - self.outbound_pos < MAX_CONTROL_BACKLOG => {
                    self.outbound
                        .extend_from_slice(&[FIN | OP_PONG, self.frame.control.len() as u8]);
                    self.outbound.extend_from_slice(&self.frame.control);
                    self.wake();
                }
                OP_CLOSE => self.finish(),
                _ => {}
            }
        }
        Ok(consumed)
    }

    /// Handles a run of payload bytes from the current frame, returning how many were
    /// accepted; fewer than offered means the target buffer is full.
    fn take_payload(&mut self, chunk: &[u8]) -> io::Result<usize> {
        match self.frame.opcode {
            OP_PING => {
                push_unmasked(&mut self.frame.control, chunk, self.frame.mask);
                return Ok(chunk.len());
            }
            OP_PONG | OP_CLOSE => return Ok(chunk.len()),
            _ => {}
        }
        match &mut self.phase {
            Phase::Handshake(header) => {
                push_unmasked(header, chunk, self.frame.mask);
                match parse_request(header, &self.password_hash) {
                    Ok(ParseStatus::Complete(request)) => {
                        tracing::debug!(
                            command = ?request.command,
                            target = %request.target,
                            initial_len = request.initial_payload.len(),
                            "trojan request accepted"
                        );
                        self.pending.extend_from_slice(&request.initial_payload);
                        self.phase = match request.command {
                            Command::Connect => {
                                Phase::Dialing(Box::pin(Upstream::connect(request.target)))
                            }
                            Command::UdpAssociate => Phase::Relay(Upstream::associate()?),
                        };
                        self.wake();
                    }
                    Ok(ParseStatus::Incomplete) if header.len() >= MAX_HEADER_LEN => {
                        return Err(invalid("Trojan header exceeds maximum length"));
                    }
                    Ok(ParseStatus::Incomplete) => {}
                    Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidData, error)),
                }
                Ok(chunk.len())
            }
            Phase::Relay(upstream) => {
                let room = upstream.pending_limit().saturating_sub(self.pending.len());
                let n = chunk.len().min(room);
                push_unmasked(&mut self.pending, &chunk[..n], self.frame.mask);
                Ok(n)
            }
            _ => Ok(0),
        }
    }
}

impl futures_io::AsyncRead for TrojanSession {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            if this.outbound_pos < this.outbound.len() {
                let queued = &this.outbound[this.outbound_pos..];
                let n = queued.len().min(buffer.len());
                buffer[..n].copy_from_slice(&queued[..n]);
                this.outbound_pos += n;
                if this.outbound_pos == this.outbound.len() {
                    this.outbound.clear();
                    this.outbound_pos = 0;
                }
                return Poll::Ready(Ok(n));
            }
            let progress = match this.phase {
                Phase::Handshake(_) => this.deadline.as_mut().poll(cx).map(|()| {
                    this.fail(&io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for Trojan header",
                    ));
                }),
                Phase::Dialing(_) => this.poll_dial(cx),
                Phase::Finishing(_) => this.poll_finish(cx),
                Phase::Relay(_) if this.target_eof => return Poll::Ready(Ok(0)),
                Phase::Relay(_) => {
                    // The write half may have left bytes queued with nobody polling it.
                    if let Poll::Ready(Err(_)) = this.poll_flush_pending(cx) {
                        // Already logged and closed by the flush; report it on the next pass.
                        continue;
                    }
                    match this.poll_target(cx, buffer) {
                        Poll::Ready(Ok(0)) => Poll::Ready(()),
                        Poll::Ready(Ok(n)) => return Poll::Ready(Ok(n)),
                        Poll::Ready(Err(error)) => {
                            this.fail(&error);
                            Poll::Ready(())
                        }
                        Poll::Pending => Poll::Pending,
                    }
                }
                Phase::Closed => return Poll::Ready(Ok(0)),
            };
            if progress.is_pending() {
                this.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }
    }
}

impl futures_io::AsyncWrite for TrojanSession {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.poll_dial(cx).is_pending() || this.poll_flush_pending(cx)?.is_pending() {
            this.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if !matches!(this.phase, Phase::Handshake(_) | Phase::Relay(_)) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let consumed = match this.decode(input) {
            Ok(consumed) => consumed,
            Err(error) => {
                this.fail(&error);
                return Poll::Ready(Err(error));
            }
        };
        // Anything the target does not take now stays queued; whichever half is polled
        // next resumes the flush.
        if let Poll::Ready(Err(error)) = this.poll_flush_pending(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let flushed = this.poll_flush_pending(cx);
        if flushed.is_pending() {
            this.write_waker = Some(cx.waker().clone());
        }
        flushed
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !matches!(this.phase, Phase::Finishing(_) | Phase::Closed) {
            this.finish();
        }
        if this.poll_finish(cx).is_pending() {
            this.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use futures_util::{SinkExt, StreamExt};
    use libcfd::Stream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::protocol::Role;

    use super::*;
    use crate::trojan::hash_password;

    /// Replica of libcfd's bidirectional pump, which drives the session in production.
    mod edge {
        use futures_util::io::{AsyncReadExt, AsyncWriteExt};
        use libcfd::Stream;
        use tokio::io::DuplexStream;
        use tokio_util::compat::TokioAsyncReadCompatExt;

        pub async fn pump(origin: Stream, edge: DuplexStream) {
            let (mut origin_read, mut origin_write) = origin.into_parts();
            let (mut edge_read, mut edge_write) = edge.compat().split();
            let (mut edge_done, mut origin_done) = (false, false);
            let mut edge_buffer = [0u8; 8192];
            let mut origin_buffer = [0u8; 8192];
            while !(edge_done && origin_done) {
                tokio::select! {
                    read = edge_read.read(&mut edge_buffer), if !edge_done => match read {
                        Ok(0) => {
                            edge_done = true;
                            let _ = origin_write.close().await;
                        }
                        Ok(n) => {
                            edge_done = origin_write.write_all(&edge_buffer[..n]).await.is_err();
                        }
                        Err(_) => edge_done = true,
                    },
                    read = origin_read.read(&mut origin_buffer), if !origin_done => match read {
                        Ok(0) => {
                            origin_done = true;
                            let _ = edge_write.close().await;
                        }
                        Ok(n) => {
                            origin_done = edge_write.write_all(&origin_buffer[..n]).await.is_err();
                        }
                        Err(_) => origin_done = true,
                    },
                }
            }
        }
    }

    const PASSWORD: &str = "test-password";

    fn serve() -> (DuplexStream, JoinHandle<()>) {
        let (edge_io, client_io) = tokio::io::duplex(32 * 1024);
        let session = TrojanSession::new(hash_password(PASSWORD));
        let server = tokio::spawn(edge::pump(Stream::from_io(session), edge_io));
        (client_io, server)
    }

    async fn connect() -> (WebSocketStream<DuplexStream>, JoinHandle<()>) {
        let (client_io, server) = serve();
        let client = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
        (client, server)
    }

    fn trojan_header(password: &str, addr: SocketAddr) -> Vec<u8> {
        let SocketAddr::V4(v4) = addr else {
            panic!("expected IPv4 loopback");
        };
        let mut header = hash_password(password).to_vec();
        header.extend_from_slice(b"\r\n\x01\x01");
        header.extend_from_slice(&v4.ip().octets());
        header.extend_from_slice(&v4.port().to_be_bytes());
        header.extend_from_slice(b"\r\n");
        header
    }

    async fn echo_target() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (mut r, mut w) = sock.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
        addr
    }

    fn masked_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let mut frame = vec![FIN | opcode];
        if payload.len() <= MAX_CONTROL_PAYLOAD {
            frame.push(0x80 | payload.len() as u8);
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
        frame
    }

    #[tokio::test]
    async fn relays_echo_with_fragmented_header_ping_large_frame_and_close() {
        let (client, server) = connect().await;
        let (mut tx, mut rx) = client.split();

        let mut header = trojan_header(PASSWORD, echo_target().await);
        header.extend_from_slice(b"hello ");
        for part in [&header[..30], &header[30..], b"trojan!"] {
            tx.send(Message::Binary(part.to_vec().into()))
                .await
                .unwrap();
        }
        let mut received = Vec::new();
        while received.len() < b"hello trojan!".len() {
            match rx.next().await.unwrap().unwrap() {
                Message::Binary(chunk) => received.extend_from_slice(&chunk),
                other => panic!("unexpected ws message: {other:?}"),
            }
        }
        assert_eq!(received, b"hello trojan!");

        tx.send(Message::Ping(b"abc".to_vec().into()))
            .await
            .unwrap();
        match rx.next().await.unwrap().unwrap() {
            Message::Pong(payload) => assert_eq!(&payload[..], b"abc"),
            other => panic!("unexpected ws message: {other:?}"),
        }

        // One 300 KiB frame: 64-bit length, mask rotation across pump chunks, backpressure.
        let large: Vec<u8> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();
        let mut echoed = Vec::new();
        let (sent, ()) = tokio::join!(tx.send(Message::Binary(large.clone().into())), async {
            while echoed.len() < large.len() {
                match rx.next().await.unwrap().unwrap() {
                    Message::Binary(chunk) => echoed.extend_from_slice(&chunk),
                    other => panic!("unexpected ws message: {other:?}"),
                }
            }
        });
        sent.unwrap();
        assert!(echoed == large);

        tx.send(Message::Close(None)).await.unwrap();
        assert!(matches!(rx.next().await, Some(Ok(Message::Close(_)))));
        drop((tx, rx));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_wrong_password_with_close() {
        let (mut client, server) = connect().await;
        let header = trojan_header("wrong-password", "127.0.0.1:80".parse().unwrap());
        client.send(Message::Binary(header.into())).await.unwrap();

        assert!(matches!(client.next().await, Some(Ok(Message::Close(_)))));
        drop(client);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn relays_target_banner_then_closes_when_target_does() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"banner").await.unwrap();
        });

        let (mut client, server) = connect().await;
        let header = trojan_header(PASSWORD, addr);
        client.send(Message::Binary(header.into())).await.unwrap();

        let mut received = Vec::new();
        loop {
            match client.next().await.unwrap().unwrap() {
                Message::Binary(chunk) => received.extend_from_slice(&chunk),
                Message::Close(_) => break,
                other => panic!("unexpected ws message: {other:?}"),
            }
        }
        assert_eq!(received, b"banner");
        drop(client);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn decodes_frames_delivered_one_byte_at_a_time() {
        let (mut client, server) = serve();
        let payload: Vec<u8> = (0..200).map(|i| i as u8).collect();
        let mut wire = masked_frame(OP_BINARY, &trojan_header(PASSWORD, echo_target().await));
        wire.extend(masked_frame(OP_BINARY, &payload));
        for byte in wire {
            client.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }

        let mut echoed = Vec::new();
        while echoed.len() < payload.len() {
            let mut head = [0u8; 2];
            client.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], FIN | OP_BINARY);
            let len = match head[1] {
                126 => usize::from(client.read_u16().await.unwrap()),
                len => usize::from(len),
            };
            let start = echoed.len();
            echoed.resize(start + len, 0);
            client.read_exact(&mut echoed[start..]).await.unwrap();
        }
        assert_eq!(echoed, payload);
        drop(client);
        server.await.unwrap();
    }

    fn udp_packet(addr: &[u8], port: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = addr.to_vec();
        packet.extend_from_slice(&port.to_be_bytes());
        packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        packet.extend_from_slice(b"\r\n");
        packet.extend_from_slice(payload);
        packet
    }

    #[tokio::test]
    async fn relays_udp_packets_to_ip_and_domain_targets() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            loop {
                let (n, peer) = echo.recv_from(&mut buffer).await.unwrap();
                echo.send_to(&buffer[..n], peer).await.unwrap();
            }
        });

        let (mut client, server) = connect().await;
        let mut stream = hash_password(PASSWORD).to_vec();
        stream.extend_from_slice(b"\r\n\x03\x01\0\0\0\0\0\0\r\n");
        // The first frame ends inside the first packet; the second carries the rest of
        // it and a whole packet addressed by name.
        let split = stream.len() + 9;
        stream.extend(udp_packet(b"\x01\x7f\0\0\x01", port, b"by address"));
        stream.extend(udp_packet(b"\x03\x09127.0.0.1", port, b"by name"));
        for part in [&stream[..split], &stream[split..]] {
            client
                .send(Message::Binary(part.to_vec().into()))
                .await
                .unwrap();
        }

        let mut replies = Vec::new();
        while replies.len() < 2 {
            match client.next().await.unwrap().unwrap() {
                Message::Binary(packet) => replies.push(packet.to_vec()),
                other => panic!("unexpected ws message: {other:?}"),
            }
        }
        // Each reply is one packet naming the echo server as its source; UDP does not
        // promise their order.
        let mut expected = [
            udp_packet(b"\x01\x7f\0\0\x01", port, b"by address"),
            udp_packet(b"\x01\x7f\0\0\x01", port, b"by name"),
        ];
        replies.sort();
        expected.sort();
        assert_eq!(replies, expected);

        client.send(Message::Close(None)).await.unwrap();
        assert!(matches!(client.next().await, Some(Ok(Message::Close(_)))));
        drop(client);
        server.await.unwrap();
    }
}
