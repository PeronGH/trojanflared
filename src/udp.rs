//! UDP association: relays Trojan UDP packets between a client stream and datagram sockets.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::time::{Instant, Sleep};

use crate::trojan::{MAX_UDP_REPLY_HEADER_LEN, TargetAddr, encode_udp_header, parse_udp_packet};
use crate::upstream::lookup;

/// An association is closed after this long without a packet in either direction.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

type Lookup = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>;

/// The sockets and resolver state behind one Trojan `UDP ASSOCIATE` stream.
///
/// One socket per IP family serves every destination, so replies reach the client from
/// whichever peer sends them.
pub struct UdpAssociation {
    v4: UdpSocket,
    /// Absent on hosts without IPv6; packets to IPv6 destinations are then dropped.
    v6: Option<UdpSocket>,
    /// Resolution in flight for the domain named by the packet at the head of the stream.
    lookup: Option<Lookup>,
    /// The most recently resolved domain, so a run of packets to it resolves once.
    resolved: Option<(String, IpAddr)>,
    idle: Pin<Box<Sleep>>,
    last_active: Instant,
}

impl UdpAssociation {
    /// Binds the association's sockets.
    ///
    /// Must be called from within a Tokio runtime, which owns the sockets and idle timer.
    pub fn new() -> io::Result<Self> {
        let now = Instant::now();
        Ok(Self {
            v4: bind(Ipv4Addr::UNSPECIFIED.into())?,
            v6: bind(Ipv6Addr::UNSPECIFIED.into()).ok(),
            lookup: None,
            resolved: None,
            idle: Box::pin(tokio::time::sleep_until(now + IDLE_TIMEOUT)),
            last_active: now,
        })
    }

    /// Sends every complete packet at the front of `pending` and removes it, leaving any
    /// partial packet for more bytes to complete. Pending while a domain resolves or a
    /// socket is not yet writable.
    ///
    /// Packets that cannot be delivered are dropped, as UDP allows; only a malformed
    /// packet is an error.
    pub fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        pending: &mut Vec<u8>,
    ) -> Poll<io::Result<()>> {
        let mut sent = 0;
        let outcome = loop {
            let packet = match parse_udp_packet(&pending[sent..]) {
                Ok(Some(packet)) => packet,
                Ok(None) => break Poll::Ready(Ok(())),
                Err(error) => {
                    break Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)));
                }
            };
            let addr = match packet.target {
                TargetAddr::Ip(addr) => Some(addr),
                TargetAddr::Domain(host, port) => match self.poll_resolve(cx, host, port) {
                    Poll::Ready(addr) => addr,
                    Poll::Pending => break Poll::Pending,
                },
            };
            if let Some(addr) = addr
                && self.poll_send_to(cx, packet.payload, addr).is_pending()
            {
                break Poll::Pending;
            }
            sent += packet.encoded_len;
        };
        pending.drain(..sent);
        outcome
    }

    /// Receives one datagram into `buffer` as an encoded Trojan UDP packet, returning its
    /// length; zero means the association idled out.
    pub fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let space = buffer.len().saturating_sub(MAX_UDP_REPLY_HEADER_LEN);
        if space == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "buffer too small for a UDP packet",
            )));
        }
        for socket in std::iter::once(&self.v4).chain(&self.v6) {
            loop {
                let mut read = ReadBuf::new(&mut buffer[MAX_UDP_REPLY_HEADER_LEN..]);
                let Poll::Ready(received) = socket.poll_recv_from(cx, &mut read) else {
                    break;
                };
                let source = received?;
                let len = read.filled().len();
                if len == space {
                    // A datagram that fills the buffer was probably cut short by it.
                    tracing::debug!(%source, "oversized UDP datagram dropped");
                    continue;
                }
                let header_len = encode_udp_header(buffer, source, len as u16);
                buffer.copy_within(
                    MAX_UDP_REPLY_HEADER_LEN..MAX_UDP_REPLY_HEADER_LEN + len,
                    header_len,
                );
                self.last_active = Instant::now();
                return Poll::Ready(Ok(header_len + len));
            }
        }
        while self.idle.as_mut().poll(cx).is_ready() {
            let deadline = self.last_active + IDLE_TIMEOUT;
            if deadline <= Instant::now() {
                return Poll::Ready(Ok(0));
            }
            self.idle.as_mut().reset(deadline);
        }
        Poll::Pending
    }

    /// Resolves `host`, returning `None` when the packet should be dropped because the
    /// name does not resolve to an address this association can reach.
    fn poll_resolve(
        &mut self,
        cx: &mut Context<'_>,
        host: String,
        port: u16,
    ) -> Poll<Option<SocketAddr>> {
        if let Some((resolved, ip)) = &self.resolved
            && *resolved == host
        {
            return Poll::Ready(Some(SocketAddr::new(*ip, port)));
        }
        let lookup = self
            .lookup
            .get_or_insert_with(|| Box::pin(lookup(TargetAddr::Domain(host.clone(), port))));
        let result = ready!(lookup.as_mut().poll(cx));
        self.lookup = None;
        let has_v6 = self.v6.is_some();
        match result.map(|addrs| addrs.into_iter().find(|addr| addr.is_ipv4() || has_v6)) {
            Ok(Some(addr)) => {
                self.resolved = Some((host, addr.ip()));
                Poll::Ready(Some(addr))
            }
            Ok(None) => {
                tracing::debug!(
                    host,
                    "no usable address for UDP destination; packet dropped"
                );
                Poll::Ready(None)
            }
            Err(error) => {
                tracing::debug!(host, %error, "UDP destination lookup failed; packet dropped");
                Poll::Ready(None)
            }
        }
    }

    /// Sends one datagram, or drops it if the socket rejects it. Pending until the
    /// socket is writable, which a freshly bound socket is not until the reactor says so.
    fn poll_send_to(&mut self, cx: &mut Context<'_>, payload: &[u8], addr: SocketAddr) -> Poll<()> {
        let socket = if addr.is_ipv4() {
            Some(&self.v4)
        } else {
            self.v6.as_ref()
        };
        let Some(socket) = socket else {
            tracing::debug!(%addr, "no IPv6 socket; UDP packet dropped");
            return Poll::Ready(());
        };
        match ready!(socket.poll_send_to(cx, payload, addr)) {
            Ok(_) => self.last_active = Instant::now(),
            Err(error) => tracing::debug!(%addr, %error, "UDP send failed; packet dropped"),
        }
        Poll::Ready(())
    }
}

fn bind(ip: IpAddr) -> io::Result<UdpSocket> {
    let socket = std::net::UdpSocket::bind(SocketAddr::new(ip, 0))?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn idles_out_only_after_a_full_quiet_period() {
        let mut association = UdpAssociation::new().unwrap();
        let mut buffer = [0u8; 256];
        let started = Instant::now();

        // A packet sent halfway through the first period restarts the clock.
        tokio::time::sleep(IDLE_TIMEOUT / 2).await;
        let mut pending = b"\x01\x7f\x00\x00\x01\x00\x09\x00\x01\r\nx".to_vec();
        poll_fn(|cx| association.poll_send(cx, &mut pending))
            .await
            .unwrap();
        assert!(pending.is_empty());

        let received = poll_fn(|cx| association.poll_recv(cx, &mut buffer)).await;
        assert_eq!(received.unwrap(), 0);
        assert_eq!(started.elapsed(), IDLE_TIMEOUT / 2 + IDLE_TIMEOUT);
    }
}
