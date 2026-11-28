//! The target side of a session: where targets are resolved, dialed, and relayed to.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead as _, AsyncWrite as _, ReadBuf};
use tokio::net::TcpStream;

use crate::trojan::{MAX_UDP_PACKET_LEN, TargetAddr};
use crate::udp::UdpAssociation;

/// Budget for resolving a target and trying every address it resolves to.
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Unmasked client bytes buffered for a TCP target before the edge is backpressured.
const MAX_TCP_PENDING: usize = 16 * 1024;

/// Resolves `target` to candidate addresses, in the order the system resolver returns them.
async fn resolve(target: &TargetAddr) -> io::Result<Vec<SocketAddr>> {
    match target {
        TargetAddr::Ip(addr) => Ok(vec![*addr]),
        TargetAddr::Domain(host, port) => Ok(tokio::net::lookup_host((host.as_str(), *port))
            .await?
            .collect()),
    }
}

/// Resolves `target` like [`Upstream::connect`] does, giving up after the dial timeout.
pub async fn lookup(target: TargetAddr) -> io::Result<Vec<SocketAddr>> {
    match tokio::time::timeout(DIAL_TIMEOUT, resolve(&target)).await {
        Ok(resolved) => resolved,
        Err(elapsed) => Err(elapsed.into()),
    }
}

/// The transport a session relays client payload to.
pub enum Upstream {
    /// A TCP connection to a `CONNECT` target.
    Tcp(TcpStream),
    /// Datagram sockets serving a `UDP ASSOCIATE` stream.
    Udp(Box<UdpAssociation>),
}

impl Upstream {
    /// Resolves `target` and connects to the first address that accepts, trying them one
    /// at a time in resolver order within a single overall timeout.
    pub async fn connect(target: TargetAddr) -> io::Result<Self> {
        let dial = async {
            let mut last_error = None;
            for addr in resolve(&target).await? {
                match TcpStream::connect(addr).await {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last_error = Some(error),
                }
            }
            Err(last_error.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "resolved to no addresses")
            }))
        };
        let dialed = match tokio::time::timeout(DIAL_TIMEOUT, dial).await {
            Ok(dialed) => dialed,
            Err(elapsed) => Err(elapsed.into()),
        };
        let stream = dialed.map_err(|error| {
            io::Error::new(error.kind(), format!("failed to dial {target}: {error}"))
        })?;
        if let Err(error) = stream.set_nodelay(true) {
            tracing::debug!(%error, "failed to enable TCP_NODELAY");
        }
        Ok(Self::Tcp(stream))
    }

    /// Opens a UDP association, which relays packets to whatever destinations they name.
    pub fn associate() -> io::Result<Self> {
        Ok(Self::Udp(Box::new(UdpAssociation::new()?)))
    }

    /// How many client bytes may wait in the pending buffer. A UDP association must be
    /// able to hold one whole packet, since it only sends complete ones.
    pub fn pending_limit(&self) -> usize {
        match self {
            Self::Tcp(_) => MAX_TCP_PENDING,
            Self::Udp(_) => MAX_UDP_PACKET_LEN,
        }
    }

    /// Sends client bytes from `pending[*pos..]`, removing what was sent. TCP empties
    /// the buffer; UDP sends complete packets and keeps a trailing partial one.
    pub fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        pending: &mut Vec<u8>,
        pos: &mut usize,
    ) -> Poll<io::Result<()>> {
        let stream = match self {
            Self::Tcp(stream) => stream,
            Self::Udp(association) => return association.poll_send(cx, pending),
        };
        while *pos < pending.len() {
            match ready!(Pin::new(&mut *stream).poll_write(cx, &pending[*pos..]))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                n => *pos += n,
            }
        }
        pending.clear();
        *pos = 0;
        Poll::Ready(Ok(()))
    }

    /// Receives target bytes into `buffer`; zero means the target has finished sending.
    pub fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let stream = match self {
            Self::Tcp(stream) => stream,
            Self::Udp(association) => return association.poll_recv(cx, buffer),
        };
        let mut read = ReadBuf::new(buffer);
        ready!(Pin::new(stream).poll_read(cx, &mut read))?;
        Poll::Ready(Ok(read.filled().len()))
    }

    /// Tells the target that the client will send nothing more.
    pub fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Udp(_) => Poll::Ready(Ok(())),
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn connects_to_a_domain_target_through_the_resolver() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let target = TargetAddr::Domain("localhost".to_string(), port);
        let (connected, accepted) = tokio::join!(Upstream::connect(target), listener.accept());

        let Ok(Upstream::Tcp(stream)) = connected else {
            panic!("expected a TCP upstream");
        };
        assert_eq!(stream.peer_addr().unwrap(), listener.local_addr().unwrap());
        accepted.unwrap();
    }
}
