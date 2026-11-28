//! Trojan protocol authentication, request header parsing, and UDP packet framing.
//!
//! Wire format per the official Trojan specification:
//! `hex(SHA224(password)) [56] | CRLF [2] | CMD [1] | ATYP [1] | DST.ADDR | DST.PORT [2] | CRLF [2] | Payload`
//!
//! After a `UDP ASSOCIATE` request the payload is a sequence of packets, in both
//! directions: `ATYP [1] | ADDR | PORT [2] | Length [2] | CRLF [2] | Payload`.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use bytes::Bytes;
use sha2::{Digest, Sha224};

/// Length of a lowercase hex-encoded SHA-224 digest in ASCII bytes.
pub const HASH_LEN: usize = 56;

/// Maximum possible Trojan request header length:
/// `56 (hash) + 2 (CRLF) + 1 (CMD) + 1 (ATYP) + 1 (domain len) + 255 (domain) + 2 (port) + 2 (CRLF)`.
pub const MAX_HEADER_LEN: usize = 320;

const CRLF: [u8; 2] = *b"\r\n";
/// Longest encoded UDP packet: a domain address, the length, CRLF, and a full payload.
pub const MAX_UDP_PACKET_LEN: usize = 1 + 1 + 255 + 2 + 2 + 2 + u16::MAX as usize;

/// Longest UDP packet header [`encode_udp_header`] writes: the IPv6 form.
pub const MAX_UDP_REPLY_HEADER_LEN: usize = 1 + 16 + 2 + 2 + 2;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// What a Trojan request asks the server to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Open a TCP connection to the request's target.
    Connect,
    /// Relay UDP packets, each carrying its own destination.
    UdpAssociate,
}

/// Target endpoint named by a Trojan request or UDP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    /// Direct IPv4 or IPv6 socket address.
    Ip(SocketAddr),
    /// Domain name and port.
    Domain(String, u16),
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(addr) => write!(f, "{addr}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

/// Parsed Trojan request and any trailing application payload bundled in the initial
/// packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrojanRequest {
    /// The requested operation.
    pub command: Command,
    /// Destination address to dial; unused for `UDP ASSOCIATE`, where each packet
    /// names its own.
    pub target: TargetAddr,
    /// Application bytes immediately following the second CRLF, if any.
    pub initial_payload: Bytes,
}

/// Outcome of attempting to parse a Trojan header from buffered bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseStatus {
    /// More bytes are required before the full header can be decoded.
    Incomplete,
    /// A valid, authenticated Trojan request was parsed.
    Complete(TrojanRequest),
}

/// Errors returned when validating a Trojan request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrojanError {
    /// The 56-byte password digest did not match.
    InvalidPassword,
    /// A required `\r\n` delimiter was missing or corrupted.
    InvalidCrlf,
    /// Command byte was neither `0x01` (TCP CONNECT) nor `0x03` (UDP ASSOCIATE).
    UnsupportedCommand(u8),
    /// Address type byte was not IPv4 (`0x01`), Domain (`0x03`), or IPv6 (`0x04`).
    InvalidAddressType(u8),
    /// Domain length was zero or bytes were not valid UTF-8.
    InvalidDomain,
}

impl fmt::Display for TrojanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPassword => f.write_str("invalid Trojan password hash"),
            Self::InvalidCrlf => f.write_str("invalid Trojan CRLF delimiter"),
            Self::UnsupportedCommand(cmd) => write!(f, "unsupported Trojan command: 0x{cmd:02x}"),
            Self::InvalidAddressType(atyp) => {
                write!(f, "invalid Trojan address type: 0x{atyp:02x}")
            }
            Self::InvalidDomain => f.write_str("invalid Trojan domain name"),
        }
    }
}

impl std::error::Error for TrojanError {}

/// Computes the 56-byte lowercase ASCII hex SHA-224 digest of `password`.
pub fn hash_password(password: &str) -> [u8; HASH_LEN] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha224::digest(password.as_bytes());
    let mut out = [0u8; HASH_LEN];
    for (i, &byte) in digest.iter().enumerate() {
        out[i * 2] = HEX[(byte >> 4) as usize];
        out[i * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    out
}

/// Parses and authenticates a Trojan request from `buf`.
pub fn parse_request(
    buf: &[u8],
    expected_hash: &[u8; HASH_LEN],
) -> Result<ParseStatus, TrojanError> {
    if buf.len() < HASH_LEN + 2 {
        return Ok(ParseStatus::Incomplete);
    }

    if !ct_eq_hash(&buf[..HASH_LEN], expected_hash) {
        return Err(TrojanError::InvalidPassword);
    }
    if buf[HASH_LEN..HASH_LEN + 2] != CRLF {
        return Err(TrojanError::InvalidCrlf);
    }

    // Need at least CMD (1) + ATYP (1) after the first CRLF.
    let mut cursor = HASH_LEN + 2;
    if buf.len() < cursor + 2 {
        return Ok(ParseStatus::Incomplete);
    }

    let command = match buf[cursor] {
        CMD_CONNECT => Command::Connect,
        CMD_UDP_ASSOCIATE => Command::UdpAssociate,
        other => return Err(TrojanError::UnsupportedCommand(other)),
    };
    cursor += 1;

    let Some((target, addr_len)) = parse_addr(&buf[cursor..])? else {
        return Ok(ParseStatus::Incomplete);
    };
    cursor += addr_len;
    if buf.len() < cursor + 2 {
        return Ok(ParseStatus::Incomplete);
    }

    if buf[cursor..cursor + 2] != CRLF {
        return Err(TrojanError::InvalidCrlf);
    }
    cursor += 2;

    let initial_payload = Bytes::copy_from_slice(&buf[cursor..]);
    Ok(ParseStatus::Complete(TrojanRequest {
        command,
        target,
        initial_payload,
    }))
}

/// Parses a Trojan `ATYP | DST.ADDR | DST.PORT` address from the start of `buf`.
///
/// Returns the address and its encoded length, or `None` when `buf` ends before the
/// address does.
fn parse_addr(buf: &[u8]) -> Result<Option<(TargetAddr, usize)>, TrojanError> {
    let Some((&atyp, rest)) = buf.split_first() else {
        return Ok(None);
    };
    let (host_len, prefix_len) = match atyp {
        ATYP_IPV4 => (4, 1),
        ATYP_IPV6 => (16, 1),
        ATYP_DOMAIN => match rest.first() {
            Some(0) => return Err(TrojanError::InvalidDomain),
            Some(&len) => (usize::from(len), 2),
            None => return Ok(None),
        },
        other => return Err(TrojanError::InvalidAddressType(other)),
    };
    let Some(body) = buf.get(prefix_len..prefix_len + host_len + 2) else {
        return Ok(None);
    };
    let (host, port) = body.split_at(host_len);
    let port = u16::from_be_bytes([port[0], port[1]]);
    let target = match atyp {
        ATYP_IPV4 => {
            let ip = Ipv4Addr::new(host[0], host[1], host[2], host[3]);
            TargetAddr::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(host);
            TargetAddr::Ip(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port,
                0,
                0,
            )))
        }
        _ => {
            let domain = std::str::from_utf8(host).map_err(|_| TrojanError::InvalidDomain)?;
            TargetAddr::Domain(domain.to_string(), port)
        }
    };
    Ok(Some((target, prefix_len + host_len + 2)))
}

/// One datagram decoded from a Trojan UDP stream.
#[derive(Debug, PartialEq, Eq)]
pub struct UdpPacket<'a> {
    /// Where the client wants the datagram sent.
    pub target: TargetAddr,
    /// The datagram's contents.
    pub payload: &'a [u8],
    /// Bytes the whole packet occupies in the stream.
    pub encoded_len: usize,
}

/// Parses one UDP packet from the start of `buf`, or returns `None` when `buf` ends
/// before the packet does.
pub fn parse_udp_packet(buf: &[u8]) -> Result<Option<UdpPacket<'_>>, TrojanError> {
    let Some((target, addr_len)) = parse_addr(buf)? else {
        return Ok(None);
    };
    let Some(trailer) = buf.get(addr_len..addr_len + 4) else {
        return Ok(None);
    };
    if trailer[2..] != CRLF {
        return Err(TrojanError::InvalidCrlf);
    }
    let start = addr_len + 4;
    let encoded_len = start + usize::from(u16::from_be_bytes([trailer[0], trailer[1]]));
    Ok(buf.get(start..encoded_len).map(|payload| UdpPacket {
        target,
        payload,
        encoded_len,
    }))
}

/// Writes the header of a UDP packet received from `source` to the start of `out`,
/// returning its length. `out` must hold [`MAX_UDP_REPLY_HEADER_LEN`] bytes.
pub fn encode_udp_header(out: &mut [u8], source: SocketAddr, payload_len: u16) -> usize {
    let addr_len = match source.ip() {
        std::net::IpAddr::V4(ip) => {
            out[0] = ATYP_IPV4;
            out[1..5].copy_from_slice(&ip.octets());
            5
        }
        std::net::IpAddr::V6(ip) => {
            out[0] = ATYP_IPV6;
            out[1..17].copy_from_slice(&ip.octets());
            17
        }
    };
    out[addr_len..addr_len + 2].copy_from_slice(&source.port().to_be_bytes());
    out[addr_len + 2..addr_len + 4].copy_from_slice(&payload_len.to_be_bytes());
    out[addr_len + 4..addr_len + 6].copy_from_slice(&CRLF);
    addr_len + 6
}

fn ct_eq_hash(actual: &[u8], expected: &[u8; HASH_LEN]) -> bool {
    if actual.len() != HASH_LEN {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in actual.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha224_matches_standard_vector() {
        // FIPS 180-4 SHA-224("abc")
        assert_eq!(
            std::str::from_utf8(&hash_password("abc")).unwrap(),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
    }

    fn build_packet(
        password: &str,
        cmd: u8,
        atyp: u8,
        addr: &[u8],
        port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&hash_password(password));
        buf.extend_from_slice(b"\r\n");
        buf.push(cmd);
        buf.push(atyp);
        buf.extend_from_slice(addr);
        buf.extend_from_slice(&port.to_be_bytes());
        buf.extend_from_slice(b"\r\n");
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn parses_ipv4_domain_and_ipv6_with_initial_payload() {
        let hash = hash_password("hunter2");

        let v4 = build_packet(
            "hunter2",
            CMD_CONNECT,
            ATYP_IPV4,
            &[1, 1, 1, 1],
            443,
            b"GET /",
        );
        assert_eq!(
            parse_request(&v4, &hash),
            Ok(ParseStatus::Complete(TrojanRequest {
                command: Command::Connect,
                target: TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
                initial_payload: Bytes::from_static(b"GET /"),
            }))
        );

        let mut domain_bytes = vec![11u8];
        domain_bytes.extend_from_slice(b"example.com");
        let dom = build_packet("hunter2", CMD_CONNECT, ATYP_DOMAIN, &domain_bytes, 80, b"");
        assert_eq!(
            parse_request(&dom, &hash),
            Ok(ParseStatus::Complete(TrojanRequest {
                command: Command::Connect,
                target: TargetAddr::Domain("example.com".to_string(), 80),
                initial_payload: Bytes::new(),
            }))
        );

        let v6_ip: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let v6 = build_packet(
            "hunter2",
            CMD_CONNECT,
            ATYP_IPV6,
            &v6_ip.octets(),
            8443,
            b"hi",
        );
        assert_eq!(
            parse_request(&v6, &hash),
            Ok(ParseStatus::Complete(TrojanRequest {
                command: Command::Connect,
                target: TargetAddr::Ip(SocketAddr::V6(SocketAddrV6::new(v6_ip, 8443, 0, 0))),
                initial_payload: Bytes::from_static(b"hi"),
            }))
        );
    }

    #[test]
    fn handles_incomplete_fragments_and_rejects_invalid_requests() {
        let hash = hash_password("secret");
        let pkt = build_packet("secret", CMD_CONNECT, ATYP_IPV4, &[9, 9, 9, 9], 53, b"data");

        for split in 0..(pkt.len() - 4) {
            assert_eq!(
                parse_request(&pkt[..split], &hash),
                Ok(ParseStatus::Incomplete)
            );
        }

        let wrong_pw = build_packet("wrong", CMD_CONNECT, ATYP_IPV4, &[9, 9, 9, 9], 53, b"");
        assert_eq!(
            parse_request(&wrong_pw, &hash),
            Err(TrojanError::InvalidPassword)
        );

        let bind = build_packet("secret", 0x02, ATYP_IPV4, &[9, 9, 9, 9], 53, b"");
        assert_eq!(
            parse_request(&bind, &hash),
            Err(TrojanError::UnsupportedCommand(0x02))
        );

        let bad_atyp = build_packet("secret", CMD_CONNECT, 0x09, &[9, 9, 9, 9], 53, b"");
        assert_eq!(
            parse_request(&bad_atyp, &hash),
            Err(TrojanError::InvalidAddressType(0x09))
        );

        let mut bad_crlf = pkt.clone();
        bad_crlf[HASH_LEN] = b'\n';
        assert_eq!(
            parse_request(&bad_crlf, &hash),
            Err(TrojanError::InvalidCrlf)
        );
    }

    #[test]
    fn parses_udp_associate_and_round_trips_udp_packets() {
        let hash = hash_password("secret");
        let request = build_packet("secret", 0x03, ATYP_IPV4, &[0, 0, 0, 0], 0, b"");
        let Ok(ParseStatus::Complete(request)) = parse_request(&request, &hash) else {
            panic!("expected a complete request");
        };
        assert_eq!(request.command, Command::UdpAssociate);

        for source in ["9.9.9.9:53", "[2620:fe::fe]:53"] {
            let source: SocketAddr = source.parse().unwrap();
            let mut packet = [0u8; MAX_UDP_REPLY_HEADER_LEN + 5];
            let header_len = encode_udp_header(&mut packet, source, 5);
            packet[header_len..header_len + 5].copy_from_slice(b"hello");
            let packet = &packet[..header_len + 5];

            for split in 0..packet.len() {
                assert_eq!(parse_udp_packet(&packet[..split]), Ok(None));
            }
            assert_eq!(
                parse_udp_packet(packet),
                Ok(Some(UdpPacket {
                    target: TargetAddr::Ip(source),
                    payload: b"hello",
                    encoded_len: packet.len(),
                }))
            );
        }

        let domain = b"\x03\x0bexample.com\x00\x35\x00\x02\r\nhi+next";
        let packet = parse_udp_packet(domain).unwrap().unwrap();
        assert_eq!(
            packet.target,
            TargetAddr::Domain("example.com".to_string(), 53)
        );
        assert_eq!(
            (packet.payload, packet.encoded_len),
            (&b"hi"[..], domain.len() - 5)
        );

        assert_eq!(
            parse_udp_packet(b"\x01\x09\x09\x09\x09\x00\x35\x00\x00\n\n"),
            Err(TrojanError::InvalidCrlf)
        );
    }
}
