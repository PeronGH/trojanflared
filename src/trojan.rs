//! Trojan protocol authentication and request header parsing.
//!
//! Wire format per the official Trojan specification:
//! `hex(SHA224(password)) [56] | CRLF [2] | CMD [1] | ATYP [1] | DST.ADDR | DST.PORT [2] | CRLF [2] | Payload`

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
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// Target endpoint requested by a Trojan `CONNECT` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    /// Direct IPv4 or IPv6 socket address.
    Ip(SocketAddr),
    /// Domain name and TCP port.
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

/// Parsed Trojan TCP `CONNECT` request and any trailing application payload bundled
/// in the initial packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrojanRequest {
    /// Destination address to dial.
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
    /// Command byte was not `0x01` (TCP CONNECT).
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

/// Parses and authenticates a Trojan TCP `CONNECT` request from `buf`.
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

    let cmd = buf[cursor];
    if cmd != CMD_CONNECT {
        return Err(TrojanError::UnsupportedCommand(cmd));
    }
    let atyp = buf[cursor + 1];
    cursor += 2;

    let target = match atyp {
        ATYP_IPV4 => {
            if buf.len() < cursor + 4 + 2 + 2 {
                return Ok(ParseStatus::Incomplete);
            }
            let ip = Ipv4Addr::new(
                buf[cursor],
                buf[cursor + 1],
                buf[cursor + 2],
                buf[cursor + 3],
            );
            cursor += 4;
            let port = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
            cursor += 2;
            TargetAddr::Ip(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        ATYP_IPV6 => {
            if buf.len() < cursor + 16 + 2 + 2 {
                return Ok(ParseStatus::Incomplete);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[cursor..cursor + 16]);
            cursor += 16;
            let port = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
            cursor += 2;
            TargetAddr::Ip(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port,
                0,
                0,
            )))
        }
        ATYP_DOMAIN => {
            if buf.len() < cursor + 1 {
                return Ok(ParseStatus::Incomplete);
            }
            let domain_len = buf[cursor] as usize;
            if domain_len == 0 {
                return Err(TrojanError::InvalidDomain);
            }
            cursor += 1;
            if buf.len() < cursor + domain_len + 2 + 2 {
                return Ok(ParseStatus::Incomplete);
            }
            let domain = std::str::from_utf8(&buf[cursor..cursor + domain_len])
                .map_err(|_| TrojanError::InvalidDomain)?
                .to_string();
            cursor += domain_len;
            let port = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
            cursor += 2;
            TargetAddr::Domain(domain, port)
        }
        other => return Err(TrojanError::InvalidAddressType(other)),
    };

    if buf[cursor..cursor + 2] != CRLF {
        return Err(TrojanError::InvalidCrlf);
    }
    cursor += 2;

    let initial_payload = Bytes::copy_from_slice(&buf[cursor..]);
    Ok(ParseStatus::Complete(TrojanRequest {
        target,
        initial_payload,
    }))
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

        let udp = build_packet("secret", 0x03, ATYP_IPV4, &[9, 9, 9, 9], 53, b"");
        assert_eq!(
            parse_request(&udp, &hash),
            Err(TrojanError::UnsupportedCommand(0x03))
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
}
