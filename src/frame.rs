//! Client-to-server WebSocket frame decoding (RFC 6455) for the Trojan byte stream.

use std::io;

/// Largest payload a control frame may carry, and the largest length a 2-byte header encodes.
pub const MAX_CONTROL_PAYLOAD: usize = 125;
/// Longest client frame header: 2 fixed bytes, 8 length bytes, 4 mask bytes.
const MAX_FRAME_HEADER: usize = 14;

const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
/// Opcode of a binary data frame.
pub const OP_BINARY: u8 = 0x2;
/// Opcode of a Close control frame.
pub const OP_CLOSE: u8 = 0x8;
/// Opcode of a Ping control frame.
pub const OP_PING: u8 = 0x9;
/// Opcode of a Pong control frame.
pub const OP_PONG: u8 = 0xA;
/// Final-fragment bit of the first header byte.
pub const FIN: u8 = 0x80;

/// Incremental decoder for masked client-to-server WebSocket frames.
#[derive(Default)]
pub struct FrameDecoder {
    head: [u8; MAX_FRAME_HEADER],
    head_len: usize,
    /// Opcode of the current frame.
    pub opcode: u8,
    /// Payload bytes left in the current frame; zero means a header is expected next.
    pub remaining: u64,
    /// Masking key rotated so that index 0 applies to the next payload byte.
    pub mask: [u8; 4],
    /// Unmasked payload collected so far for the current Ping frame.
    pub control: Vec<u8>,
}

impl FrameDecoder {
    /// Consumes header bytes from `input`, returning how many were used and whether the
    /// header is complete.
    pub fn read_head(&mut self, input: &[u8]) -> io::Result<(usize, bool)> {
        let mut consumed = 0;
        loop {
            let need = if self.head_len < 2 {
                2
            } else {
                6 + match self.head[1] & 0x7f {
                    126 => 2,
                    127 => 8,
                    _ => 0,
                }
            };
            if self.head_len == need {
                break;
            }
            let n = (need - self.head_len).min(input.len() - consumed);
            if n == 0 {
                return Ok((consumed, false));
            }
            self.head[self.head_len..self.head_len + n]
                .copy_from_slice(&input[consumed..consumed + n]);
            self.head_len += n;
            consumed += n;
        }

        let (first, second) = (self.head[0], self.head[1]);
        if first & 0x70 != 0 {
            return Err(invalid("reserved websocket bits set"));
        }
        if second & 0x80 == 0 {
            return Err(invalid("unmasked websocket frame from client"));
        }
        let (remaining, mask_at) = match second & 0x7f {
            126 => (
                u64::from(u16::from_be_bytes([self.head[2], self.head[3]])),
                4,
            ),
            127 => {
                let mut len = [0u8; 8];
                len.copy_from_slice(&self.head[2..10]);
                (u64::from_be_bytes(len), 10)
            }
            len => (u64::from(len), 2),
        };
        let opcode = first & 0x0f;
        match opcode {
            OP_CONTINUATION | OP_BINARY => {}
            OP_CLOSE | OP_PING | OP_PONG
                if first & FIN != 0 && remaining <= MAX_CONTROL_PAYLOAD as u64 => {}
            OP_TEXT => return Err(invalid("unexpected text frame on Trojan binary stream")),
            _ => return Err(invalid("invalid websocket frame")),
        }

        self.opcode = opcode;
        self.remaining = remaining;
        self.mask.copy_from_slice(&self.head[mask_at..mask_at + 4]);
        self.control.clear();
        self.head_len = 0;
        Ok((consumed, true))
    }
}

/// Builds the error reported for a client protocol violation.
pub fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Appends `src` to `dst`, XORing it with `mask` a word at a time.
pub fn push_unmasked(dst: &mut Vec<u8>, src: &[u8], mask: [u8; 4]) {
    let start = dst.len();
    dst.extend_from_slice(src);
    let key = u32::from_ne_bytes(mask);
    let (words, tail) = dst[start..].as_chunks_mut::<4>();
    for word in words {
        *word = (u32::from_ne_bytes(*word) ^ key).to_ne_bytes();
    }
    for (byte, key) in tail.iter_mut().zip(mask) {
        *byte ^= key;
    }
}
