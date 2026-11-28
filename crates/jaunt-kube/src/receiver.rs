use std::fmt;

use crate::channel::{CLOSE_SIGNAL, ChannelProtocol};

pub const RECEIVER_MAX_PAYLOAD_BYTES: u64 = 32 << 20;

const MAX_HEADER_BYTES: usize = 14;
const OPCODE_BITS: u8 = 0x0f;
const MASK_BIT: u8 = 0x80;
const LENGTH_BITS: u8 = 0x7f;
const LENGTH_16: u8 = 126;
const LENGTH_64: u8 = 127;
const HIGH_BIT_CLEARED: u8 = 0x7f;
const CLOSE: u8 = 0x8;
const PING: u8 = 0x9;
const PONG: u8 = 0xa;
const CLOSE_SIGNAL_LENGTH: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverEnd {
    Close,
    Unmasked,
    TooLarge,
    BadCloseSignal,
}

impl ReceiverEnd {
    pub fn is_orderly(self) -> bool {
        self == Self::Close
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Close => "close",
            Self::Unmasked => "unmasked",
            Self::TooLarge => "too_large",
            Self::BadCloseSignal => "bad_close_signal",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum Received {
    Data { channel: u8, payload: Vec<u8> },
    Close { channel: u8 },
    End(ReceiverEnd),
}

impl fmt::Debug for Received {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Data { channel, payload } => f
                .debug_struct("Data")
                .field("channel", channel)
                .field("bytes", &payload.len())
                .finish(),
            Self::Close { channel } => f.debug_struct("Close").field("channel", channel).finish(),
            Self::End(end) => f.debug_tuple("End").field(end).finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Header,
    Skip,
    Channel,
    Data { channel: u8 },
    CloseSignal,
    Ended,
}

pub struct ReceiverReader {
    protocol: ChannelProtocol,
    channels: u8,
    header: [u8; MAX_HEADER_BYTES],
    header_len: usize,
    step: Step,
    length: u64,
    remaining: u64,
    mask: [u8; 4],
    offset: u64,
}

impl fmt::Debug for ReceiverReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiverReader")
            .field("protocol", &self.protocol)
            .field("channels", &self.channels)
            .field("step", &self.step)
            .field("remaining", &self.remaining)
            .finish()
    }
}

impl ReceiverReader {
    pub fn new(protocol: ChannelProtocol, channels: u8) -> Self {
        Self {
            protocol,
            channels,
            header: [0; MAX_HEADER_BYTES],
            header_len: 0,
            step: Step::Header,
            length: 0,
            remaining: 0,
            mask: [0; 4],
            offset: 0,
        }
    }

    pub fn has_ended(&self) -> bool {
        self.step == Step::Ended
    }

    pub fn feed(&mut self, input: &[u8], out: &mut Vec<Received>) -> usize {
        if self.step == Step::Ended {
            return 0;
        }
        let mut bytes = input;
        let mut piece: Vec<u8> = Vec::new();
        while !bytes.is_empty() && self.step != Step::Ended {
            bytes = match self.step {
                Step::Header => self.read_header(bytes, out),
                Step::Skip => self.skip(bytes),
                Step::Channel => self.read_channel(bytes, out),
                Step::Data { channel } => self.read_data(channel, bytes, &mut piece, out),
                Step::CloseSignal => self.read_close_signal(bytes, out),
                Step::Ended => bytes,
            };
        }
        if let Step::Data { channel } = self.step
            && !piece.is_empty()
        {
            out.push(Received::Data {
                channel,
                payload: piece,
            });
        }
        input.len() - bytes.len()
    }

    fn end(&mut self, end: ReceiverEnd, out: &mut Vec<Received>) {
        self.step = Step::Ended;
        out.push(Received::End(end));
    }

    fn header_needed(&self) -> usize {
        if self.header_len < 2 {
            return 2;
        }
        let second = self.header[1];
        let extended = match second & LENGTH_BITS {
            LENGTH_16 => 2,
            LENGTH_64 => 8,
            _ => 0,
        };
        let mask = if second & MASK_BIT != 0 { 4 } else { 0 };
        2 + extended + mask
    }

    fn read_header<'a>(&mut self, bytes: &'a [u8], out: &mut Vec<Received>) -> &'a [u8] {
        let take = self
            .header_needed()
            .saturating_sub(self.header_len)
            .min(bytes.len());
        let (head, rest) = bytes.split_at(take);
        let end = self.header_len + take;
        if let Some(slot) = self.header.get_mut(self.header_len..end) {
            slot.copy_from_slice(head);
        }
        self.header_len = end;
        if self.header_len == self.header_needed() {
            self.header_len = 0;
            self.start_frame(out);
        }
        rest
    }

    fn start_frame(&mut self, out: &mut Vec<Received>) {
        let header = self.header;
        let [first, second, ref tail @ ..] = header;
        let opcode = first & OPCODE_BITS;
        let masked = second & MASK_BIT != 0;
        let (length, tail): (u64, &[u8]) = match second & LENGTH_BITS {
            LENGTH_16 => match tail.split_first_chunk::<2>() {
                Some((raw, rest)) => (u64::from(u16::from_be_bytes(*raw)), rest),
                None => (0, tail),
            },
            LENGTH_64 => match tail.split_first_chunk::<8>() {
                Some((raw, rest)) => {
                    let mut raw = *raw;
                    raw[0] &= HIGH_BIT_CLEARED;
                    (u64::from_be_bytes(raw), rest)
                }
                None => (0, tail),
            },
            short => (u64::from(short), tail),
        };
        if !masked {
            self.end(ReceiverEnd::Unmasked, out);
            return;
        }
        self.mask = tail.first_chunk::<4>().copied().unwrap_or_default();
        self.length = length;
        self.remaining = length;
        self.offset = 0;
        self.step = match opcode {
            CLOSE => {
                self.end(ReceiverEnd::Close, out);
                return;
            }
            PING | PONG => Step::Skip,
            _ if length > RECEIVER_MAX_PAYLOAD_BYTES => {
                self.end(ReceiverEnd::TooLarge, out);
                return;
            }
            _ => Step::Channel,
        };
        if self.remaining == 0 {
            self.step = Step::Header;
        }
    }

    fn unmask(&mut self, byte: u8) -> u8 {
        let key = self
            .mask
            .get(usize::try_from(self.offset % 4).unwrap_or(0))
            .copied()
            .unwrap_or(0);
        self.offset = self.offset.wrapping_add(1);
        self.remaining = self.remaining.saturating_sub(1);
        byte ^ key
    }

    fn frame_done(&mut self) {
        if self.remaining == 0 && self.step != Step::Ended {
            self.step = Step::Header;
        }
    }

    fn skip<'a>(&mut self, bytes: &'a [u8]) -> &'a [u8] {
        let take = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        self.remaining -= u64::try_from(take).unwrap_or(self.remaining);
        self.offset = self.offset.wrapping_add(u64::try_from(take).unwrap_or(0));
        self.frame_done();
        bytes.get(take..).unwrap_or_default()
    }

    fn read_channel<'a>(&mut self, bytes: &'a [u8], out: &mut Vec<Received>) -> &'a [u8] {
        let Some((&first, rest)) = bytes.split_first() else {
            return bytes;
        };
        let channel = self.unmask(first);
        let v5 = self.protocol == ChannelProtocol::V5;
        if v5 && channel == CLOSE_SIGNAL {
            if self.length == CLOSE_SIGNAL_LENGTH {
                self.step = Step::CloseSignal;
            } else {
                self.end(ReceiverEnd::BadCloseSignal, out);
            }
            return rest;
        }
        self.step = if channel < self.channels {
            Step::Data { channel }
        } else {
            Step::Skip
        };
        self.frame_done();
        rest
    }

    fn read_data<'a>(
        &mut self,
        channel: u8,
        bytes: &'a [u8],
        piece: &mut Vec<u8>,
        out: &mut Vec<Received>,
    ) -> &'a [u8] {
        let take = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let (payload, rest) = bytes.split_at(take);
        piece.reserve(take);
        for byte in payload {
            let plain = self.unmask(*byte);
            piece.push(plain);
        }
        if self.remaining == 0 {
            if !piece.is_empty() {
                out.push(Received::Data {
                    channel,
                    payload: std::mem::take(piece),
                });
            }
            self.frame_done();
        }
        rest
    }

    fn read_close_signal<'a>(&mut self, bytes: &'a [u8], out: &mut Vec<Received>) -> &'a [u8] {
        let Some((&first, rest)) = bytes.split_first() else {
            return bytes;
        };
        let channel = self.unmask(first);
        if channel < self.channels {
            out.push(Received::Close { channel });
            self.frame_done();
        } else {
            self.end(ReceiverEnd::BadCloseSignal, out);
        }
        rest
    }
}
