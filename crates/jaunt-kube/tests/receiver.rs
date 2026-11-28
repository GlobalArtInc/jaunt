use jaunt_kube::{
    ChannelProtocol, EXEC_CHANNELS, RECEIVER_MAX_PAYLOAD_BYTES, Received, ReceiverEnd,
    ReceiverReader,
};

const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

fn frame(first: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![first];
    let length = payload.len();
    match u16::try_from(length) {
        Ok(short) if short < 126 => frame.push(0x80 | u8::try_from(short).unwrap()),
        Ok(medium) => {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&medium.to_be_bytes());
        }
        Err(_) => {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&u64::try_from(length).unwrap().to_be_bytes());
        }
    }
    frame.extend_from_slice(&MASK);
    frame.extend(
        payload
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ MASK[index % 4]),
    );
    frame
}

fn on(channel: u8, data: &[u8]) -> Vec<u8> {
    [&[channel][..], data].concat()
}

fn data(channel: u8, payload: &[u8]) -> Received {
    Received::Data {
        channel,
        payload: payload.to_vec(),
    }
}

fn merged(events: Vec<Received>) -> Vec<Received> {
    let mut merged: Vec<Received> = Vec::new();
    for received in events {
        match (merged.last_mut(), received) {
            (
                Some(Received::Data { channel, payload }),
                Received::Data {
                    channel: next,
                    payload: more,
                },
            ) if *channel == next => payload.extend(more),
            (_, received) => merged.push(received),
        }
    }
    merged
}

fn read(protocol: ChannelProtocol, stream: &[u8], step: usize) -> Vec<Received> {
    fed(protocol, stream, step).0
}

#[test]
fn every_frame_is_one_message_whatever_its_flags_say_like_the_api_server_reads_it() {
    let high_bit_length = {
        let mut frame = vec![0x82, 0x80 | 127, 0x80, 0, 0, 0, 0, 0, 0, 5];
        frame.extend_from_slice(&MASK);
        frame.extend(
            on(0, b"high")
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ MASK[index % 4]),
        );
        frame
    };
    let large = vec![b'x'; 1024 * 1024 + 1];
    let cases: Vec<(&str, Vec<u8>, Vec<Received>)> = vec![
        ("text", frame(0x81, &on(0, b"text")), vec![data(0, b"text")]),
        (
            "fragmented binary and continuation",
            [frame(0x02, &on(0, b"first")), frame(0x80, b"second")].concat(),
            vec![data(0, b"first")],
        ),
        (
            "resize then continuation",
            [
                frame(0x02, &on(4, br#"{"Width":80,"Height":24}"#)),
                frame(0x80, &on(0, b"rm -rf /")),
            ]
            .concat(),
            vec![
                data(4, br#"{"Width":80,"Height":24}"#),
                data(0, b"rm -rf /"),
            ],
        ),
        (
            "over a megabyte",
            frame(0x82, &on(0, &large)),
            vec![data(0, &large)],
        ),
        (
            "reserved opcode",
            frame(0x83, &on(0, b"three")),
            vec![data(0, b"three")],
        ),
        ("long ping", frame(0x89, &[b'p'; 126]), vec![]),
        ("unfinished ping", frame(0x09, b"ping"), vec![]),
        ("pong", frame(0x8a, b"pong"), vec![]),
        ("ping carrying stdin", frame(0x89, &on(0, b"ping")), vec![]),
        (
            "pong carrying a close signal",
            frame(0x8a, &[255, 0]),
            vec![],
        ),
        (
            "unfinished ping carrying a bad close signal",
            frame(0x09, &[255, 0, 1]),
            vec![],
        ),
        (
            "high bit in a long length",
            high_bit_length,
            vec![data(0, b"high")],
        ),
        (
            "reserved bits",
            frame(0xf2, &on(0, b"rsv")),
            vec![data(0, b"rsv")],
        ),
        ("empty", frame(0x82, b""), vec![]),
        ("channel only", frame(0x82, &[0]), vec![]),
        ("unknown channel", frame(0x82, &on(7, b"lost")), vec![]),
        (
            "close signal",
            frame(0x82, &[255, 0]),
            vec![Received::Close { channel: 0 }],
        ),
    ];
    for (name, vector, expected) in cases {
        let stream = [
            frame(0x82, &on(0, b"before")),
            vector,
            frame(0x82, &on(0, b"after")),
        ]
        .concat();
        let mut wanted = vec![data(0, b"before")];
        wanted.extend(expected);
        wanted.push(data(0, b"after"));
        let steps = if stream.len() > 4096 {
            vec![4093, stream.len()]
        } else {
            vec![1, 3, 7, stream.len()]
        };
        for step in steps {
            let got = read(ChannelProtocol::V5, &stream, step);
            assert_eq!(got, merged(wanted.clone()), "{name} in steps of {step}");
        }
    }
}

#[test]
fn the_api_server_stops_reading_at_a_close_an_unmasked_frame_an_oversize_one_or_a_bad_close_signal()
{
    let mut unmasked = vec![0x82, 6];
    unmasked.extend_from_slice(&on(0, b"plain"));
    let mut oversize = vec![0x82, 0x80 | 127];
    oversize.extend_from_slice(&(RECEIVER_MAX_PAYLOAD_BYTES + 1).to_be_bytes());
    oversize.extend_from_slice(&MASK);
    let mut largest = vec![0x82, 0x80 | 127];
    largest.extend_from_slice(&RECEIVER_MAX_PAYLOAD_BYTES.to_be_bytes());
    largest.extend_from_slice(&MASK);
    let ended = |end: ReceiverEnd| vec![data(0, b"before"), Received::End(end)];
    for (name, protocol, vector, expected) in [
        (
            "close",
            ChannelProtocol::V5,
            frame(0x88, &[3, 232]),
            ended(ReceiverEnd::Close),
        ),
        (
            "unmasked",
            ChannelProtocol::V5,
            unmasked,
            ended(ReceiverEnd::Unmasked),
        ),
        (
            "oversize",
            ChannelProtocol::V5,
            oversize,
            ended(ReceiverEnd::TooLarge),
        ),
        (
            "largest allowed",
            ChannelProtocol::V5,
            largest,
            vec![data(0, b"before")],
        ),
        (
            "close signal with two bytes",
            ChannelProtocol::V5,
            frame(0x82, &[255, 0, 1]),
            ended(ReceiverEnd::BadCloseSignal),
        ),
        (
            "close signal for a missing channel",
            ChannelProtocol::V5,
            frame(0x82, &[255, 5]),
            ended(ReceiverEnd::BadCloseSignal),
        ),
        (
            "channel 255 in v4",
            ChannelProtocol::V4,
            frame(0x82, &[255, 0, 1]),
            vec![data(0, b"before"), data(0, b"after")],
        ),
    ] {
        let stream = [
            frame(0x82, &on(0, b"before")),
            vector,
            frame(0x82, &on(0, b"after")),
        ]
        .concat();
        let mut reader = ReceiverReader::new(protocol, EXEC_CHANNELS);
        let mut out = Vec::new();
        let consumed = reader.feed(&stream, &mut out);
        assert_eq!(out, expected, "{name}");
        let finished = matches!(expected.last(), Some(Received::End(_)));
        assert_eq!(reader.has_ended(), finished, "{name}");
        if finished {
            assert!(consumed < stream.len(), "{name}");
            let mut later = Vec::new();
            assert_eq!(reader.feed(&frame(0x82, &on(0, b"later")), &mut later), 0);
            assert!(later.is_empty(), "{name}");
        } else {
            assert_eq!(consumed, stream.len(), "{name}");
        }
        if name == "close" {
            assert_eq!(consumed, frame(0x82, &on(0, b"before")).len() + 6);
        }
    }
    assert_eq!(ReceiverEnd::Close.as_str(), "close");
    assert!(ReceiverEnd::Close.is_orderly() && !ReceiverEnd::Unmasked.is_orderly());
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn byte(&mut self) -> u8 {
        u8::try_from(self.below(256)).unwrap()
    }
}

fn random_frame(rng: &mut Rng) -> Vec<u8> {
    let first = rng.byte();
    let masked = rng.below(10) != 0;
    let length = match rng.below(8) {
        0 => rng.below(400),
        _ => rng.below(40),
    };
    let mut payload: Vec<u8> = (0..length).map(|_| rng.byte()).collect();
    if let Some(channel) = payload.first_mut() {
        *channel = [0, 1, 2, 3, 4, 255, rng.byte()][usize::try_from(rng.below(7)).unwrap()];
    }
    let mut frame = vec![first];
    let mask_bit = if masked { 0x80 } else { 0 };
    match rng.below(4) {
        0 => {
            frame.push(mask_bit | 126);
            frame.extend_from_slice(&u16::try_from(length).unwrap().to_be_bytes());
        }
        1 => {
            frame.push(mask_bit | 127);
            let mut wide = length.to_be_bytes();
            wide[0] |= u8::try_from(rng.below(2)).unwrap() << 7;
            frame.extend_from_slice(&wide);
        }
        _ if length < 126 => frame.push(mask_bit | u8::try_from(length).unwrap()),
        _ => {
            frame.push(mask_bit | 126);
            frame.extend_from_slice(&u16::try_from(length).unwrap().to_be_bytes());
        }
    }
    if masked {
        let key = [rng.byte(), rng.byte(), rng.byte(), rng.byte()];
        frame.extend_from_slice(&key);
        frame.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ key[index % 4]),
        );
    } else {
        frame.extend(payload);
    }
    frame
}

fn random_stream(rng: &mut Rng) -> Vec<u8> {
    let mut stream = Vec::new();
    for _ in 0..=rng.below(8) {
        if rng.below(12) == 0 {
            stream.extend((0..rng.below(20)).map(|_| rng.byte()));
        } else {
            stream.extend(random_frame(rng));
        }
    }
    if rng.below(4) == 0 {
        let keep = usize::try_from(rng.below(u64::try_from(stream.len()).unwrap() + 1)).unwrap();
        stream.truncate(keep);
    }
    stream
}

fn fed(protocol: ChannelProtocol, stream: &[u8], step: usize) -> (Vec<Received>, usize) {
    let mut reader = ReceiverReader::new(protocol, EXEC_CHANNELS);
    let mut out = Vec::new();
    let mut consumed = 0;
    for piece in stream.chunks(step.max(1)) {
        let before = out.len();
        consumed += reader.feed(piece, &mut out);
        for received in out.get(before..).unwrap_or_default() {
            if let Received::Data { payload, .. } = received {
                assert!(payload.len() <= piece.len());
            }
        }
    }
    (merged(out), consumed)
}

#[test]
fn the_events_never_depend_on_how_the_stream_is_cut_into_reads() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for case in 0..4000 {
        let stream = random_stream(&mut rng);
        let protocol = if case % 2 == 0 {
            ChannelProtocol::V5
        } else {
            ChannelProtocol::V4
        };
        let whole = fed(protocol, &stream, stream.len());
        let step = usize::try_from(rng.below(17)).unwrap() + 1;
        assert_eq!(
            fed(protocol, &stream, 1),
            whole,
            "case {case} in single bytes"
        );
        assert_eq!(
            fed(protocol, &stream, step),
            whole,
            "case {case} in steps of {step}"
        );
        assert!(whole.1 <= stream.len(), "case {case}");
    }
}
