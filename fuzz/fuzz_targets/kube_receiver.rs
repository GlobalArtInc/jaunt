#![no_main]

use jaunt_kube::{ChannelProtocol, EXEC_CHANNELS, ReceiverReader, Received};
use libfuzzer_sys::fuzz_target;

fn merged(events: Vec<Received>) -> Vec<Received> {
    let mut merged: Vec<Received> = Vec::new();
    for event in events {
        match (merged.last_mut(), event) {
            (
                Some(Received::Data { channel, payload }),
                Received::Data {
                    channel: next,
                    payload: more,
                },
            ) if *channel == next => payload.extend(more),
            (_, event) => merged.push(event),
        }
    }
    merged
}

fn read(protocol: ChannelProtocol, stream: &[u8], step: usize) -> (Vec<Received>, usize) {
    let mut reader = ReceiverReader::new(protocol, EXEC_CHANNELS);
    let mut events = Vec::new();
    let mut consumed = 0;
    for piece in stream.chunks(step) {
        let before = events.len();
        consumed += reader.feed(piece, &mut events);
        for event in &events[before..] {
            if let Received::Data { payload, .. } = event {
                assert!(payload.len() <= piece.len());
            }
        }
    }
    assert!(consumed <= stream.len());
    (merged(events), consumed)
}

fuzz_target!(|data: &[u8]| {
    let Some((&control, stream)) = data.split_first() else {
        return;
    };
    let protocol = if control & 1 == 0 {
        ChannelProtocol::V4
    } else {
        ChannelProtocol::V5
    };
    let step = usize::from(control >> 1) + 1;
    let whole = read(protocol, stream, stream.len().max(1));
    assert_eq!(read(protocol, stream, 1), whole);
    assert_eq!(read(protocol, stream, step), whole);
});
