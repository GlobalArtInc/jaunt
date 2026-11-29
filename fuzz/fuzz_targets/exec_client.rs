#![no_main]

use jaunt_kube::{
    ChannelFrame, ChannelProtocol, Direction, EXEC_CHANNELS, ExecCast, ExecClient, ExecClientError,
    ExecEvent, ExecStatus, MAX_SERVER_MESSAGE_BYTES, MAX_STDIN_BYTES, Received, ReceiverReader,
    WsMessage, WsReader, exec_status, parse_channel_message, pong_frame, stdin_frame,
};
use libfuzzer_sys::fuzz_target;

type Fed = (Vec<ExecEvent>, Result<(), ExecClientError>);

fn feed(stream: &[u8], step: usize) -> Fed {
    let mut client = ExecClient::new();
    let mut events = Vec::new();
    for piece in stream.chunks(step) {
        if let Err(error) = client.feed(piece, &mut events) {
            return (events, Err(error));
        }
    }
    (events, Ok(()))
}

struct Recorded {
    output: Vec<u8>,
    statuses: Vec<Vec<u8>>,
    status: ExecStatus,
}

fn record(stream: &[u8], step: usize) -> Recorded {
    let mut reader = WsReader::new(Direction::ServerToClient, MAX_SERVER_MESSAGE_BYTES);
    let mut cast = ExecCast::new(ChannelProtocol::V5, false);
    let mut messages = Vec::new();
    for piece in stream.chunks(step) {
        if reader.feed(piece, &mut messages).is_err() {
            break;
        }
    }
    let mut output = Vec::new();
    let mut statuses = Vec::new();
    for message in &messages {
        let WsMessage::Binary(bytes) = message else {
            continue;
        };
        match parse_channel_message(ChannelProtocol::V5, bytes) {
            Ok(ChannelFrame::Data {
                channel: 1 | 2,
                payload,
            }) => output.extend_from_slice(payload),
            Ok(ChannelFrame::Data {
                channel: 3,
                payload,
            }) if !payload.is_empty() => statuses.push(payload.to_vec()),
            _ => {}
        }
        let _ = cast.observe_status(bytes);
    }
    Recorded {
        output,
        statuses,
        status: cast.status(),
    }
}

fn read_back(frame: &[u8]) -> (Vec<Received>, Vec<WsMessage>) {
    let mut receiver = ReceiverReader::new(ChannelProtocol::V5, EXEC_CHANNELS);
    let mut received = Vec::new();
    assert_eq!(receiver.feed(frame, &mut received), frame.len());
    let mut reader = WsReader::new(Direction::ClientToServer, MAX_STDIN_BYTES + 1);
    let mut messages = Vec::new();
    reader
        .feed(frame, &mut messages)
        .expect("a client frame is valid");
    reader.end_of_stream().expect("a client frame is complete");
    (received, messages)
}

fuzz_target!(|data: &[u8]| {
    let Some((&control, stream)) = data.split_first() else {
        return;
    };
    let step = usize::from(control) + 1;
    let mask = [control, control ^ 0x5a, control.rotate_left(3), !control];

    let whole = feed(stream, stream.len().max(1));
    assert_eq!(feed(stream, 1), whole);
    let (events, result) = feed(stream, step);
    assert_eq!((&events, &result), (&whole.0, &whole.1));

    let mut exits = Vec::new();
    let mut output = Vec::new();
    for (index, event) in events.iter().enumerate() {
        match event {
            ExecEvent::Output(bytes) => {
                assert!(!bytes.is_empty());
                output.extend_from_slice(bytes);
            }
            ExecEvent::Exit(status) => exits.push(*status),
            ExecEvent::Ping(payload) => {
                let frame = pong_frame(payload, mask).expect("a server ping fits a pong");
                let (received, messages) = read_back(&frame);
                assert!(received.is_empty());
                assert_eq!(messages, [WsMessage::Pong(payload.clone())]);
            }
            ExecEvent::Closed => assert_eq!(index + 1, events.len()),
        }
    }
    assert!(exits.len() <= 1);

    let recorded = record(stream, step);
    match result {
        Ok(()) => {
            assert_eq!(output, recorded.output);
            assert_eq!(
                exits.first().copied().unwrap_or(ExecStatus::Missing),
                recorded.status
            );
        }
        Err(_) => {
            assert!(recorded.output.starts_with(&output));
            if let Some(status) = exits.first() {
                let first = recorded
                    .statuses
                    .first()
                    .expect("a delivered exit was recorded");
                assert_eq!(*status, exec_status(first));
            }
        }
    }

    let input = stream
        .get(..stream.len().min(MAX_STDIN_BYTES))
        .unwrap_or_default();
    if !input.is_empty() {
        let frame = stdin_frame(input, mask).expect("bounded stdin is valid");
        let (received, messages) = read_back(&frame);
        assert_eq!(
            received,
            [Received::Data {
                channel: 0,
                payload: input.to_vec(),
            }]
        );
        assert_eq!(messages, [WsMessage::Binary([&[0], input].concat())]);
    }
});
