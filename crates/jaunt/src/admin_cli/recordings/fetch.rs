use std::io::{self, Write};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use super::cast::{Paced, Pacer};
use crate::admin::{AdminError, command_refusal};
use crate::client::{ApiError, Delivery};
use crate::local_proxy::StopSignals;

const QUEUE_DEPTH: usize = 16;
const MAX_REFUSAL_BYTES: usize = 64 * 1024;
const REFUSAL_WAIT: Duration = Duration::from_secs(5);

pub enum Message {
    Http(Delivery),
    Interrupted,
}

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error(transparent)]
    Refused(AdminError),
    #[error("the server sent more than the {expected} bytes the manifest announces")]
    Longer { expected: u64 },
    #[error("the recording stopped after {got} of the {expected} bytes the manifest announces")]
    Shorter { got: u64, expected: u64 },
    #[error("interrupted")]
    Interrupted,
    #[error("the download stalled: the server sent nothing for {} s", .0.as_secs())]
    Stalled(Duration),
    #[error("the download failed: {0}")]
    Api(ApiError),
    #[error("cannot write the recording: {0}")]
    Write(io::Error),
}

pub struct Watch {
    inbox: Receiver<Message>,
    outbox: SyncSender<Message>,
}

impl Watch {
    pub fn start() -> io::Result<Watch> {
        let (outbox, inbox) = mpsc::sync_channel(QUEUE_DEPTH);
        let (ready, installed) = mpsc::channel();
        let signals = outbox.clone();
        thread::Builder::new()
            .name("jaunt-signals".to_owned())
            .spawn(move || watch_signals(&ready, &signals))?;
        match installed.recv() {
            Ok(Ok(())) => Ok(Watch { inbox, outbox }),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(io::Error::other("the signal watcher stopped")),
        }
    }

    pub fn sender(&self) -> SyncSender<Message> {
        self.outbox.clone()
    }

    pub fn receive(
        &self,
        expected: u64,
        sink: &mut dyn Write,
        stall: Duration,
    ) -> Result<u64, FetchError> {
        let mut status = None;
        let mut refusal = Vec::new();
        let mut refusal_until = None;
        let mut total: u64 = 0;
        loop {
            let wait = refusal_until.map_or(stall, |until: Instant| {
                stall.min(until.saturating_duration_since(Instant::now()))
            });
            let delivery = match (self.inbox.recv_timeout(wait), status) {
                (Ok(Message::Http(delivery)), _) => delivery,
                (Ok(Message::Interrupted), _) => return Err(FetchError::Interrupted),
                (Err(RecvTimeoutError::Timeout), Some(code)) if refusal_until.is_some() => {
                    return Err(FetchError::Refused(command_refusal(code, &refusal)));
                }
                (Err(RecvTimeoutError::Timeout), _) => return Err(FetchError::Stalled(stall)),
                (Err(RecvTimeoutError::Disconnected), _) => {
                    return Err(FetchError::Api(ApiError::Transport));
                }
            };
            let accepted = status.filter(|code| (200..300).contains(code));
            match (delivery, status, accepted) {
                (
                    Delivery::Head {
                        status: code,
                        length,
                    },
                    None,
                    _,
                ) => {
                    if (200..300).contains(&code) {
                        if length.is_some_and(|length| length > expected) {
                            return Err(FetchError::Longer { expected });
                        }
                    } else {
                        refusal_until = Instant::now().checked_add(REFUSAL_WAIT);
                    }
                    status = Some(code);
                }
                (Delivery::Data(bytes), _, Some(_)) => {
                    total = total.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
                    if total > expected {
                        return Err(FetchError::Longer { expected });
                    }
                    sink.write_all(&bytes).map_err(FetchError::Write)?;
                }
                (Delivery::Data(bytes), Some(code), None) => {
                    if keep_refusal(&mut refusal, &bytes) {
                        return Err(FetchError::Refused(command_refusal(code, &refusal)));
                    }
                }
                (Delivery::End, _, Some(_)) if total < expected => {
                    return Err(FetchError::Shorter {
                        got: total,
                        expected,
                    });
                }
                (Delivery::End, _, Some(_)) => return Ok(total),
                (Delivery::End | Delivery::Failed(_), Some(code), None) => {
                    return Err(FetchError::Refused(command_refusal(code, &refusal)));
                }
                (Delivery::Failed(err), _, _) => return Err(FetchError::Api(err)),
                _ => return Err(FetchError::Api(ApiError::BadResponse)),
            }
        }
    }
}

fn keep_refusal(refusal: &mut Vec<u8>, bytes: &[u8]) -> bool {
    let room = MAX_REFUSAL_BYTES.saturating_sub(refusal.len());
    refusal.extend(bytes.iter().take(room));
    refusal.len() >= MAX_REFUSAL_BYTES
}

impl Pacer for Watch {
    fn interrupted(&mut self) -> bool {
        matches!(self.inbox.try_recv(), Ok(Message::Interrupted))
    }

    fn pause(&mut self, gap: Duration) -> Paced {
        let Some(until) = Instant::now().checked_add(gap) else {
            return Paced::Interrupted;
        };
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match self.inbox.recv_timeout(left) {
                Ok(Message::Interrupted) | Err(RecvTimeoutError::Disconnected) => {
                    return Paced::Interrupted;
                }
                Ok(Message::Http(_)) => {}
                Err(RecvTimeoutError::Timeout) => return Paced::Elapsed,
            }
        }
    }
}

fn watch_signals(ready: &Sender<io::Result<()>>, outbox: &SyncSender<Message>) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            drop(ready.send(Err(err)));
            return;
        }
    };
    runtime.block_on(async {
        let mut signals = match StopSignals::install() {
            Ok(signals) => signals,
            Err(err) => {
                drop(ready.send(Err(err)));
                return;
            }
        };
        drop(ready.send(Ok(())));
        if signals.next().await.is_some() {
            drop(outbox.send(Message::Interrupted));
        }
    });
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::{FetchError, MAX_REFUSAL_BYTES, Message, Watch, keep_refusal};
    use crate::admin::AdminError;
    use crate::admin_cli::recordings::cast::{Paced, Pacer};
    use crate::client::{ApiError, Delivery};

    const LONG: Duration = Duration::from_secs(3600);

    fn quiet() -> Watch {
        let (outbox, inbox) = mpsc::sync_channel(64);
        Watch { inbox, outbox }
    }

    fn fed(messages: Vec<Message>) -> Watch {
        let watch = quiet();
        let outbox = watch.sender();
        for message in messages {
            outbox.send(message).unwrap();
        }
        watch
    }

    fn head(status: u16, length: Option<u64>) -> Message {
        Message::Http(Delivery::Head { status, length })
    }

    fn data(bytes: &[u8]) -> Message {
        Message::Http(Delivery::Data(bytes.to_vec()))
    }

    fn end() -> Message {
        Message::Http(Delivery::End)
    }

    #[test]
    fn exactly_the_announced_bytes_are_kept_and_more_or_fewer_is_an_error() {
        let mut sink = Vec::new();
        let watch = fed(vec![head(200, None), data(b"\0\xff"), data(b"ab"), end()]);
        assert_eq!(watch.receive(4, &mut sink, LONG).unwrap(), 4);
        assert_eq!(sink, b"\0\xffab");

        let mut sink = Vec::new();
        let watch = fed(vec![head(200, None), data(b"abc"), data(b"de"), end()]);
        assert!(matches!(
            watch.receive(4, &mut sink, LONG),
            Err(FetchError::Longer { expected: 4 })
        ));
        assert_eq!(sink, b"abc");

        let mut sink = Vec::new();
        let watch = fed(vec![head(200, Some(5)), data(b"abcde"), end()]);
        assert!(matches!(
            watch.receive(4, &mut sink, LONG),
            Err(FetchError::Longer { expected: 4 })
        ));
        assert!(sink.is_empty());

        for short in [
            vec![head(200, Some(0)), end()],
            vec![head(200, None), data(b"abc"), end()],
        ] {
            let watch = fed(short);
            assert!(matches!(
                watch.receive(4, &mut Vec::new(), LONG),
                Err(FetchError::Shorter { expected: 4, .. })
            ));
        }
        let watch = fed(vec![head(200, Some(0)), end()]);
        assert_eq!(watch.receive(0, &mut Vec::new(), LONG).unwrap(), 0);
    }

    #[test]
    fn an_error_body_is_read_only_up_to_its_cap_or_a_short_wait() {
        let watch = fed(vec![head(503, None), data(&vec![b' '; 70 * 1024])]);
        let started = Instant::now();
        assert!(matches!(
            watch.receive(4, &mut Vec::new(), LONG),
            Err(FetchError::Refused(AdminError::Server { status: 503, .. }))
        ));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        let mut refusal = Vec::new();
        assert!(!keep_refusal(&mut refusal, &[b'x'; 1000]));
        assert!(keep_refusal(&mut refusal, &vec![b'y'; 1024 * 1024]));
        assert_eq!(refusal.len(), MAX_REFUSAL_BYTES);
        assert!(keep_refusal(&mut refusal, b"more"));
        assert_eq!(refusal.len(), MAX_REFUSAL_BYTES);
        let watch = fed(vec![
            head(409, None),
            data(br#"{"error":"recording_not_ready"}"#),
        ]);
        assert!(matches!(
            watch.receive(4, &mut Vec::new(), Duration::from_millis(1)),
            Err(FetchError::Refused(AdminError::Server { status: 409, code: Some(ref code), .. })) if code == "recording_not_ready"
        ));
    }

    #[test]
    fn a_refusal_a_failure_an_interruption_and_silence_end_the_download() {
        let mut sink = Vec::new();
        let watch = fed(vec![
            head(409, Some(40)),
            data(br#"{"error":"recording_not_ready"}"#),
            end(),
        ]);
        let refused = watch.receive(4, &mut sink, LONG).unwrap_err();
        assert!(matches!(
            refused,
            FetchError::Refused(AdminError::Server { status: 409, code: Some(ref code), .. }) if code == "recording_not_ready"
        ));
        assert!(sink.is_empty());

        let watch = fed(vec![
            head(200, None),
            data(b"ab"),
            Message::Http(Delivery::Failed(ApiError::Transport)),
        ]);
        assert!(matches!(
            watch.receive(10, &mut Vec::new(), LONG),
            Err(FetchError::Api(ApiError::Transport))
        ));

        let watch = fed(vec![head(200, None), data(b"ab"), Message::Interrupted]);
        assert!(matches!(
            watch.receive(10, &mut Vec::new(), LONG),
            Err(FetchError::Interrupted)
        ));

        let watch = fed(vec![head(200, None)]);
        assert!(matches!(
            watch.receive(10, &mut Vec::new(), Duration::from_millis(1)),
            Err(FetchError::Stalled(_))
        ));

        let watch = fed(vec![data(b"early")]);
        assert!(matches!(
            watch.receive(10, &mut Vec::new(), LONG),
            Err(FetchError::Api(ApiError::BadResponse))
        ));
    }

    #[test]
    fn a_pause_ends_early_on_an_interruption_and_otherwise_runs_out() {
        let mut watch = fed(vec![end(), Message::Interrupted]);
        assert_eq!(watch.pause(LONG), Paced::Interrupted);
        let mut watch = quiet();
        assert_eq!(watch.pause(Duration::from_millis(1)), Paced::Elapsed);
        assert!(!watch.interrupted());
        watch.sender().send(Message::Interrupted).unwrap();
        assert!(watch.interrupted());
    }
}
