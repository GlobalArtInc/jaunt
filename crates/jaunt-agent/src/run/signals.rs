use std::io;

use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio_util::sync::CancellationToken;

pub struct AgentSignals {
    terminate: Signal,
    interrupt: Signal,
    hangup: Signal,
}

impl AgentSignals {
    pub fn install() -> io::Result<Self> {
        Ok(Self {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
            hangup: signal(SignalKind::hangup())?,
        })
    }

    pub async fn follow(mut self, shutdown: CancellationToken, reload: mpsc::Sender<()>) {
        let mut hangups = true;
        loop {
            tokio::select! {
                _ = self.terminate.recv() => break,
                _ = self.interrupt.recv() => break,
                received = self.hangup.recv(), if hangups => match received {
                    Some(()) => ask_reload(&reload),
                    None => hangups = false,
                },
            }
        }
        tracing::info!(target: "jaunt::agent", "shutting down");
        shutdown.cancel();
    }
}

fn ask_reload(reload: &mpsc::Sender<()>) {
    match reload.try_send(()) {
        Ok(()) | Err(TrySendError::Full(())) => {}
        Err(TrySendError::Closed(())) => tracing::debug!(
            target: "jaunt::agent",
            "SIGHUP arrived while the agent is not running; the configuration is not reloaded"
        ),
    }
}

#[cfg(test)]
mod tests {
    use rustix::process::{Signal, getpid, kill_process};
    use tokio::sync::{Mutex, mpsc};
    use tokio_util::sync::CancellationToken;

    use super::AgentSignals;
    use crate::testkit::soon;

    static OWN_SIGNALS: Mutex<()> = Mutex::const_new(());

    #[tokio::test]
    async fn sighup_asks_for_a_reload_and_does_not_stop_the_agent() {
        let _alone = OWN_SIGNALS.lock().await;
        let signals = AgentSignals::install().unwrap();
        let shutdown = CancellationToken::new();
        let (reload, mut requested) = mpsc::channel(1);
        let following = tokio::spawn(signals.follow(shutdown.clone(), reload));
        for _ in 0..2 {
            kill_process(getpid(), Signal::HUP).unwrap();
            soon("the reload request", requested.recv()).await.unwrap();
        }
        assert!(!shutdown.is_cancelled());
        assert!(!following.is_finished());
        following.abort();
    }

    async fn stops_on(signal: Signal) {
        let _alone = OWN_SIGNALS.lock().await;
        let signals = AgentSignals::install().unwrap();
        let shutdown = CancellationToken::new();
        let (reload, mut requested) = mpsc::channel(1);
        let following = tokio::spawn(signals.follow(shutdown.clone(), reload));
        kill_process(getpid(), signal).unwrap();
        soon("the shutdown", shutdown.cancelled()).await;
        soon("the signal task to end", following).await.unwrap();
        assert!(requested.try_recv().is_err());
    }

    #[tokio::test]
    async fn sigterm_stops_the_agent() {
        stops_on(Signal::TERM).await;
    }

    #[tokio::test]
    async fn sigint_stops_the_agent() {
        stops_on(Signal::INT).await;
    }
}
