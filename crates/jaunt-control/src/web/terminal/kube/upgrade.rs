use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use axum::body::Bytes;
use axum::http::{Method, Request, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::Empty;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use jaunt_kube::{
    IMPERSONATE_USER, KubeUser, UPGRADE_KEY_BYTES, UpgradeError, UpgradeRefusal, V5_PROTOCOL,
    check_upgrade, exec_path,
};
use rustls::AlertDescription;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;

use super::dial::KubeDial;
use crate::web::terminal::live::End;

pub(crate) const SHELL_COMMAND: [&str; 3] = [
    "/bin/sh",
    "-c",
    "if command -v bash >/dev/null 2>&1; then exec bash; fi; exec sh",
];
pub(crate) const USER_AGENT: &str = concat!("jaunt-web/", env!("CARGO_PKG_VERSION"));
const MAX_ANSWER_HEAD_BYTES: usize = 16 * 1024;

struct Heard<T> {
    inner: T,
    heard: Arc<AtomicBool>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Heard<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(polled, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.heard.store(true, Ordering::Relaxed);
        }
        polled
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Heard<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct Driver(JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) struct Exec<'a> {
    pub(crate) namespace: &'a str,
    pub(crate) pod: &'a str,
    pub(crate) container: Option<&'a str>,
    pub(crate) kube_user: Option<&'a KubeUser>,
    pub(crate) key: [u8; UPGRADE_KEY_BYTES],
}

pub(crate) struct Switched {
    pub(crate) dial: KubeDial,
    pub(crate) leftover: Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Failed {
    pub(crate) end: End,
    pub(crate) detail: &'static str,
}

const fn failed(end: End, detail: &'static str) -> Failed {
    Failed { end, detail }
}

pub(crate) const fn refusal_end(refusal: UpgradeRefusal) -> End {
    match refusal {
        UpgradeRefusal::ClusterDenied => End::ClusterDenied,
        UpgradeRefusal::TargetGone => End::NotFound,
        UpgradeRefusal::ExecFailed => End::ExecFailed,
        UpgradeRefusal::Limit => End::TooManyRequests,
        UpgradeRefusal::Unavailable => End::Unavailable,
    }
}

const fn tls_end(error: &rustls::Error) -> End {
    match error {
        rustls::Error::AlertReceived(
            AlertDescription::BadCertificate
            | AlertDescription::UnknownCA
            | AlertDescription::CertificateRequired
            | AlertDescription::AccessDenied,
        ) => End::Denied,
        _ => End::Unavailable,
    }
}

pub(crate) fn unanswered_end(error: &(dyn std::error::Error + 'static), heard: bool) -> End {
    if heard {
        return End::Unavailable;
    }
    let mut cause = Some(error);
    while let Some(current) = cause {
        if let Some(tls) = current.downcast_ref::<rustls::Error>() {
            return tls_end(tls);
        }
        if let Some(hyper) = current.downcast_ref::<hyper::Error>()
            && hyper.is_incomplete_message()
        {
            return End::Denied;
        }
        if let Some(io) = current.downcast_ref::<io::Error>() {
            if let Some(tls) = io
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            {
                return tls_end(tls);
            }
            if io.kind() == io::ErrorKind::UnexpectedEof {
                return End::Denied;
            }
        }
        cause = current.source();
    }
    End::Unavailable
}

fn upgrade_request(host: &str, path: &str, exec: &Exec<'_>) -> Option<Request<Empty<Bytes>>> {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(header::HOST, host)
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, STANDARD.encode(exec.key))
        .header(header::SEC_WEBSOCKET_PROTOCOL, V5_PROTOCOL);
    if let Some(user) = exec.kube_user {
        builder = builder.header(IMPERSONATE_USER, user.as_str());
    }
    builder.body(Empty::new()).ok()
}

pub(crate) async fn switch(dial: KubeDial, exec: &Exec<'_>) -> Result<Switched, Failed> {
    let path = exec_path(exec.namespace, exec.pod, exec.container, &SHELL_COMMAND)
    .map_err(|err| {
        tracing::error!(target: "jaunt::web", error = %err, "the exec path of a web kube terminal could not be built");
        failed(End::Unavailable, "exec_path")
    })?;
    let request = upgrade_request(dial.host(), &path, exec).ok_or_else(|| {
        tracing::error!(target: "jaunt::web", "the exec upgrade request of a web kube terminal could not be built");
        failed(End::Unavailable, "exec_request")
    })?;
    let heard = Arc::new(AtomicBool::new(false));
    let io = TokioIo::new(Heard {
        inner: dial,
        heard: Arc::clone(&heard),
    });
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(MAX_ANSWER_HEAD_BYTES)
        .handshake::<_, Empty<Bytes>>(io)
        .await
        .map_err(|err| {
            tracing::debug!(target: "jaunt::web", error = %err, "the http connection to a cluster agent could not start");
            failed(End::Unavailable, "exec_connection")
        })?;
    let driver = Driver(tokio::spawn(async move {
        if let Err(err) = connection.with_upgrades().await {
            tracing::debug!(target: "jaunt::web", error = %err, "the http connection to a cluster agent ended");
        }
    }));
    let response = sender.send_request(request).await.map_err(|err| {
        let end = unanswered_end(&err, heard.load(Ordering::Relaxed));
        tracing::debug!(
            target: "jaunt::web",
            error = %err,
            "a cluster agent gave no answer to an exec upgrade"
        );
        failed(end, "exec_unanswered")
    })?;
    match check_upgrade(response.status(), response.headers(), &exec.key) {
        Ok(_) => {}
        Err(UpgradeError::Refused(refusal)) => {
            let detail = match refusal {
                UpgradeRefusal::Limit => "api_limit",
                _ => "exec_refused",
            };
            return Err(failed(refusal_end(refusal), detail));
        }
        Err(err) => {
            tracing::info!(
                target: "jaunt::web",
                reason = %err,
                "a cluster answered an exec upgrade outside the websocket protocol"
            );
            return Err(failed(End::NodeViolation, "exec_answer"));
        }
    }
    let upgraded = hyper::upgrade::on(response).await.map_err(|err| {
        tracing::debug!(target: "jaunt::web", error = %err, "the exec upgrade of a web kube terminal did not finish");
        failed(End::Unavailable, "exec_switch")
    })?;
    let parts = upgraded
        .downcast::<TokioIo<Heard<KubeDial>>>()
        .map_err(|_| {
            tracing::error!(target: "jaunt::web", "the upgraded exec connection is not the dialled one");
            failed(End::Unavailable, "exec_switch")
        })?;
    drop(driver);
    Ok(Switched {
        dial: parts.io.into_inner().inner,
        leftover: parts.read_buf,
    })
}

#[cfg(test)]
mod tests {
    use std::io;

    use jaunt_kube::UpgradeRefusal;
    use rustls::AlertDescription;

    use super::{refusal_end, unanswered_end};
    use crate::web::terminal::live::End;

    #[test]
    fn an_answer_the_cluster_refused_names_the_refusal_by_its_status_only() {
        for (refusal, end) in [
            (UpgradeRefusal::ClusterDenied, End::ClusterDenied),
            (UpgradeRefusal::TargetGone, End::NotFound),
            (UpgradeRefusal::ExecFailed, End::ExecFailed),
            (UpgradeRefusal::Limit, End::TooManyRequests),
            (UpgradeRefusal::Unavailable, End::Unavailable),
        ] {
            assert_eq!(refusal_end(refusal), end, "{refusal:?}");
        }
    }

    #[test]
    fn no_answer_is_a_denial_only_for_a_refusing_alert_or_an_end_before_any_byte() {
        let alert = |description| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(description),
            )
        };
        for (error, heard, expected) in [
            (alert(AlertDescription::BadCertificate), false, End::Denied),
            (alert(AlertDescription::UnknownCA), false, End::Denied),
            (
                alert(AlertDescription::CertificateRequired),
                false,
                End::Denied,
            ),
            (alert(AlertDescription::AccessDenied), false, End::Denied),
            (
                alert(AlertDescription::InternalError),
                false,
                End::Unavailable,
            ),
            (
                alert(AlertDescription::HandshakeFailure),
                false,
                End::Unavailable,
            ),
            (
                alert(AlertDescription::AccessDenied),
                true,
                End::Unavailable,
            ),
            (
                io::Error::new(io::ErrorKind::UnexpectedEof, "closed"),
                false,
                End::Denied,
            ),
            (
                io::Error::new(io::ErrorKind::UnexpectedEof, "closed"),
                true,
                End::Unavailable,
            ),
            (
                io::Error::new(io::ErrorKind::ConnectionReset, "reset"),
                false,
                End::Unavailable,
            ),
        ] {
            assert_eq!(unanswered_end(&error, heard), expected, "{error:?} {heard}");
        }
    }
}
