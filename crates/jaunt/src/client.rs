use std::io::{self, Read};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use jaunt_proto::{
    ADMIN_CERTIFICATE_HEADER, CLIENT_CONFIG_V2_PATH, CONTENT_DIGEST_HEADER, ClientConfig,
    ClientConfigV2, ErrorBody, FinishRequest, FinishResponse, NodeList, SERVICES_PATH,
    SIGNATURE_HEADER, SIGNATURE_INPUT_HEADER, ServiceList, StartRequest, StartResponse,
    WhoamiResponse, X509_CERTIFICATES_PATH, X509CertificateRequest, X509CertificateResponse,
};
use reqwest::Method;
use reqwest::blocking::{Client, RequestBuilder};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use reqwest::redirect::Policy;
use serde::Serialize;
use serde::de::DeserializeOwned;
use url::Url;

use crate::admin_signature::SignedHeaders;
use crate::secret::Secret;
use crate::server_url::ServerUrl;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_BODY_BYTES: u64 = 1024 * 1024;

const JSON: &str = "application/json";
const START_PATH: &str = "/v1/login/start";
const FINISH_PATH: &str = "/v1/login/finish";
const WHOAMI_PATH: &str = "/v1/whoami";
const CLIENT_CONFIG_PATH: &str = "/v1/client-config";
const NODES_PATH: &str = "/v1/nodes";
const READ_CHUNK_BYTES: usize = 8192;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const MAX_ERROR_STREAM_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerCode {
    InvalidGrant,
    Busy,
    NotConfigured,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ApiError {
    #[error("cannot set up the HTTP client")]
    ClientSetup,
    #[error("the request to the server timed out")]
    TimedOut,
    #[error("cannot connect to the server (check the address and its TLS certificate)")]
    Connect,
    #[error("the request to the server failed")]
    Transport,
    #[error("the sign-in request is no longer valid, run `jaunt login` again")]
    InvalidGrant,
    #[error("the server is busy, try again")]
    Busy,
    #[error("the server has no SSH gateway configured")]
    NotConfigured,
    #[error(
        "the server does not accept this sign-in (expired or revoked), run `jaunt login` again"
    )]
    Unauthorized,
    #[error("the server rejected the request (HTTP {status})")]
    Rejected { status: u16 },
    #[error("the server's response is too large")]
    BodyTooLarge,
    #[error("the server sent a response that cannot be understood")]
    BadResponse,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    Head { status: u16, length: Option<u64> },
    Data(Vec<u8>),
    End,
    Failed(ApiError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchedConfig {
    V2(ClientConfigV2),
    V1(ClientConfig),
}

pub fn is_missing_route(err: ApiError) -> bool {
    matches!(err, ApiError::Rejected { status: 404 | 405 })
}

pub struct ApiClient {
    http: Client,
    server: ServerUrl,
    deadline: Duration,
}

impl ApiClient {
    pub fn new(server: &ServerUrl) -> Result<ApiClient, ApiError> {
        let mut builder = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(Policy::none())
            .use_rustls_tls();
        if server.is_plain_http() {
            builder = builder.no_proxy();
        }
        let http = builder.build().map_err(|_| ApiError::ClientSetup)?;
        Ok(ApiClient {
            http,
            server: server.clone(),
            deadline: TOTAL_TIMEOUT,
        })
    }

    pub fn with_deadline(mut self, deadline: Duration) -> ApiClient {
        self.deadline = deadline;
        self
    }

    pub fn start(&self, request: &StartRequest) -> Result<StartResponse, ApiError> {
        self.post(START_PATH, request)
    }

    pub fn finish(&self, request: &FinishRequest) -> Result<FinishResponse, ApiError> {
        self.post(FINISH_PATH, request)
    }

    pub fn whoami(&self, token: &Secret) -> Result<WhoamiResponse, ApiError> {
        self.get_with_token(WHOAMI_PATH, token)
    }

    pub fn nodes(&self, token: &Secret) -> Result<NodeList, ApiError> {
        self.get_with_token(NODES_PATH, token)
    }

    pub fn endpoint_url(&self, path: &str) -> Result<Url, ApiError> {
        Url::parse(&self.server.endpoint(path)).map_err(|_| ApiError::Transport)
    }

    pub fn get_signed<T: DeserializeOwned>(
        &self,
        url: Url,
        signed: &SignedHeaders,
    ) -> Result<T, ApiError> {
        let header = |value: &str| HeaderValue::from_str(value).map_err(|_| ApiError::Transport);
        let request = self
            .http
            .get(url)
            .header(ACCEPT, JSON)
            .header(ADMIN_CERTIFICATE_HEADER, header(&signed.certificate)?)
            .header(CONTENT_DIGEST_HEADER, header(&signed.content_digest)?)
            .header(SIGNATURE_INPUT_HEADER, header(&signed.signature_input)?)
            .header(SIGNATURE_HEADER, header(&signed.signature)?);
        self.call(request)
    }

    pub fn exchange_signed(
        &self,
        method: Method,
        url: Url,
        signed: &SignedHeaders,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        let header = |value: &str| HeaderValue::from_str(value).map_err(|_| ApiError::Transport);
        let mut request = self
            .http
            .request(method, url)
            .header(ACCEPT, JSON)
            .header(ADMIN_CERTIFICATE_HEADER, header(&signed.certificate)?)
            .header(CONTENT_DIGEST_HEADER, header(&signed.content_digest)?)
            .header(SIGNATURE_INPUT_HEADER, header(&signed.signature_input)?)
            .header(SIGNATURE_HEADER, header(&signed.signature)?);
        if !body.is_empty() {
            request = request.header(CONTENT_TYPE, JSON).body(body);
        }
        self.exchange(request)
    }

    pub fn deliver_signed(
        &self,
        url: Url,
        signed: &SignedHeaders,
        accept: &'static str,
        mut deliver: impl FnMut(Delivery) -> bool + Send + 'static,
    ) -> Result<(), ApiError> {
        let header = |value: &str| HeaderValue::from_str(value).map_err(|_| ApiError::Transport);
        let request = self
            .http
            .get(url)
            .header(ACCEPT, accept)
            .header(ADMIN_CERTIFICATE_HEADER, header(&signed.certificate)?)
            .header(CONTENT_DIGEST_HEADER, header(&signed.content_digest)?)
            .header(SIGNATURE_INPUT_HEADER, header(&signed.signature_input)?)
            .header(SIGNATURE_HEADER, header(&signed.signature)?)
            .timeout(self.deadline);
        thread::Builder::new()
            .name("jaunt-http".to_owned())
            .spawn(move || stream(request, &mut deliver))
            .map(drop)
            .map_err(|_| ApiError::Transport)
    }

    pub fn exchange_with_token(
        &self,
        path: &str,
        token: &Secret,
    ) -> Result<(u16, Vec<u8>), ApiError> {
        let mut bearer = HeaderValue::from_str(&format!("Bearer {}", token.expose()))
            .map_err(|_| ApiError::Unauthorized)?;
        bearer.set_sensitive(true);
        let request = self
            .http
            .get(self.server.endpoint(path))
            .header(ACCEPT, JSON)
            .header(AUTHORIZATION, bearer);
        self.exchange(request)
    }

    pub fn client_config(&self) -> Result<ClientConfig, ApiError> {
        let request = self
            .http
            .get(self.server.endpoint(CLIENT_CONFIG_PATH))
            .header(ACCEPT, JSON);
        self.call(request)
    }

    pub fn client_config_v2(&self, token: &Secret) -> Result<FetchedConfig, ApiError> {
        match self.fetch_client_config_v2(token) {
            Ok(config) => Ok(FetchedConfig::V2(config)),
            Err(err) if is_missing_route(err) => self.client_config().map(FetchedConfig::V1),
            Err(err) => Err(err),
        }
    }

    pub fn fetch_client_config_v2(&self, token: &Secret) -> Result<ClientConfigV2, ApiError> {
        self.get_with_token(CLIENT_CONFIG_V2_PATH, token)
    }

    pub fn services(&self, token: &Secret) -> Result<ServiceList, ApiError> {
        self.get_with_token(SERVICES_PATH, token)
    }

    pub fn issue_x509(
        &self,
        token: &Secret,
        request: &X509CertificateRequest,
    ) -> Result<X509CertificateResponse, ApiError> {
        let bytes = serde_json::to_vec(request).map_err(|_| ApiError::Transport)?;
        let request = self
            .http
            .post(self.server.endpoint(X509_CERTIFICATES_PATH))
            .header(ACCEPT, JSON)
            .header(CONTENT_TYPE, JSON)
            .header(AUTHORIZATION, bearer(token)?)
            .body(bytes);
        self.call(request)
    }

    fn get_with_token<T: DeserializeOwned>(
        &self,
        path: &str,
        token: &Secret,
    ) -> Result<T, ApiError> {
        let request = self
            .http
            .get(self.server.endpoint(path))
            .header(ACCEPT, JSON)
            .header(AUTHORIZATION, bearer(token)?);
        self.call(request)
    }

    fn post<B: Serialize, T: DeserializeOwned>(&self, path: &str, body: &B) -> Result<T, ApiError> {
        let bytes = serde_json::to_vec(body).map_err(|_| ApiError::Transport)?;
        let request = self
            .http
            .post(self.server.endpoint(path))
            .header(ACCEPT, JSON)
            .header(CONTENT_TYPE, JSON)
            .body(bytes);
        self.call(request)
    }

    fn exchange(&self, request: RequestBuilder) -> Result<(u16, Vec<u8>), ApiError> {
        let deadline = Instant::now()
            .checked_add(self.deadline)
            .ok_or(ApiError::TimedOut)?;
        let request = request.timeout(self.deadline);
        let (results, inbox) = mpsc::channel();
        thread::Builder::new()
            .name("jaunt-http".to_owned())
            .spawn(move || drop(results.send(fetch(request, deadline))))
            .map_err(|_| ApiError::Transport)?;
        match inbox.recv_timeout(self.deadline) {
            Ok(outcome) => outcome,
            Err(RecvTimeoutError::Timeout) => Err(ApiError::TimedOut),
            Err(RecvTimeoutError::Disconnected) => Err(ApiError::Transport),
        }
    }

    fn call<T: DeserializeOwned>(&self, request: RequestBuilder) -> Result<T, ApiError> {
        let (status, body) = self.exchange(request)?;
        if (200..300).contains(&status) {
            serde_json::from_slice(&body).map_err(|_| ApiError::BadResponse)
        } else {
            Err(error_for(status, &body))
        }
    }
}

fn bearer(token: &Secret) -> Result<HeaderValue, ApiError> {
    let mut value = HeaderValue::from_str(&format!("Bearer {}", token.expose()))
        .map_err(|_| ApiError::Unauthorized)?;
    value.set_sensitive(true);
    Ok(value)
}

fn send_failure(err: &reqwest::Error) -> ApiError {
    if err.is_timeout() {
        ApiError::TimedOut
    } else if err.is_connect() {
        ApiError::Connect
    } else {
        ApiError::Transport
    }
}

fn stream(request: RequestBuilder, deliver: &mut dyn FnMut(Delivery) -> bool) {
    let mut response = match request.send() {
        Ok(response) => response,
        Err(err) => {
            deliver(Delivery::Failed(send_failure(&err)));
            return;
        }
    };
    let status = response.status().as_u16();
    let head = Delivery::Head {
        status,
        length: response.content_length(),
    };
    if !deliver(head) {
        return;
    }
    let mut budget = if (200..300).contains(&status) {
        u64::MAX
    } else {
        MAX_ERROR_STREAM_BYTES
    };
    let mut chunk = vec![0_u8; STREAM_CHUNK_BYTES];
    loop {
        if budget == 0 {
            deliver(Delivery::End);
            return;
        }
        let next = match response.read(&mut chunk) {
            Ok(0) => {
                deliver(Delivery::End);
                return;
            }
            Ok(count) => {
                budget = budget.saturating_sub(u64::try_from(count).unwrap_or(u64::MAX));
                Delivery::Data(chunk[..count].to_vec())
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                deliver(Delivery::Failed(ApiError::TimedOut));
                return;
            }
            Err(_) => {
                deliver(Delivery::Failed(ApiError::Transport));
                return;
            }
        };
        if !deliver(next) {
            return;
        }
    }
}

fn fetch(request: RequestBuilder, deadline: Instant) -> Result<(u16, Vec<u8>), ApiError> {
    let mut response = request.send().map_err(|err| send_failure(&err))?;
    let status = response.status().as_u16();
    if response
        .content_length()
        .is_some_and(|length| length > MAX_BODY_BYTES)
    {
        return Err(ApiError::BodyTooLarge);
    }
    let mut body = Vec::new();
    let mut chunk = [0_u8; READ_CHUNK_BYTES];
    loop {
        if Instant::now() >= deadline {
            return Err(ApiError::TimedOut);
        }
        match response.read(&mut chunk) {
            Ok(0) => return Ok((status, body)),
            Ok(count) => {
                body.extend_from_slice(&chunk[..count]);
                if u64::try_from(body.len()).is_ok_and(|length| length > MAX_BODY_BYTES) {
                    return Err(ApiError::BodyTooLarge);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) if err.kind() == io::ErrorKind::TimedOut => return Err(ApiError::TimedOut),
            Err(_) if Instant::now() >= deadline => return Err(ApiError::TimedOut),
            Err(_) => return Err(ApiError::Transport),
        }
    }
}

fn error_for(status: u16, body: &[u8]) -> ApiError {
    let code = match serde_json::from_slice::<ErrorBody>(body) {
        Ok(parsed) => match parsed.error.as_str() {
            "invalid_grant" => ServerCode::InvalidGrant,
            "busy" => ServerCode::Busy,
            "not_configured" => ServerCode::NotConfigured,
            _ => ServerCode::Other,
        },
        Err(_) => ServerCode::Other,
    };
    match (code, status) {
        (ServerCode::InvalidGrant, _) => ApiError::InvalidGrant,
        (ServerCode::Busy, _) => ApiError::Busy,
        (ServerCode::NotConfigured, 404) => ApiError::NotConfigured,
        (ServerCode::NotConfigured, _) => ApiError::Rejected { status },
        (ServerCode::Other, 401) => ApiError::Unauthorized,
        (ServerCode::Other, _) => ApiError::Rejected { status },
    }
}

#[cfg(test)]
mod tests {
    use super::{ApiError, error_for};

    #[test]
    fn server_error_codes_map_to_fixed_messages_and_unknown_text_is_never_echoed() {
        assert_eq!(
            error_for(400, br#"{"error":"invalid_grant"}"#),
            ApiError::InvalidGrant
        );
        assert_eq!(error_for(503, br#"{"error":"busy"}"#), ApiError::Busy);
        assert_eq!(error_for(401, b""), ApiError::Unauthorized);
        assert_eq!(
            error_for(500, br#"{"error":"server_error"}"#),
            ApiError::Rejected { status: 500 }
        );
        assert_eq!(
            error_for(400, br#"{"error":"<script>alert(1)</script>"}"#),
            ApiError::Rejected { status: 400 }
        );
        assert_eq!(
            error_for(502, b"<html>gateway</html>"),
            ApiError::Rejected { status: 502 }
        );
        assert!(
            ApiError::InvalidGrant
                .to_string()
                .contains("run `jaunt login` again")
        );
        assert_eq!(ApiError::Busy.to_string(), "the server is busy, try again");
        assert_eq!(
            error_for(404, br#"{"error":"not_configured"}"#),
            ApiError::NotConfigured
        );
        assert_eq!(
            error_for(500, br#"{"error":"not_configured"}"#),
            ApiError::Rejected { status: 500 }
        );
        assert_eq!(error_for(404, b""), ApiError::Rejected { status: 404 });
    }
}
