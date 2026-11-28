use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;

use crate::control::Control;
use crate::http::json_response;

use super::admin_common::not_found;
use super::admin_principal::AdminPrincipal;
use super::route_limits::LimitedRoute;
use super::session::{NodesApprove, RequireAdmin, WebSession};

const PIN_PREFIX: &str = "sha256:";
const PEM_LINE_LEN: usize = 64;
const PEM_CONTENT_TYPE: &str = "application/x-pem-file";
const DB_CLIENT_FILE: &str = "attachment; filename=\"jaunt-db-client-ca.pem\"";

#[derive(Serialize)]
struct AddConfigBody {
    server: String,
    ca_pin: String,
    services_domain: Option<String>,
    apt_repo: Option<String>,
}

pub(crate) fn ca_pin(control: &Control) -> String {
    format!("{PIN_PREFIX}{}", control.internal_ca.root_sha256_hex())
}

pub(crate) async fn show(State(control): State<Control>, session: WebSession) -> Response {
    if let Err(limited) = control.web.route_limits.admit(
        &control,
        LimitedRoute::AddConfig,
        &AdminPrincipal::WebSession(session).actor(),
    ) {
        return limited.into_response();
    }
    add_config(&control)
}

pub(crate) async fn admin_show(
    State(control): State<Control>,
    admin: RequireAdmin<NodesApprove>,
) -> Response {
    if let Err(limited) = control.web.route_limits.admit(
        &control,
        LimitedRoute::AdminAddConfig,
        &admin.principal.actor(),
    ) {
        return limited.into_response();
    }
    add_config(&control)
}

fn add_config(control: &Control) -> Response {
    json_response(
        StatusCode::OK,
        &AddConfigBody {
            server: control.public_origin().to_owned(),
            ca_pin: ca_pin(control),
            services_domain: control
                .services_domain
                .as_ref()
                .map(|domain| domain.as_str().to_owned()),
            apt_repo: None,
        },
    )
}

pub(crate) fn pem_certificate(der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(PEM_LINE_LEN) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

pub(crate) async fn db_client_roots(
    State(control): State<Control>,
    admin: RequireAdmin<NodesApprove>,
) -> Response {
    if let Err(limited) = control.web.route_limits.admit(
        &control,
        LimitedRoute::DbClientRoots,
        &admin.principal.actor(),
    ) {
        return limited.into_response();
    }
    let Some(slot) = control.db_client() else {
        return not_found();
    };
    let pem: String = slot
        .roots
        .iter()
        .map(|root| pem_certificate(&root.certificate_der))
        .collect();
    if pem.is_empty() {
        return not_found();
    }
    let mut response = Response::new(Body::from(pem));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PEM_CONTENT_TYPE),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static(DB_CLIENT_FILE),
    );
    response
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    use super::pem_certificate;

    #[test]
    fn a_pem_certificate_wraps_base64_at_sixty_four_characters() {
        let der: Vec<u8> = (0..=255).collect();
        let pem = pem_certificate(&der);
        let lines: Vec<&str> = pem.lines().collect();
        assert_eq!(lines.first(), Some(&"-----BEGIN CERTIFICATE-----"));
        assert_eq!(lines.last(), Some(&"-----END CERTIFICATE-----"));
        let body = &lines[1..lines.len() - 1];
        assert!(body[..body.len() - 1].iter().all(|line| line.len() == 64));
        assert!(body.last().unwrap().len() <= 64);
        assert_eq!(STANDARD.decode(body.concat()).unwrap(), der);
        assert!(pem.ends_with("-----END CERTIFICATE-----\n"));
    }
}
