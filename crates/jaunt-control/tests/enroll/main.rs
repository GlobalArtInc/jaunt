mod access_review;
mod admin;
mod agent_events;
mod audit;
mod audit_events;
mod authorize;
mod authorize_checks;
mod ca_rotation;
mod child_sessions;
mod client_api;
mod enroll;
mod flow;
mod host_accounts;
mod issuance_service;
mod issuance_support;
mod issuance_x509;
mod join_token;
mod join_token_services;
mod recording_support;
mod recordings;
mod recordings_s3;
mod renew;
mod revoke;
mod route;
mod serve;
mod service_sessions;
mod service_support;
mod services;
mod session_http;
mod session_support;
mod subject_key;
mod support;
mod sweep;
mod trust;
mod web_access;
mod web_admin_resources;
mod web_enrolments;
mod web_guard;
mod web_join_tokens;
mod web_kube_dial;
mod web_nodes;
mod web_recordings;
mod web_resource_guard;
mod web_resources;
mod web_service_rejections;
mod web_sessions;
mod web_signed;
mod web_support;
mod web_terminal;
mod web_terminal_v2;
mod web_tokens;

#[allow(dead_code)]
#[path = "../login/provider.rs"]
mod provider;

#[path = "../login/sign_hook.rs"]
mod sign_hook;
