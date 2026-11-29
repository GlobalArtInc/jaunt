use std::collections::BTreeSet;

use reqwest::Method;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::admin::{AdminContext, AdminError, command_refusal, signed_exchange};
use crate::admin_input::{Query, is_cursor};
use crate::client::ApiError;

pub const MAX_PAGES: usize = 64;

pub type Body = Zeroizing<Vec<u8>>;

pub fn call(
    context: &AdminContext<'_>,
    method: Method,
    target: &str,
    body: Vec<u8>,
) -> Result<Body, AdminError> {
    let (status, reply) = signed_exchange(context, method, target, body)?;
    let reply = Zeroizing::new(reply);
    if (200..300).contains(&status) {
        Ok(reply)
    } else {
        Err(command_refusal(status, &reply))
    }
}

pub fn get(context: &AdminContext<'_>, target: &str) -> Result<Body, AdminError> {
    call(context, Method::GET, target, Vec::new())
}

pub fn parse_json(body: &[u8]) -> Result<Value, AdminError> {
    serde_json::from_slice(body).map_err(|_| AdminError::Api(ApiError::BadResponse))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    Limit,
    Pages,
}

pub struct Listing {
    pub value: Value,
    pub raw: Option<Body>,
    pub more: Option<Cut>,
}

impl Listing {
    pub fn rows(&self, key: &str) -> &[Value] {
        self.value
            .get(key)
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Paging<'a> {
    pub rows_key: &'a str,
    pub next_key: &'a str,
    pub cursor_param: &'static str,
}

impl<'a> Paging<'a> {
    pub const fn standard(rows_key: &'a str) -> Paging<'a> {
        Paging {
            rows_key,
            next_key: "next",
            cursor_param: "cursor",
        }
    }
}

pub fn list(
    context: &AdminContext<'_>,
    path: &str,
    query: &Query,
    key: &str,
    page_max: usize,
    limit: usize,
) -> Result<Listing, AdminError> {
    list_paged(context, path, query, Paging::standard(key), page_max, limit)
}

pub fn list_paged(
    context: &AdminContext<'_>,
    path: &str,
    query: &Query,
    paging: Paging<'_>,
    page_max: usize,
    limit: usize,
) -> Result<Listing, AdminError> {
    list_kept(context, path, query, paging, page_max, limit, None)
}

pub fn list_kept(
    context: &AdminContext<'_>,
    path: &str,
    query: &Query,
    paging: Paging<'_>,
    page_max: usize,
    limit: usize,
    keep: Option<&dyn Fn(&Value) -> bool>,
) -> Result<Listing, AdminError> {
    let key = paging.rows_key;
    let bad = || AdminError::Api(ApiError::BadResponse);
    let mut rows: Vec<Value> = Vec::new();
    let mut first: Option<(Value, Body)> = None;
    let mut cursor: Option<String> = None;
    let mut last_next: Option<String> = None;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut pages = 0;
    let mut trimmed = false;
    let mut page_cap = false;
    let mut left_out = false;
    loop {
        let remaining = limit - rows.len();
        let size = match keep {
            Some(_) => page_max,
            None => remaining.min(page_max),
        };
        let page_query = query
            .clone()
            .with("limit", size.to_string())
            .with_some(paging.cursor_param, cursor.clone());
        let target = format!("{path}{}", page_query.suffix());
        let body = get(context, &target)?;
        let value = parse_json(&body)?;
        let page_rows = value
            .get(key)
            .and_then(Value::as_array)
            .ok_or_else(bad)?
            .clone();
        let fetched = page_rows.len();
        let page_rows: Vec<Value> = match keep {
            Some(keep) => page_rows.into_iter().filter(|row| keep(row)).collect(),
            None => page_rows,
        };
        left_out |= page_rows.len() < fetched;
        let next = match value.get(paging.next_key) {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) if is_cursor(text) => {
                if seen.contains(text) {
                    return Err(AdminError::CursorLoop);
                }
                Some(text.clone())
            }
            Some(_) => return Err(bad()),
        };
        pages += 1;
        if page_rows.len() > remaining {
            trimmed = true;
        }
        rows.extend(page_rows.into_iter().take(remaining));
        if first.is_none() {
            first = Some((value, body));
        }
        last_next.clone_from(&next);
        match next {
            Some(next) if rows.len() < limit && pages < MAX_PAGES => {
                seen.insert(next.clone());
                cursor = Some(next);
            }
            Some(_) if rows.len() < limit => {
                page_cap = true;
                break;
            }
            _ => break,
        }
    }
    let (mut value, body) = first.ok_or_else(bad)?;
    let more = if page_cap {
        Some(Cut::Pages)
    } else if last_next.is_some() || trimmed {
        Some(Cut::Limit)
    } else {
        None
    };
    if pages == 1 && !trimmed && !left_out {
        return Ok(Listing {
            value,
            raw: Some(body),
            more,
        });
    }
    if let Some(object) = value.as_object_mut() {
        object.insert(key.to_owned(), Value::Array(rows));
        let next = if trimmed {
            Value::Null
        } else {
            last_next.map_or(Value::Null, Value::String)
        };
        object.insert(paging.next_key.to_owned(), next);
    }
    Ok(Listing {
        value,
        raw: None,
        more,
    })
}
