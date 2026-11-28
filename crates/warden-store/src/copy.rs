//! Helpers for PostgreSQL text-format COPY. COPY avoids re-parsing a large
//! multi-row INSERT for every audit batch, which dominates small-response
//! audit throughput.

use chrono::{DateTime, Utc};
use serde_json::Value;
use uuid::Uuid;

pub(crate) const NULL: &str = "\\N";

pub(crate) fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out
}

pub(crate) fn text(value: &str) -> String {
    escape(value)
}

pub(crate) fn opt_text(value: Option<&str>) -> String {
    value.map(escape).unwrap_or_else(|| NULL.to_string())
}

pub(crate) fn opt_string(value: Option<&String>) -> String {
    opt_text(value.map(String::as_str))
}

pub(crate) fn timestamp(value: DateTime<Utc>) -> String {
    // PostgreSQL timestamptz has microsecond precision. Match SQLx's binary
    // encoding exactly so COPY rows and replay INSERTs share primary keys.
    value.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

pub(crate) fn opt_timestamp(value: Option<DateTime<Utc>>) -> String {
    value.map(timestamp).unwrap_or_else(|| NULL.to_string())
}

pub(crate) fn opt_uuid(value: Option<Uuid>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| NULL.to_string())
}

pub(crate) fn opt_ip(value: Option<std::net::IpAddr>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| NULL.to_string())
}

pub(crate) fn boolean(value: bool) -> &'static str {
    if value { "t" } else { "f" }
}

pub(crate) fn opt_i32(value: Option<i32>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| NULL.to_string())
}

pub(crate) fn opt_i64(value: Option<i64>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| NULL.to_string())
}

pub(crate) fn bytea(value: &[u8]) -> String {
    // `\x...` is the bytea input format; COPY text needs the backslash escaped.
    escape(&format!("\\x{}", hex::encode(value)))
}

pub(crate) fn json(value: &Value) -> String {
    escape(&value.to_string())
}

pub(crate) fn opt_json(value: Option<&Value>) -> String {
    value.map(json).unwrap_or_else(|| NULL.to_string())
}

pub(crate) fn uuid_array(value: Option<&Vec<Uuid>>) -> String {
    match value {
        Some(values) => {
            let joined = values
                .iter()
                .map(Uuid::to_string)
                .collect::<Vec<_>>()
                .join(",");
            format!("{{{joined}}}")
        }
        None => NULL.to_string(),
    }
}
