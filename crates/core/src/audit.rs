//! Small audit helper used by core HTTP handlers.
//!
//! Every audited core mutation publishes a bus event with source `"core"`
//! (payload fields plus an `actor`) and writes a corresponding log record with
//! target `"audit"`. Callers must never pass secrets (passwords, tokens, raw
//! API keys) in the payload.

use crate::bus::MessageBus;
use serde_json::{json, Value};

pub const AUDIT_TARGET: &str = "audit";
pub const CORE_SOURCE: &str = "core";

fn emit(
    bus: &MessageBus,
    level: log::Level,
    topic: &str,
    actor: &str,
    payload: Value,
) {
    let mut payload = payload;
    if let Value::Object(map) = &mut payload {
        map.insert("actor".to_string(), Value::String(actor.to_string()));
    } else {
        payload = json!({ "actor": actor, "data": payload });
    }

    let detail = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    bus.publish(CORE_SOURCE, topic, payload);

    match level {
        log::Level::Warn => {
            log::warn!(target: AUDIT_TARGET, "actor={} topic={} {}", actor, topic, detail)
        }
        _ => log::info!(target: AUDIT_TARGET, "actor={} topic={} {}", actor, topic, detail),
    }
}

/// Publish an info-level audit event and write a matching audit log line.
pub fn info(bus: &MessageBus, topic: &str, actor: &str, payload: Value) {
    emit(bus, log::Level::Info, topic, actor, payload);
}

/// Publish a warning-level audit event and write a matching audit warn log line.
pub fn warn(bus: &MessageBus, topic: &str, actor: &str, payload: Value) {
    emit(bus, log::Level::Warn, topic, actor, payload);
}
