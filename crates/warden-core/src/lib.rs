//! AgentWarden core: the platform-neutral pieces shared by every component.
//! - `event`: the normalized, structured audit event schema
//! - `audit`: append-only, hash-chained audit log with live subscription
//! - `policy`: filesystem / network / gateway policy model and decisions
//! - `platform`: the traits each OS backend implements (isolation + monitoring)
//! - `pricing`: model price table for the AI API gateway
//! - `humanize`: plain-language sentences for audit events
pub mod audit;
pub mod event;
pub mod humanize;
pub mod hz_agents;
pub mod hz_changes;
pub mod hz_lab;
pub mod hz_mcp;
pub mod hz_setup;
pub mod platform;
pub mod policy;
pub mod pricing;

pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn short_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..10].to_string()
}
