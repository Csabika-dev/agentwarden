//! AgentWarden core: the platform-neutral pieces shared by every component.
//! - `event`: the normalized, structured audit event schema
//! - `audit`: append-only, hash-chained audit log with live subscription
//! - `auditcheck`: compares that log with the fingerprints kept in the system's own log
//! - `policy`: filesystem / network / gateway policy model and decisions
//! - `platform`: the traits each OS backend implements (isolation + monitoring)
//! - `pricing`: model price table for the AI API gateway
//! - `inject`: the prompt-injection scanner
//! - `chain`: the supply chain check's rules for the files AI tools load
//! - `decoy`: decoy keys (fake credentials in real formats) and how to find them in a text
//! - `deletes`: what a delete command would hit, from its text, and the sentence about it
//! - `envfile`: what a yes to reading a project's own `.env` covers, for the rest of a session
//! - `guard`: Guard mode's model of an AI tool's action, and how risky it is
//! - `lockdown`: the emergency stop's file and what may still run while it is on
//! - `anomaly`: what is normal for an AI tool in a project, and what is unusual there
//! - `netwatch`: reading network addresses however they are written, and which AI tool a connection belongs to
//! - `known_sites`: the sites AgentWarden can recognise a connection by, for the Connections page only
//! - `memory`: what security memory keeps about places where hidden instructions were found
//! - `mend`: messages of the AI tools that the JSON reader would refuse as a whole, made readable
//! - `review`: the question to a local model about an action, and the check of its answer
//! - `taskplan`: the permission plan of a task, made from the person's own request
//! - `publish`: commands that send a project somewhere or cannot be taken back outside this PC
//! - `ownfile`: reading AgentWarden's own files, where one that cannot be used is no missing one
//! - `packages`: the well-known packages of npm, PyPI and crates.io, and names that only look like one
//! - `runlater`: files that a program runs by itself later, or that change what an AI tool may do
//! - `secretscan`: finds keys and passwords in a text by their format
//! - `humanize`: plain-language sentences for audit events
pub mod anomaly;
pub mod audit;
pub mod auditcheck;
pub mod chain;
pub mod decoy;
pub mod deletes;
pub mod envfile;
pub mod event;
pub mod guard;
pub mod humanize;
pub mod hz_agents;
pub mod hz_changes;
pub mod hz_guard;
pub mod hz_integrations;
pub mod hz_light;
pub mod hz_localai;
pub mod hz_lab;
pub mod hz_mcp;
pub mod hz_setup;
pub mod hz_trust;
pub mod hz_update;
pub mod hz_anomaly;
pub mod hz_chain;
pub mod hz_health;
pub mod hz_lockdown;
pub mod hz_memory;
pub mod hz_netwatch;
pub mod hz_review;
pub mod hz_vault;
pub mod hz_decoy;
pub mod hz_runlater;
pub mod hz_publish;
pub mod hz_auditcheck;
pub mod inject;
pub mod known_sites;
pub mod lockdown;
pub mod netwatch;
pub mod ownfile;
pub mod packages;
pub mod memory;
pub mod mend;
pub mod platform;
pub mod policy;
pub mod publish;
pub mod secretscan;
pub mod review;
pub mod runlater;
pub mod taskplan;
pub mod pricing;
pub mod trust;

pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn short_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..10].to_string()
}
