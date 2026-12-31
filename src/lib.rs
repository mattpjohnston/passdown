#![forbid(unsafe_code)]

pub mod audit_md;
pub mod draft;
pub mod git_tree;
pub mod guards;
pub mod handover;
pub mod hook_input;
pub mod hooks;
pub mod mcp;
pub mod note;
pub mod open_hub;
pub mod pr_check;
pub mod project;
pub mod recall;
pub mod receipts;
pub mod render;
pub mod sanitize;
pub mod secrets;
pub mod section;
pub mod self_test;
pub mod share;
pub mod store;
pub mod symbol;
pub mod truth_check;

pub use hook_input::{
    parse_hook_payload, read_bounded, HookEnvelope, HookInputError, DEFAULT_MAX_HOOK_BYTES,
};
