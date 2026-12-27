//! Provider-neutral canonical events and the canonical form of tool arguments.
//!
//! Every provider adapter turns wire formats into these types, and everything
//! downstream (detection, session graph, policy, audit) only sees these types.

mod args;
mod context;
mod event;

pub use args::{parse_strict, CanonicalArgs, SchemaError};
pub use context::{
    signals, Approval, Budgets, PrincipalInfo, Scores, SessionFacts, PARTLY_CHECKED,
};
pub use event::{
    Event, EventKind, EventMeta, Message, PrincipalId, Role, Source, TenantId, ToolCall, ToolResult,
};
