//! The session graph: state that outlives a request.
//!
//! A gateway request opens a [`Handle`] for its session. The handle carries the
//! facts the pipeline reads (taint, data classes, scores, budgets, signals),
//! labels new content by where it came from, charges the budget for each tool
//! call before the pipeline decides it, and writes what was learned back to
//! Postgres. When Postgres cannot be reached the handle says so, and tool calls
//! are refused rather than decided on facts that may be missing.

pub mod envelope;
mod extract;
mod handle;
pub mod ladder;
pub mod links;
pub mod rules;

pub use envelope::{Clause, Envelope};
pub use extract::{norm, targets, task_tags};
pub use handle::{Breach, Handle, SessionManager, Settled, Ticket, UNAVAILABLE_CODE};
pub use links::{
    strip as strip_links, valid_entry as valid_link_entry, LinkHold, LinkMode, LinkPolicy, Stripped,
};
