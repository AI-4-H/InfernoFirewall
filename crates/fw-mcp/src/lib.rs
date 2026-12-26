//! An MCP client for the firewall's gateway: Streamable HTTP only.
//!
//! What it does and does not do:
//!
//! * One JSON-RPC request per POST (no batching), answered as JSON or as an
//!   event stream; `Mcp-Session-Id` and `MCP-Protocol-Version` are handled, a
//!   session the server forgot (404) is re-established once.
//! * The credential for a server is set on every request to that server and
//!   nowhere else. Redirects are not followed, so it cannot be sent to a host
//!   the operator did not configure. The agent's own API key never reaches
//!   this crate.
//! * Every address is checked before connecting, a name's when it resolves
//!   (`fw-netguard`): never instance metadata, and no private address when the
//!   operator says so.
//! * Responses are size-capped and time-limited.
//! * Not built: stdio and the older HTTP+SSE transport, server-to-client
//!   requests (sampling, elicitation, roots), resumable streams, and the
//!   standalone GET stream for server notifications.

mod client;
mod hub;
mod sse;

pub use client::{CallResult, Client, McpError, ServerSpec, SUPPORTED_VERSIONS};
pub use hub::{Hub, HubConfig};
