//! Tamper-evident audit log for the firewall.
//!
//! * [`record`]: the audit record, its canonical encoding and hash.
//! * [`writer`]: the group-commit appender that builds the per-node hash chain.
//! * [`checkpoint`]: Ed25519-signed chain heads.
//! * [`verify`]: recompute the chain and check it against the checkpoints.
//! * [`replay`]: decide recorded requests again and compare verdicts.
//! * [`export`]: at-least-once delivery to a webhook or syslog (operator-level).
//! * [`sinks`]: per-tenant export sinks: filters, formats, destinations, worker.

pub mod checkpoint;
pub mod export;
mod notice;
pub mod record;
pub mod replay;
mod rows;
pub mod sinks;
pub mod verify;
pub mod writer;

pub use checkpoint::{spawn_checkpointer, write_checkpoints, Signer};
pub use export::{spawn_exporter, ExportConfig, ExportStats, SyslogSink, WebhookSink};
pub use record::{now_micros, parse_time, rfc3339, Record, Sealed, GENESIS};
pub use replay::{decision_facts, PolicyOutcome, Replay, ReplayOptions, ReplayReport};
pub use rows::Stored;
pub use rows::{from_row, COLUMNS};
pub use verify::{Report, VerifyOptions};
pub use writer::{set_observer, AuditError, AuditStats, AuditWriter, WriterConfig, NOTIFY_CHANNEL};
