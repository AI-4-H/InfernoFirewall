//! Evaluation harness.
//!
//! Everything here is **synthetic**: a scripted model that obeys instructions it
//! finds in tool results, scripted tools, and scenarios written for this
//! harness. It measures how the firewall's mechanisms behave on those scenarios.
//! It does not measure how a real model behaves, nor how robust the firewall is
//! against real attackers. See `eval/README.md`.

pub mod agent;
pub mod defiance;
pub mod llm;
pub mod mutate;
pub mod report;
pub mod scenario;
pub mod stack;
pub mod understand;
