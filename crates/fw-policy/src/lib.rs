//! Cedar-based policy engine and the decision wrapper.
//!
//! Cedar answers allow or deny. The wrapper in [`engine`] turns that into the
//! five verdicts (allow, deny, step-up, redact, sandbox) and enforces the rules
//! Cedar cannot: any evaluation error denies, an approval clears only
//! `step_up`, and a transformed call is authorized again from scratch.

pub mod analysis;
pub mod args;
pub mod bundle;
pub mod engine;
pub mod explain;
pub mod registry;
pub mod runtime;
pub mod schema;
pub mod stage;
pub mod starter;
pub mod symbolic;
pub mod templates;

pub use bundle::{policy_texts_in, BuildReport, BundleError, BundleSource, ModelDef, Tier};
pub use engine::{CallInfo, Decision, Engine};
pub use registry::{
    from_mcp_list, mcp_pin, mcp_served, ContentSource, Effect, FacetKey, MemoryAccess, MemoryDef,
    MemoryRecall, MemoryScope, Registry, ToolDef, ToolStatus,
};
pub use runtime::{BundleLoader, PolicyRegistry, StoredBundle};
pub use stage::PolicyStage;
