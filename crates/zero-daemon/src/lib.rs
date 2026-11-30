//! `zero-daemon` — supervisor, protocol server, leases, adoption, and updates.
//!
//! Contract (`architecture.md` §5): must not render anything.
//!
//! [`mesh_serve`] is the real daemon behind the mesh RPC contract
//! (T-PUB-01, T-PUB-05): sessions, one real provider turn per prompt, a
//! durable queue, digest-bound approvals, share artifacts, and a usage
//! ledger, all under a data directory. [`providers`] wires the configured
//! provider, including the Halcyon-gated free-model path.

pub mod mesh_serve;
pub mod providers;
pub mod supervisor;

pub use mesh_serve::{
    mesh_error, DaemonMeshHandler, APPROVAL_TTL_MS, DEFAULT_SESSION, MAX_METRICS_BYTES,
    MAX_PENDING_GATES, MAX_QUEUE_BYTES, MAX_QUEUE_ITEMS,
};
pub use providers::{
    build as build_provider, load_pins, ProviderChoice, HALCYON_PROJECT_ENV,
    OPENCODE_SERVER_PASSWORD_ENV, OPENCODE_SERVE_URL_ENV, SCRIPTED_REPLY,
};
pub use supervisor::{Supervisor, SupervisorConfig, WorkerRecord, WorkerStatus};
