//! Agent coordination primitives for Eggsec.
//!
//! **Integrator note:** This crate is an in-process scheduler/registry for
//! scheduled security workflows—not a replacement for outer LLM or MCP agents.
//! See `docs/INTEGRATOR_GUIDE.md` (engine `agent` module vs `eggsec-agent`).
//!
//! This crate owns the registry, scheduling, lifecycle, communication,
//! delegation, and aggregation implementations extracted from `eggsec`.
//! The lifecycle manager performs callback health checks through the
//! scope-aware [`eggsec_transport::HttpTransport`] contract: the owning
//! process injects the transport plus its [`eggsec_transport::NetworkAuthority`]
//! at composition time, so this crate never constructs an unrestricted HTTP
//! client (Phase D migration).

pub mod aggregator;
pub mod communication;
pub mod cron;
pub mod delegation;
pub mod lifecycle;
pub mod registry;
pub mod scheduler;

pub use aggregator::{
    AggregatedError, AggregatedResult, ResultAggregator, StageSummary, ToolSummary,
};
pub use communication::{
    AgentCapability, AgentMessage, CapabilityAdvertisement, CapabilityParam, HealthMetrics,
    HealthStatus, InterAgentChannel, InterAgentError, MessageType, MultiAgentCoordinator,
    TaskStatusUpdate,
};
pub use cron::{CronExpression, CronScheduler};
pub use delegation::{DelegationRequest, DelegationResponse};
pub use lifecycle::{
    AgentHealth, HealthIssue, LifecycleConfig, LifecycleEvent, LifecycleEventType, LifecycleManager,
};
pub use registry::{AgentInfo, AgentRegistry, AgentStatus};
pub use scheduler::{
    ScheduledTask, TaskOutcome, TaskPriority, TaskQueue, TaskScheduler, TaskStatus,
};
