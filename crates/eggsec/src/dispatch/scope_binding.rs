//! Scope snapshot binding for canonical execution with per-hop transport policy.

use eggsec_policy::{ExecutionProfile, TargetScope};

use crate::config::{ApprovedExecution, Scope};

/// Scope snapshot plus approval binding fields used at canonical execution.
#[derive(Debug, Clone)]
pub struct ScopeExecutionBinding {
    pub scope: Scope,
    pub transport_enforce_gates: bool,
    pub target_facts: Option<TargetScope>,
    pub execution_profile: Option<ExecutionProfile>,
}

impl ScopeExecutionBinding {
    #[must_use]
    pub fn from_execution(execution: &ApprovedExecution) -> Self {
        Self {
            scope: execution.scope().clone(),
            transport_enforce_gates: execution.transport_enforce_gates(),
            target_facts: execution.target_facts().cloned(),
            execution_profile: Some(execution.approved().profile()),
        }
    }

    #[must_use]
    pub fn manual(scope: Scope) -> Self {
        Self {
            scope,
            transport_enforce_gates: false,
            target_facts: None,
            execution_profile: None,
        }
    }

    #[must_use]
    pub fn strict_automated_nse(&self) -> bool {
        self.target_facts.is_some() && self.execution_profile.is_some()
    }
}
