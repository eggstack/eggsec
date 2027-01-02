# Rust source compatibility

The following local Rust API migrations keep the CLI behavior, policy decisions, and serialized message formats unchanged. They apply to Rust source consumers of the current workspace; they do not require changes to HTTP, MCP, or Python clients.

| API | Source migration |
|---|---|
| `eggsec_policy::EnforcementError` | The `decision` field in `Denied`, `ConfirmationRequired`, and `ManualOverrideUnavailable` is now `Box<PolicyDecision>`. Construct it with `Box::new(decision)`, borrow with `decision.as_ref()`, or move the decision with `*decision`. The variants, error messages, result error type, and `decision() -> Option<&PolicyDecision>` are unchanged. |
| `MessageContent::Finding` | Its `finding` field is `Box<AiFinding>`; use `Box::new(finding)` to construct the variant. The serialized finding object and untagged representation are unchanged. |
| `SecurityEvent::FindingDetected` | Construct the existing variant with `Box::new(event)`. Event type, timestamp, and underlying event fields are unchanged. |
| `ToolCategory::from_str` | Use `ToolCategory::parse(s)`. It still returns `Option<ToolCategory>` and accepts the same category names and aliases. |
| `ScriptSandbox::is_allowed_path` | Takes `&Path` instead of `&PathBuf`; existing borrowed `PathBuf` arguments coerce normally. Function pointer annotations may need updating. Path evaluation is unchanged. |
| `packet::types::TcpFlags` | Implements `Display`; existing `flags.to_string()` calls still work through the standard `ToString` trait and produce the same flag ordering and text. Use `format!("{flags}")` for formatting. |
| `Agent::with_engine_services` | Supply a `Box<agent::alerts::AlertRouter>` rather than a boxed private trait object. The former signature exposed a private trait and could not be called by outside Rust consumers. AgentStrict validation and the internal test seam remain intact. |

The boxed fields reduce the size of otherwise large error and event variants without discarding decision details or altering authority checks. There are no changes to feature defaults or the integrator wire contract.

The unpublished TUI crate also exposes the existing single-variant `BleFocus` enum so the already-public `BleTab::focus` field has an accessible type. This is additive; there is no focus behavior change.
