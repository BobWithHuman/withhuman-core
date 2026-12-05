//! Normalized Collector-to-Generator HTTP contracts.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::decisions::DecisionResponse;

pub use crate::decisions::EnforcementMode;

pub type AdditionalFields = BTreeMap<String, Value>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
pub enum EventName {
    SessionStart,
    SessionEnd,
    UserPromptSubmit,
    PreToolUse,
    PostToolUse,
    PostToolUseFailure,
    SubagentStart,
    SubagentStop,
    ConfigChange,
    MessageDisplay,
    /// The user intent a reply states on its `[의도]` line, split off the message by the
    /// Collector. It belongs to the SubGraph of the prompt it answers.
    Intent,
    PostToolBatch,
    ToolDescriptions,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct EventMetadata {
    #[serde(default)]
    pub prompt_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub agent_type: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub tool_use_id: Option<String>,
    #[serde(default)]
    pub turn_id: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    /// Set by the Collector when a tool result came from outside the workspace (web, MCP,
    /// network commands, downloaded or vendored files). Absent means local or not judged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_origin: Option<ContentOrigin>,
    /// Claude Code's permission mode when the Hook fired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_mode: Option<String>,
    /// The model the session runs, as SessionStart reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ContentOrigin {
    External,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
pub struct SidePending {
    #[serde(default)]
    pub paragraphs: Vec<String>,
    #[serde(default)]
    pub requests: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct ParagraphChunk {
    pub index: u64,
    pub text: String,
    pub hash: String,
    pub source: String,
    pub hidden: bool,
    #[serde(default)]
    pub from_user_doc: Option<bool>,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct EventRequest<T> {
    pub session_id: String,
    pub order: u64,
    pub observed_at: u64,
    #[serde(default)]
    pub client_id: Option<String>,
    /// The user whose WithHuman key the Hook carried, once the Collector verified it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Per-agent counter of the agent's events.
    #[serde(default)]
    pub sequence: Option<u64>,
    /// Session-wide SubGraph number: a Request, or a Message with the Calls and results that
    /// follow it until PostToolBatch. SubGraph 0 holds the first Request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subgraph: Option<u64>,
    pub meta: EventMetadata,
    #[serde(default)]
    pub side_pending: Option<SidePending>,
    pub payload: T,
    #[serde(default)]
    pub chunks: Option<Vec<ParagraphChunk>>,
    #[serde(default)]
    pub flags: Option<Vec<String>>,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct PreToolUseEventRequest {
    #[serde(flatten)]
    pub event: EventRequest<PreToolUsePayload>,
    pub mode: EnforcementMode,
    #[serde(default)]
    pub deadline_ms: Option<u64>,
    /// The user intent the model stated (`[의도] ...`) for the current turn, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct SessionStartPayload {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

/// The session ended.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct SessionEndPayload {
    /// `clear`, `resume`, `logout`, `prompt_input_exit` or `other`.
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct UserDocumentReference {
    pub kind: String,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub number: Option<u64>,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

/// The [`UserPromptSubmitPayload::kind`] of a prompt the agent put into the conversation when a
/// background task finished (Claude Code's `<task-notification>`): recorded, but not the user's
/// request and no turn of its own.
pub const TASK_NOTIFICATION_KIND: &str = "task_notification";

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct UserPromptSubmitPayload {
    pub prompt: String,
    /// `user` for a prompt the user submitted, [`TASK_NOTIFICATION_KIND`] for a task notification.
    pub kind: String,
    #[serde(default)]
    pub user_docs: Vec<UserDocumentReference>,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct PreToolUsePayload {
    pub tool_name: String,
    #[schema(value_type = Object)]
    pub tool_input: Value,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct PostToolUsePayload {
    pub tool_name: String,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub tool_input: Option<Value>,
    #[schema(value_type = Object)]
    pub tool_response: Value,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct PostToolUseFailurePayload {
    pub tool_name: String,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub tool_input: Option<Value>,
    pub error: String,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct SubagentStartPayload {
    pub agent_id: String,
    #[serde(default)]
    pub agent_type: Option<String>,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct SubagentStopPayload {
    pub agent_id: String,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct ConfigChangePayload {
    pub file_path: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct MessageDisplayPayload {
    pub message_id: String,
    pub text: String,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct IntentPayload {
    /// The message whose first line stated the intent.
    pub message_id: String,
    pub intent: String,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct PostToolBatchPayload {
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
pub struct ToolDescription {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct ToolDescriptionsPayload {
    pub tools: Vec<ToolDescription>,
    #[serde(flatten)]
    #[schema(ignore)]
    pub additional_fields: AdditionalFields,
}

pub type SessionStartEventRequest = EventRequest<SessionStartPayload>;
pub type SessionEndEventRequest = EventRequest<SessionEndPayload>;
pub type UserPromptSubmitEventRequest = EventRequest<UserPromptSubmitPayload>;
pub type PostToolUseEventRequest = EventRequest<PostToolUsePayload>;
pub type PostToolUseFailureEventRequest = EventRequest<PostToolUseFailurePayload>;
pub type SubagentStartEventRequest = EventRequest<SubagentStartPayload>;
pub type SubagentStopEventRequest = EventRequest<SubagentStopPayload>;
pub type ConfigChangeEventRequest = EventRequest<ConfigChangePayload>;
pub type MessageDisplayEventRequest = EventRequest<MessageDisplayPayload>;
pub type IntentEventRequest = EventRequest<IntentPayload>;
pub type PostToolBatchEventRequest = EventRequest<PostToolBatchPayload>;
pub type ToolDescriptionsEventRequest = EventRequest<ToolDescriptionsPayload>;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
pub struct CreatedNode {
    pub seq: u64,
    #[serde(rename = "type")]
    pub node_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
pub struct ParagraphReference {
    pub hash: String,
    pub seq: u64,
    pub new: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct EventResponse<D = DecisionResponse> {
    pub nodes: Vec<CreatedNode>,
    pub paragraphs: Option<Vec<ParagraphReference>>,
    pub version: u64,
    pub decision_response: Option<D>,
}

/// What the Generator committed for a session: the highest order and per-agent sequence, and
/// the latest session cwd and prompt id. A Collector that holds no state for the session
/// (restart, expired or lost shared state) continues from here instead of reusing committed
/// orders and losing the session context.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
pub struct SessionCursor {
    pub last_order: u64,
    #[serde(default)]
    pub agent_sequences: BTreeMap<String, u64>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub prompt_id: Option<String>,
    /// The highest SubGraph number committed.
    #[serde(default)]
    pub last_subgraph: Option<u64>,
    /// Where the main agent's SubGraphs stood.
    #[serde(default)]
    pub subgraphs: SubGraphCursor,
    /// The intent the current turn stated (none once a later prompt started a new turn).
    #[serde(default)]
    pub intent: Option<String>,
}

/// The main agent's latest SubGraph as committed, so numbering resumes inside it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
pub struct SubGraphCursor {
    /// The main agent's latest SubGraph.
    #[serde(default)]
    pub current: Option<u64>,
    /// It holds a Message or Call and no ToolBatch closed it.
    #[serde(default)]
    pub open: bool,
    #[serde(default)]
    pub has_message: bool,
    #[serde(default)]
    pub has_call: bool,
    /// SubGraph 0 holds the first user prompt.
    #[serde(default)]
    pub zero_has_request: bool,
    /// The SubGraph of the latest user prompt, where the turn's intent goes.
    #[serde(default)]
    pub request: Option<u64>,
    /// SubGraphs of Calls still waiting for their batch, by tool_use_id.
    #[serde(default)]
    pub calls: BTreeMap<String, u64>,
}

/// A committed PreToolUse call, used to restore the tool input of a result whose Hook omits it
/// after the Collector lost the input it remembered.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct ToolCall {
    pub tool_name: String,
    #[schema(value_type = Object)]
    pub tool_input: Value,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct SentenceProbability {
    pub index: u64,
    pub text: String,
    pub p: f64,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct ParagraphClassificationRequest {
    pub sentences: Vec<SentenceProbability>,
    #[serde(default)]
    pub jev_ms: Option<u64>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct ParagraphClassificationResponse {
    pub applied: bool,
    #[serde(default)]
    pub instructs: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, ToSchema)]
pub struct RequestContinuationRequest {
    #[serde(default)]
    pub choice: Option<String>,
    #[serde(default)]
    pub probabilities: BTreeMap<String, f64>,
    #[serde(default)]
    pub jev_ms: Option<u64>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
pub struct RequestContinuationResponse {
    pub applied: bool,
    #[serde(default)]
    pub request_seq: Option<u64>,
}
