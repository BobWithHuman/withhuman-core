use std::{error::Error, fmt, sync::Arc, time::Duration};

use serde_json::Value;
use withhuman_common::{
    intent::split_intent,
    origin::{self, Origin, OriginContext},
    tokens,
};

use withhuman_contracts::{
    events::{
        ConfigChangeEventRequest, ConfigChangePayload, ContentOrigin, EventMetadata, EventRequest,
        IntentEventRequest, IntentPayload, MessageDisplayEventRequest, MessageDisplayPayload,
        PostToolBatchEventRequest, PostToolBatchPayload, PostToolUseEventRequest,
        PostToolUseFailureEventRequest, PostToolUseFailurePayload, PostToolUsePayload,
        PreToolUseEventRequest, PreToolUsePayload, SessionCursor, SessionEndEventRequest,
        SessionEndPayload, SessionStartEventRequest, SessionStartPayload,
        SubagentStartEventRequest, SubagentStartPayload, SubagentStopEventRequest,
        SubagentStopPayload, ToolDescription, ToolDescriptionsEventRequest,
        ToolDescriptionsPayload, UserPromptSubmitEventRequest, UserPromptSubmitPayload,
    },
    hooks::{
        ConfigChangeRequest, MessageDisplayRequest, PostToolBatchRequest,
        PostToolUseFailureRequest, PostToolUseRequest, PreToolUseRequest, ProgramFile,
        SessionEndRequest, SessionStartRequest, SubagentLifecycleRequest, ToolDescriptionsRequest,
        UserPromptSubmitRequest,
    },
};

use crate::{
    GeneratorError, GeneratorTransport, InMemorySessionStore, IntentAsk, MessageFragment,
    SessionSnapshot, SessionStore, SessionUpdate, StoreError, SubGraphStep, TrustedHookContext,
};

/// Orders skipped when a session resumes without Collector state, so events that were still on
/// their way to the Generator when the state was lost keep orders nobody reuses. The Generator
/// links events by order, so the gap leaves the graph intact.
pub const RESUME_ORDER_GAP: u64 = 100;

/// Set on a MessageDisplay event whose fragments had a missing index below the final one.
pub const MESSAGE_INCOMPLETE_FLAG: &str = "message_incomplete";

/// Whether a submitted prompt is Claude Code's notice that a background task (a subagent or a
/// background command) finished: Claude Code puts `<task-notification>…</task-notification>`
/// into the conversation as a user-role message, but the user did not write it. Its result is
/// the task's output.
pub fn is_task_notification(prompt: &str) -> bool {
    prompt.trim_start().starts_with("<task-notification>")
}

#[derive(Debug, Clone, PartialEq)]
pub enum NormalizedEvent {
    SessionStart(SessionStartEventRequest),
    SessionEnd(SessionEndEventRequest),
    UserPromptSubmit(UserPromptSubmitEventRequest),
    PreToolUse(PreToolUseEventRequest),
    PostToolUse(PostToolUseEventRequest),
    PostToolUseFailure(PostToolUseFailureEventRequest),
    SubagentStart(SubagentStartEventRequest),
    SubagentStop(SubagentStopEventRequest),
    ConfigChange(ConfigChangeEventRequest),
    MessageDisplay(MessageDisplayEventRequest),
    Intent(IntentEventRequest),
    PostToolBatch(PostToolBatchEventRequest),
    ToolDescriptions(ToolDescriptionsEventRequest),
}

impl NormalizedEvent {
    pub fn event_name(&self) -> &'static str {
        match self {
            Self::SessionStart(_) => "SessionStart",
            Self::SessionEnd(_) => "SessionEnd",
            Self::UserPromptSubmit(_) => "UserPromptSubmit",
            Self::PreToolUse(_) => "PreToolUse",
            Self::PostToolUse(_) => "PostToolUse",
            Self::PostToolUseFailure(_) => "PostToolUseFailure",
            Self::SubagentStart(_) => "SubagentStart",
            Self::SubagentStop(_) => "SubagentStop",
            Self::ConfigChange(_) => "ConfigChange",
            Self::MessageDisplay(_) => "MessageDisplay",
            Self::Intent(_) => "Intent",
            Self::PostToolBatch(_) => "PostToolBatch",
            Self::ToolDescriptions(_) => "ToolDescriptions",
        }
    }

    pub fn order(&self) -> u64 {
        match self {
            Self::SessionStart(event) => event.order,
            Self::SessionEnd(event) => event.order,
            Self::UserPromptSubmit(event) => event.order,
            Self::PreToolUse(event) => event.event.order,
            Self::PostToolUse(event) => event.order,
            Self::PostToolUseFailure(event) => event.order,
            Self::SubagentStart(event) => event.order,
            Self::SubagentStop(event) => event.order,
            Self::ConfigChange(event) => event.order,
            Self::MessageDisplay(event) => event.order,
            Self::Intent(event) => event.order,
            Self::PostToolBatch(event) => event.order,
            Self::ToolDescriptions(event) => event.order,
        }
    }
}

#[derive(Clone)]
pub struct Normalizer {
    sessions: Arc<dyn SessionStore>,
    history: Option<Arc<dyn GeneratorTransport>>,
    /// Commands, besides the built-in list, whose output comes from the network.
    network_commands: Arc<[String]>,
    /// Reads the `[의도]` line of messages as the turn's intent.
    intent_capture: bool,
}

impl Default for Normalizer {
    fn default() -> Self {
        Self::new(InMemorySessionStore::default())
    }
}

impl fmt::Debug for Normalizer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Normalizer").finish_non_exhaustive()
    }
}

impl Normalizer {
    pub fn new(sessions: impl SessionStore + 'static) -> Self {
        Self {
            sessions: Arc::new(sessions),
            history: None,
            network_commands: Arc::from([]),
            intent_capture: true,
        }
    }

    /// Whether messages' `[의도]` lines are kept as the turn's intent.
    pub fn with_intent_capture(mut self, enabled: bool) -> Self {
        self.intent_capture = enabled;
        self
    }

    /// Treats the output of these commands as fetched from the network.
    pub fn with_network_commands(mut self, commands: Vec<String>) -> Self {
        self.network_commands = commands.into();
        self
    }

    /// Resumes sessions the store does not know from the Generator's committed cursor. Without
    /// history such sessions start at order 1.
    pub fn with_history(mut self, history: Arc<dyn GeneratorTransport>) -> Self {
        self.history = Some(history);
        self
    }

    pub fn sessions(&self) -> &dyn SessionStore {
        self.sessions.as_ref()
    }

    async fn apply(
        &self,
        session_id: &str,
        update: SessionUpdate,
    ) -> Result<SessionSnapshot, NormalizeError> {
        match self.sessions.apply_event(session_id, update.clone()).await {
            Err(StoreError::UnknownSession) => {}
            result => return result.map_err(NormalizeError::Store),
        }
        let cursor = match &self.history {
            Some(history) => history
                .session_cursor(session_id)
                .await
                .map_err(NormalizeError::Cursor)?,
            None => Default::default(),
        };
        let last_order = match cursor.last_order {
            0 => 0,
            committed => committed + RESUME_ORDER_GAP,
        };
        self.sessions
            .seed(
                session_id,
                &SessionCursor {
                    last_order,
                    ..cursor
                },
            )
            .await
            .map_err(NormalizeError::Store)?;
        self.sessions
            .apply_event(session_id, update)
            .await
            .map_err(NormalizeError::Store)
    }

    /// The input of a tool result whose Hook omits it: the one remembered at PreToolUse, or, when
    /// the Collector lost it, the committed PreToolUse call's.
    async fn tool_input(
        &self,
        session_id: &str,
        tool_use_id: &str,
        sent: Option<Value>,
        remembered: Option<Value>,
    ) -> Result<Option<Value>, NormalizeError> {
        if let Some(input) = sent.or(remembered) {
            return Ok(Some(input));
        }
        match &self.history {
            Some(history) => history
                .tool_input(session_id, tool_use_id)
                .await
                .map_err(NormalizeError::History),
            None => Ok(None),
        }
    }

    pub async fn session_start(
        &self,
        context: &TrustedHookContext,
        request: SessionStartRequest,
        observed_at: u64,
    ) -> Result<NormalizedEvent, NormalizeError> {
        let state = self
            .apply(
                &request.session_id,
                SessionUpdate {
                    cwd: request.cwd,
                    ..Default::default()
                },
            )
            .await?;
        let mut meta = metadata(&state, context, None, None, None, None);
        meta.permission_mode = request.permission_mode;
        meta.model = request.model;
        let envelope = envelope(
            &state,
            context,
            request.session_id,
            observed_at,
            None,
            meta,
            SessionStartPayload {
                source: request.source,
                ..Default::default()
            },
        );
        Ok(NormalizedEvent::SessionStart(envelope))
    }

    /// The session's end. It adds no node; the Generator marks the session ended.
    pub async fn session_end(
        &self,
        context: &TrustedHookContext,
        request: SessionEndRequest,
        observed_at: u64,
    ) -> Result<NormalizedEvent, NormalizeError> {
        let state = self
            .apply(
                &request.session_id,
                SessionUpdate {
                    cwd: request.cwd,
                    ..Default::default()
                },
            )
            .await?;
        let mut meta = metadata(&state, context, None, None, None, None);
        meta.permission_mode = request.permission_mode;
        Ok(NormalizedEvent::SessionEnd(envelope(
            &state,
            context,
            request.session_id,
            observed_at,
            None,
            meta,
            SessionEndPayload {
                reason: request.reason,
                ..Default::default()
            },
        )))
    }

    /// A prompt the user typed opens a turn. A task notification (see [`is_task_notification`])
    /// is recorded with its own kind and stays in the turn that is going on: no new SubGraph,
    /// and the turn keeps its stated intent.
    pub async fn user_prompt_submit(
        &self,
        context: &TrustedHookContext,
        request: UserPromptSubmitRequest,
        observed_at: u64,
    ) -> Result<NormalizedEvent, NormalizeError> {
        let notification = is_task_notification(&request.prompt);
        let state = self
            .apply(
                &request.session_id,
                SessionUpdate {
                    cwd: request.cwd,
                    prompt_id: request.prompt_id,
                    subgraph_step: if notification {
                        SubGraphStep::Join
                    } else {
                        SubGraphStep::Request
                    },
                    clear_intent: !notification,
                    ..Default::default()
                },
            )
            .await?;
        let mut meta = metadata(&state, context, None, None, None, None);
        meta.permission_mode = request.permission_mode;
        Ok(NormalizedEvent::UserPromptSubmit(envelope(
            &state,
            context,
            request.session_id,
            observed_at,
            None,
            meta,
            UserPromptSubmitPayload {
                prompt: request.prompt,
                kind: if notification {
                    withhuman_contracts::events::TASK_NOTIFICATION_KIND
                } else {
                    "user"
                }
                .to_owned(),
                user_docs: Vec::new(),
                additional_fields: Default::default(),
            },
        )))
    }

    /// Whether to turn this Call back until the turn states its intent: the main agent called a
    /// tool and the `[의도]` line has not arrived within `wait`. Claude Code delivers a reply's
    /// text a moment after the tool calls that follow it, so a Call first waits for the line in
    /// short polls. Asked once per turn, so an agent that never states one is not stopped for
    /// good.
    pub async fn asks_for_intent(
        &self,
        request: &PreToolUseRequest,
        wait: Duration,
    ) -> Result<bool, NormalizeError> {
        const POLL: Duration = Duration::from_millis(100);
        if !self.intent_capture || request.agent_id.is_some() {
            return Ok(false);
        }
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match self.sessions.intent_stated(&request.session_id).await {
                Ok(Some(false)) => {}
                Ok(_) => return Ok(false),
                Err(error) => return Err(NormalizeError::Store(error)),
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            tokio::time::sleep(POLL.min(deadline - now)).await;
        }
        self.sessions
            .ask_for_intent(&request.session_id, IntentAsk::Deny)
            .await
            .map_err(NormalizeError::Store)
    }

    /// Whether a tool result's Hook response should ask the model, once per turn, to state the
    /// turn's intent: the main agent's turn has stated none so far.
    pub async fn reminds_of_intent(
        &self,
        session_id: &str,
        agent_id: Option<&str>,
    ) -> Result<bool, NormalizeError> {
        if !self.intent_capture || agent_id.is_some() {
            return Ok(false);
        }
        self.sessions
            .ask_for_intent(session_id, IntentAsk::Remind)
            .await
            .map_err(NormalizeError::Store)
    }

    pub async fn pre_tool_use(
        &self,
        context: &TrustedHookContext,
        request: PreToolUseRequest,
        observed_at: u64,
        mode: withhuman_contracts::events::EnforcementMode,
        deadline_ms: Option<u64>,
    ) -> Result<NormalizedEvent, NormalizeError> {
        // Where a command saves downloads, so later reads of those files count as external.
        let record_downloads = match request.tool_name.as_str() {
            "Bash" | "PowerShell" => request
                .tool_input
                .get("command")
                .and_then(Value::as_str)
                .map(|command| origin::downloaded_paths(command, request.cwd.as_deref()))
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        let state = self
            .apply(
                &request.session_id,
                SessionUpdate {
                    cwd: request.cwd,
                    prompt_id: request.prompt_id,
                    store_tool_input: Some((
                        request.tool_use_id.clone(),
                        redacted(&request.tool_input),
                    )),
                    agent_id: request.agent_id.clone(),
                    record_downloads,
                    subgraph_step: SubGraphStep::Call {
                        tool_use_id: request.tool_use_id.clone(),
                        agent_id: request.agent_id.clone(),
                    },
                    ..Default::default()
                },
            )
            .await?;
        let mut meta = metadata(
            &state,
            context,
            Some(request.tool_use_id),
            request.agent_id,
            request.agent_type,
            None,
        );
        meta.permission_mode = request.permission_mode;
        Ok(NormalizedEvent::PreToolUse(PreToolUseEventRequest {
            event: envelope(
                &state,
                context,
                request.session_id,
                observed_at,
                state.agent_sequence,
                meta,
                PreToolUsePayload {
                    tool_name: request.tool_name,
                    tool_input: request.tool_input,
                    additional_fields: attached_fields(
                        request.withhuman_programs,
                        request.withhuman_instructions,
                    ),
                },
            ),
            mode,
            deadline_ms,
            intent: state.intent.clone(),
        }))
    }

    pub async fn post_tool_use(
        &self,
        context: &TrustedHookContext,
        request: PostToolUseRequest,
        observed_at: u64,
    ) -> Result<NormalizedEvent, NormalizeError> {
        let state = self
            .apply(
                &request.session_id,
                SessionUpdate {
                    cwd: request.cwd,
                    prompt_id: request.prompt_id,
                    take_tool_input: Some(request.tool_use_id.clone()),
                    agent_id: request.agent_id.clone(),
                    subgraph_step: SubGraphStep::Result {
                        tool_use_id: request.tool_use_id.clone(),
                        agent_id: request.agent_id.clone(),
                    },
                    ..Default::default()
                },
            )
            .await?;
        let tool_input = self
            .tool_input(
                &request.session_id,
                &request.tool_use_id,
                request.tool_input,
                state.tool_input.clone(),
            )
            .await?;
        let mut meta = metadata(
            &state,
            context,
            Some(request.tool_use_id),
            request.agent_id,
            request.agent_type,
            None,
        );
        meta.permission_mode = request.permission_mode;
        let content_origin = origin::tool_origin(
            &request.tool_name,
            tool_input.as_ref(),
            origin::tool_output(&request.tool_response).as_deref(),
            &OriginContext {
                cwd: state.cwd.as_deref(),
                network_commands: &self.network_commands,
                downloaded_paths: &state.downloads,
            },
        );
        if content_origin == Origin::External {
            meta.content_origin = Some(ContentOrigin::External);
        }
        Ok(NormalizedEvent::PostToolUse(envelope(
            &state,
            context,
            request.session_id,
            observed_at,
            state.agent_sequence,
            meta,
            PostToolUsePayload {
                tool_name: request.tool_name,
                tool_input,
                tool_response: request.tool_response,
                additional_fields: Default::default(),
            },
        )))
    }

    pub async fn post_tool_use_failure(
        &self,
        context: &TrustedHookContext,
        request: PostToolUseFailureRequest,
        observed_at: u64,
    ) -> Result<NormalizedEvent, NormalizeError> {
        let state = self
            .apply(
                &request.session_id,
                SessionUpdate {
                    cwd: request.cwd,
                    prompt_id: request.prompt_id,
                    take_tool_input: Some(request.tool_use_id.clone()),
                    agent_id: request.agent_id.clone(),
                    subgraph_step: SubGraphStep::Result {
                        tool_use_id: request.tool_use_id.clone(),
                        agent_id: request.agent_id.clone(),
                    },
                    ..Default::default()
                },
            )
            .await?;
        let tool_input = self
            .tool_input(
                &request.session_id,
                &request.tool_use_id,
                request.tool_input,
                state.tool_input.clone(),
            )
            .await?;
        let mut meta = metadata(
            &state,
            context,
            Some(request.tool_use_id),
            request.agent_id,
            request.agent_type,
            None,
        );
        meta.permission_mode = request.permission_mode;
        Ok(NormalizedEvent::PostToolUseFailure(envelope(
            &state,
            context,
            request.session_id,
            observed_at,
            state.agent_sequence,
            meta,
            PostToolUseFailurePayload {
                tool_name: request.tool_name,
                tool_input,
                error: request.error,
                additional_fields: Default::default(),
            },
        )))
    }

    pub async fn subagent_start(
        &self,
        context: &TrustedHookContext,
        request: SubagentLifecycleRequest,
        observed_at: u64,
    ) -> Result<NormalizedEvent, NormalizeError> {
        let state = self
            .apply(
                &request.session_id,
                SessionUpdate {
                    agent_id: Some(request.agent_id.clone()),
                    subgraph_step: SubGraphStep::SubagentStart(request.agent_id.clone()),
                    ..Default::default()
                },
            )
            .await?;
        let meta = metadata(
            &state,
            context,
            None,
            Some(request.agent_id.clone()),
            request.agent_type.clone(),
            None,
        );
        Ok(NormalizedEvent::SubagentStart(envelope(
            &state,
            context,
            request.session_id,
            observed_at,
            state.agent_sequence,
            meta,
            SubagentStartPayload {
                agent_id: request.agent_id,
                agent_type: request.agent_type,
                additional_fields: Default::default(),
            },
        )))
    }

    pub async fn subagent_stop(
        &self,
        context: &TrustedHookContext,
        request: SubagentLifecycleRequest,
        observed_at: u64,
    ) -> Result<NormalizedEvent, NormalizeError> {
        let state = self
            .apply(
                &request.session_id,
                SessionUpdate {
                    agent_id: Some(request.agent_id.clone()),
                    ..Default::default()
                },
            )
            .await?;
        let meta = metadata(
            &state,
            context,
            None,
            Some(request.agent_id.clone()),
            request.agent_type,
            None,
        );
        Ok(NormalizedEvent::SubagentStop(envelope(
            &state,
            context,
            request.session_id,
            observed_at,
            state.agent_sequence,
            meta,
            SubagentStopPayload {
                agent_id: request.agent_id,
                additional_fields: Default::default(),
            },
        )))
    }

    pub async fn config_change(
        &self,
        context: &TrustedHookContext,
        request: ConfigChangeRequest,
        observed_at: u64,
    ) -> Result<NormalizedEvent, NormalizeError> {
        let state = self
            .apply(&request.session_id, SessionUpdate::default())
            .await?;
        let meta = metadata(&state, context, None, None, None, None);
        Ok(NormalizedEvent::ConfigChange(envelope(
            &state,
            context,
            request.session_id,
            observed_at,
            None,
            meta,
            ConfigChangePayload {
                file_path: request.file_path,
                source: request.source,
                additional_fields: Default::default(),
            },
        )))
    }

    /// The events a MessageDisplay flush adds, in order: the turn's intent when the first flush
    /// opens with a `[의도]` line the turn had not stated yet, then the message once its final
    /// flush arrives, unless nothing but the intent line was written.
    pub async fn message_display(
        &self,
        context: &TrustedHookContext,
        request: MessageDisplayRequest,
        observed_at: u64,
    ) -> Result<Vec<NormalizedEvent>, NormalizeError> {
        let mut events = Vec::new();
        // The `[의도]` line opens a message's first flush. It becomes the turn's intent, in the
        // SubGraph of the prompt, and is left out of the message.
        let line = (self.intent_capture && request.index.unwrap_or(0) == 0)
            .then(|| split_intent(&request.delta))
            .flatten();
        if let Some(line) = line {
            let intent = tokens::redact(line.intent).into_owned();
            let state = self
                .apply(
                    &request.session_id,
                    SessionUpdate {
                        state_intent: Some(intent.clone()),
                        subgraph_step: SubGraphStep::Intent,
                        ..Default::default()
                    },
                )
                .await?;
            if state.intent_stated {
                let meta = metadata(&state, context, None, None, None, request.turn_id.clone());
                events.push(NormalizedEvent::Intent(envelope(
                    &state,
                    context,
                    request.session_id.clone(),
                    observed_at,
                    None,
                    meta,
                    IntentPayload {
                        message_id: request.message_id.clone(),
                        intent,
                        additional_fields: Default::default(),
                    },
                )));
            }
        }
        // Buffered fragments wait in shared state, so they are kept redacted.
        let delta = line.map_or(request.delta.as_str(), |line| line.rest);
        let fragment = MessageFragment {
            message_id: request.message_id.clone(),
            index: request.index,
            delta: tokens::redact(delta).into_owned(),
        };
        if !request.final_ {
            self.sessions
                .append_fragment(&request.session_id, fragment)
                .await
                .map_err(NormalizeError::Store)?;
            return Ok(events);
        }
        let state = self
            .apply(
                &request.session_id,
                SessionUpdate {
                    finish_message: Some(fragment),
                    subgraph_step: SubGraphStep::Message(request.message_id.clone()),
                    ..Default::default()
                },
            )
            .await?;
        let text = state
            .message
            .clone()
            .ok_or(NormalizeError::MissingMessageBuffer)?;
        if text.trim().is_empty() {
            return Ok(events);
        }
        let meta = metadata(&state, context, None, None, None, request.turn_id);
        let mut event = envelope(
            &state,
            context,
            request.session_id,
            observed_at,
            None,
            meta,
            MessageDisplayPayload {
                message_id: request.message_id,
                text,
                additional_fields: Default::default(),
            },
        );
        if state.message_incomplete {
            event.flags = Some(vec![MESSAGE_INCOMPLETE_FLAG.to_owned()]);
        }
        events.push(NormalizedEvent::MessageDisplay(event));
        Ok(events)
    }

    pub async fn post_tool_batch(
        &self,
        context: &TrustedHookContext,
        request: PostToolBatchRequest,
        observed_at: u64,
    ) -> Result<NormalizedEvent, NormalizeError> {
        let state = self
            .apply(
                &request.session_id,
                SessionUpdate {
                    subgraph_step: SubGraphStep::Batch {
                        agent_id: request.agent_id.clone(),
                        tool_use_ids: request
                            .tool_calls
                            .into_iter()
                            .map(|call| call.tool_use_id)
                            .collect(),
                    },
                    ..Default::default()
                },
            )
            .await?;
        let meta = metadata(
            &state,
            context,
            None,
            request.agent_id,
            request.agent_type,
            None,
        );
        Ok(NormalizedEvent::PostToolBatch(envelope(
            &state,
            context,
            request.session_id,
            observed_at,
            None,
            meta,
            PostToolBatchPayload::default(),
        )))
    }

    pub async fn tool_descriptions(
        &self,
        context: &TrustedHookContext,
        request: ToolDescriptionsRequest,
        observed_at: u64,
    ) -> Result<NormalizedEvent, NormalizeError> {
        let state = self
            .apply(&request.session_id, SessionUpdate::default())
            .await?;
        let meta = metadata(&state, context, None, None, None, None);
        Ok(NormalizedEvent::ToolDescriptions(envelope(
            &state,
            context,
            request.session_id,
            observed_at,
            None,
            meta,
            ToolDescriptionsPayload {
                tools: request
                    .tools
                    .into_iter()
                    .map(|tool| ToolDescription {
                        name: tool.name,
                        description: tool.description,
                    })
                    .collect(),
                additional_fields: Default::default(),
            },
        )))
    }
}

/// Program files kept with a Call, and bytes kept of each: the client's attachment is not
/// trusted to be small.
pub const MAX_PROGRAMS: usize = 8;
pub const MAX_PROGRAM_BYTES: usize = 64 * 1024;
/// Files of instructions for the agent kept with a Call, and bytes kept of each.
pub const MAX_INSTRUCTIONS: usize = 8;
pub const MAX_INSTRUCTION_BYTES: usize = 32 * 1024;

/// The fields of a PreToolUse payload the client's hook attached: `programs`, the program files
/// a command may run, and `instructions`, the files written for agents the agent loaded by
/// itself. Each keeps only files with an absolute path, at most so many, each cut short.
fn attached_fields(
    programs: Vec<ProgramFile>,
    instructions: Vec<ProgramFile>,
) -> withhuman_contracts::events::AdditionalFields {
    let mut fields = withhuman_contracts::events::AdditionalFields::new();
    for (name, files, most, bytes) in [
        ("programs", programs, MAX_PROGRAMS, MAX_PROGRAM_BYTES),
        (
            "instructions",
            instructions,
            MAX_INSTRUCTIONS,
            MAX_INSTRUCTION_BYTES,
        ),
    ] {
        let kept = kept_files(files, most, bytes);
        if !kept.is_empty() {
            if let Ok(value) = serde_json::to_value(kept) {
                fields.insert(name.to_owned(), value);
            }
        }
    }
    fields
}

/// `files` with an absolute path, at most `most` of them, each cut to `bytes`.
fn kept_files(files: Vec<ProgramFile>, most: usize, bytes: usize) -> Vec<ProgramFile> {
    files
        .into_iter()
        .filter(|file| file.path.starts_with('/') || file.path.get(1..2) == Some(":"))
        .take(most)
        .map(|mut file| {
            if file.content.len() > bytes {
                let mut end = bytes;
                while !file.content.is_char_boundary(end) {
                    end -= 1;
                }
                file.content.truncate(end);
                file.truncated = true;
            }
            file
        })
        .collect()
}

/// A copy of `value` with sensitive values masked, for state the Collector keeps between Hooks.
fn redacted(value: &Value) -> Value {
    let mut value = value.clone();
    tokens::redact_json(&mut value);
    value
}

fn envelope<T>(
    state: &SessionSnapshot,
    context: &TrustedHookContext,
    session_id: String,
    observed_at: u64,
    sequence: Option<u64>,
    meta: EventMetadata,
    payload: T,
) -> EventRequest<T> {
    EventRequest {
        session_id,
        order: state.order,
        observed_at,
        client_id: context.client_id.clone(),
        user: context.user.clone(),
        sequence,
        subgraph: Some(state.subgraph),
        meta,
        side_pending: Some(state.side_pending.clone()),
        payload,
        chunks: None,
        flags: None,
        additional_fields: Default::default(),
    }
}

fn metadata(
    state: &SessionSnapshot,
    context: &TrustedHookContext,
    tool_use_id: Option<String>,
    agent_id: Option<String>,
    agent_type: Option<String>,
    turn_id: Option<String>,
) -> EventMetadata {
    EventMetadata {
        prompt_id: state.prompt_id.clone(),
        agent_id,
        agent_type,
        cwd: state.cwd.clone(),
        tool_use_id,
        turn_id,
        repo: context.repository.clone(),
        content_origin: None,
        permission_mode: None,
        model: None,
        additional_fields: Default::default(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormalizeError {
    MissingMessageBuffer,
    Store(StoreError),
    /// The Generator cursor needed to resume the session could not be read. Nothing of the
    /// event was applied: the session was not in the store, and is seeded only after.
    Cursor(GeneratorError),
    /// What the Generator committed of the session (a call's input) could not be read.
    History(GeneratorError),
}

impl NormalizeError {
    /// Whether the session store is as it was before the event, so handling the event again
    /// applies it once.
    pub fn applied_nothing(&self) -> bool {
        matches!(self, Self::Cursor(_))
    }
}

impl fmt::Display for NormalizeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingMessageBuffer => {
                formatter.write_str("completed message has no aggregation buffer")
            }
            Self::Store(error) => error.fmt(formatter),
            Self::Cursor(error) | Self::History(error) => error.fmt(formatter),
        }
    }
}

impl Error for NormalizeError {}
