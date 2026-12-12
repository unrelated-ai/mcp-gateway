//! One observation per logical call. An HTTP response or an open stream
//! does not by itself establish that the tool completed.
use super::ToolsCallAuditCtx;
use crate::audit::{
    AuditError, AuditEvent, AuditSink, McpToolsCallAuditEvent, duration_ms, mcp_tools_call_event,
};
use rmcp::model::{CallToolResult, RequestId, ServerJsonRpcMessage, ServerResult};
use serde_json::json;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    Success,
    ToolError,
    RpcError,
    Accepted,
    Incomplete,
    Interrupted,
    Timeout,
    Limit,
    TransportError,
    LocalError,
}

impl Outcome {
    pub(super) fn from_result(result: &CallToolResult) -> Self {
        if result.is_error == Some(true) {
            Self::ToolError
        } else {
            Self::Success
        }
    }

    fn error(self) -> Option<AuditError> {
        let (kind, message) = match self {
            Self::Success => return None,
            Self::ToolError => ("tool_error", "tool reported an error"),
            Self::RpcError => ("rpc_error", "upstream returned a JSON-RPC error"),
            Self::Accepted => ("tool_call_accepted", "call accepted without a final result"),
            Self::Incomplete => (
                "tool_call_incomplete",
                "no matching final tool result observed",
            ),
            Self::Interrupted => (
                "tool_stream_interrupted",
                "upstream event stream interrupted",
            ),
            Self::Timeout => ("tool_call_timeout", "tool call deadline elapsed"),
            Self::Limit => (
                "tool_stream_limit",
                "tool stream closed by a transport limit",
            ),
            Self::TransportError => ("upstream_tool_call_failed", "upstream tool call failed"),
            Self::LocalError => ("local_tool_call_failed", "local tool call failed"),
        };
        Some(AuditError::new(kind, message))
    }
}

pub(super) struct CallAudit {
    sink: Arc<dyn AuditSink>,
    pending: Option<McpToolsCallAuditEvent>,
    started: Instant,
    first_response: Option<Duration>,
    transport: &'static str,
    request_id: RequestId,
    pub(super) attempts: u32,
}

impl CallAudit {
    pub(super) fn new(
        ctx: ToolsCallAuditCtx<'_>,
        started: Instant,
        request_id: &RequestId,
        tool_ref: &str,
        name: &str,
    ) -> Self {
        Self {
            sink: ctx.state.audit.clone(),
            pending: Some(McpToolsCallAuditEvent {
                tenant_id: ctx.profile.tenant_id.clone(),
                actor: ctx.actor(),
                tool_ref: Some(tool_ref.to_owned()),
                tool_name_at_time: Some(name.to_owned()),
                ok: false,
                elapsed: Duration::ZERO,
                meta: json!({}),
                error: None,
            }),
            started,
            first_response: None,
            transport: "http",
            request_id: request_id.clone(),
            attempts: 0,
        }
    }

    pub(super) fn local_attempt(&mut self) {
        self.transport = "local";
        self.attempts = 1;
    }

    pub(super) fn response(&mut self, transport: &'static str) {
        self.first_response = Some(self.started.elapsed());
        self.transport = transport;
    }

    pub(super) async fn observe(&mut self, msg: &ServerJsonRpcMessage) {
        let outcome = match msg {
            ServerJsonRpcMessage::Response(r) if r.id == self.request_id => match &r.result {
                ServerResult::CallToolResult(result) => Outcome::from_result(result),
                ServerResult::CreateTaskResult(_) | ServerResult::InputRequiredResult(_) => {
                    Outcome::Accepted
                }
                _ => Outcome::Incomplete,
            },
            ServerJsonRpcMessage::Error(e) if e.id.as_ref() == Some(&self.request_id) => {
                Outcome::RpcError
            }
            _ => return,
        };
        self.finish(outcome).await;
    }

    pub(super) async fn observe_sse(&mut self, data: &str) {
        if self.pending.is_some()
            && let Ok(msg) = serde_json::from_str(data)
        {
            self.observe(&msg).await;
        }
    }

    fn take_event(&mut self, outcome: Outcome) -> Option<AuditEvent> {
        let mut call = self.pending.take()?;
        call.elapsed = self.started.elapsed();
        call.ok = outcome == Outcome::Success;
        call.error = outcome.error();
        call.meta = json!({
            "transport": self.transport,
            "attempts": self.attempts,
            "outcome": call.error.as_ref().map_or("success", |error| error.kind),
        });
        if let Some(first) = self.first_response {
            call.meta["firstResponseMs"] = json!(duration_ms(first));
        }
        let mut event = mcp_tools_call_event(call);
        // Never fold a 202, a disconnected client or an unfinished stream
        // into completion latency percentiles.
        if !matches!(
            outcome,
            Outcome::Success | Outcome::ToolError | Outcome::RpcError
        ) {
            event.duration_ms = None;
        }
        Some(event)
    }

    pub(super) async fn finish(&mut self, outcome: Outcome) {
        if let Some(event) = self.take_event(outcome) {
            self.sink.record(event).await;
        }
    }
}

impl Drop for CallAudit {
    fn drop(&mut self) {
        // Response bodies can be dropped before the first poll or mid-stream.
        if let Some(event) = self.take_event(Outcome::Incomplete)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let sink = self.sink.clone();
            runtime.spawn(async move { sink.record(event).await });
        }
    }
}
