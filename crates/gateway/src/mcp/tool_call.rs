use super::McpState;
use super::streamable_http;
use crate::audit::{AuditActor, AuditError, McpToolsCallAuditEvent};
use crate::session_token::TokenPayloadV1;
use crate::tool_policy::RetryPolicy;
use crate::tools_cache::{CachedToolsSurface, ToolRoute, ToolRouteKind, profile_fingerprint};
use axum::{Json, http::StatusCode, response::IntoResponse as _, response::Response};
use futures::{Stream, StreamExt as _};
use rmcp::model::GetMeta as _;
use rmcp::{
    model::{ClientJsonRpcMessage, ErrorCode, JsonRpcRequest, JsonRpcVersion2_0, RequestId},
    transport::streamable_http_client::StreamableHttpPostResponse,
};
use std::borrow::Cow;
use std::time::Instant;
mod outcome;
use outcome::{CallAudit, Outcome};
use uuid::Uuid;

pub(super) async fn route_and_proxy_tools_call(
    state: &McpState,
    request: &super::RequestContext,
    payload: &TokenPayloadV1,
    token: String,
    message: &mut ClientJsonRpcMessage,
    hop: u32,
) -> Result<Response, Response> {
    let profile = &request.profile;
    let profile_id = profile.id.as_str();
    let started = Instant::now();
    let audit_ctx = ToolsCallAuditCtx {
        state,
        profile,
        payload,
        profile_id,
    };
    let ctx = ToolsCallCtx {
        audit_ctx,
        started: &started,
        token: &token,
        hop,
    };
    let (tool_name, req_id, args_value) = tools_call_extract_or_reject(ctx, message).await?;
    let (mut surface, built_now) = tools_call_get_surface_or_reject(&tool_name, ctx).await?;
    tools_call_refresh_surface_on_miss_or_reject(&tool_name, ctx, &mut surface, built_now).await?;
    let route = tools_call_resolve_route_or_reject(&tool_name, &req_id, ctx, &surface).await?;
    tools_call_validate_args_or_reject(&tool_name, &req_id, ctx, &surface, &route, &args_value)
        .await?;

    let args = build_transformed_call_args(profile, &route.original_name, args_value);
    let tool_ref = stable_tool_ref(&route.source_id, &route.original_name);
    let timeout_secs = tool_call_timeout_secs_for(profile, &tool_ref);
    let timeout = std::time::Duration::from_secs(timeout_secs);

    let mut audit = CallAudit::new(ctx.audit_ctx, started, &req_id, &tool_ref, &tool_name);
    if route.kind != ToolRouteKind::Upstream {
        audit.local_attempt();
        let local =
            execute_local_tool_call(state, profile, &route, serde_json::Value::Object(args));
        let result = match tokio::time::timeout(timeout, local).await {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => {
                audit.finish(Outcome::LocalError).await;
                return Err(super::jsonrpc_error_response(
                    req_id,
                    ErrorCode::INTERNAL_ERROR,
                    error.to_string(),
                ));
            }
            Err(_) => {
                audit.finish(Outcome::Timeout).await;
                return Err(super::jsonrpc_error_response(
                    req_id,
                    ErrorCode::INTERNAL_ERROR,
                    format!("tool call timed out after {timeout_secs}s"),
                ));
            }
        };
        audit.response("local");
        audit.finish(Outcome::from_result(&result)).await;
        return Ok(super::sse_single_message(
            rmcp::model::ServerJsonRpcMessage::Response(rmcp::model::JsonRpcResponse {
                jsonrpc: JsonRpcVersion2_0,
                id: req_id,
                result: rmcp::model::ServerResult::CallToolResult(result),
            }),
        ));
    }

    // Rewrite name before proxying.
    if let Some(call) = super::as_call_tool_mut(message) {
        call.name = Cow::Owned(route.original_name.clone());
        call.arguments = Some(args);
    }

    proxy_upstream_tool_call_with_retry(
        UpstreamToolCall {
            state,
            profile_id,
            profile,
            limits: request.limits,
            payload,
            route: &route,
            req_id: &req_id,
            message: message.clone(),
            timeout,
            timeout_secs,
            hop,
        },
        audit,
    )
    .await
}

#[derive(Clone, Copy)]
struct ToolsCallCtx<'a> {
    audit_ctx: ToolsCallAuditCtx<'a>,
    started: &'a Instant,
    token: &'a str,
    hop: u32,
}

async fn tools_call_extract_or_reject(
    ctx: ToolsCallCtx<'_>,
    message: &mut ClientJsonRpcMessage,
) -> Result<(String, RequestId, serde_json::Value), Response> {
    let Some((tool_name, req_id, args_value)) = super::extract_call_tool(message) else {
        record_tools_call_audit(
            ctx.audit_ctx,
            ToolsCallAuditEvent {
                tool_ref: None,
                tool_name_at_time: None,
                ok: false,
                elapsed: ctx.started.elapsed(),
                error: Some(AuditError::new("bad_request", "invalid tools/call request")),
                meta: serde_json::json!({}),
            },
        )
        .await;
        return Err((StatusCode::BAD_REQUEST, "invalid tools/call request").into_response());
    };
    Ok((tool_name, req_id, args_value))
}

async fn tools_call_get_surface_or_reject(
    tool_name: &str,
    ctx: ToolsCallCtx<'_>,
) -> Result<(CachedToolsSurface, bool), Response> {
    match get_or_build_tools_surface_for_call(
        ctx.audit_ctx.state,
        ctx.audit_ctx.profile_id,
        ctx.audit_ctx.profile,
        ctx.audit_ctx.payload,
        ctx.token,
        ctx.hop,
    )
    .await
    {
        Ok(v) => Ok(v),
        Err(resp) => {
            record_tools_call_audit(
                ctx.audit_ctx,
                ToolsCallAuditEvent {
                    tool_ref: None,
                    tool_name_at_time: Some(tool_name),
                    ok: false,
                    elapsed: ctx.started.elapsed(),
                    error: Some(AuditError::new(
                        "surface_build_failed",
                        "failed to build tools surface",
                    )),
                    meta: serde_json::json!({}),
                },
            )
            .await;
            Err(resp)
        }
    }
}

async fn tools_call_refresh_surface_on_miss_or_reject(
    tool_name: &str,
    ctx: ToolsCallCtx<'_>,
    surface: &mut CachedToolsSurface,
    built_now: bool,
) -> Result<(), Response> {
    let missing = surface.routes.get(tool_name).is_none();
    if !missing || built_now {
        return Ok(());
    }

    // JIT refresh on miss: invalidate and rebuild once.
    ctx.audit_ctx.state.tools_cache.invalidate(ctx.token);
    *surface = match Box::pin(super::surface::build_tools_surface(
        ctx.audit_ctx.state,
        ctx.audit_ctx.profile_id,
        ctx.audit_ctx.profile,
        ctx.audit_ctx.payload,
        ctx.hop,
    ))
    .await
    {
        Ok(s) => s,
        Err(resp) => {
            record_tools_call_audit(
                ctx.audit_ctx,
                ToolsCallAuditEvent {
                    tool_ref: None,
                    tool_name_at_time: Some(tool_name),
                    ok: false,
                    elapsed: ctx.started.elapsed(),
                    error: Some(AuditError::new(
                        "surface_build_failed",
                        "failed to rebuild tools surface",
                    )),
                    meta: serde_json::json!({}),
                },
            )
            .await;
            return Err(resp);
        }
    };
    ctx.audit_ctx.state.tools_cache.put(
        ctx.audit_ctx.profile_id,
        ctx.token.to_string(),
        profile_fingerprint(ctx.audit_ctx.profile),
        surface.clone(),
    );

    Ok(())
}

async fn tools_call_resolve_route_or_reject(
    tool_name: &str,
    req_id: &RequestId,
    ctx: ToolsCallCtx<'_>,
    surface: &CachedToolsSurface,
) -> Result<ToolRoute, Response> {
    match resolve_tool_route(surface, tool_name) {
        Ok(r) => Ok(r),
        Err(ToolRouteLookupError::Ambiguous) => {
            record_tools_call_audit(
                ctx.audit_ctx,
                ToolsCallAuditEvent {
                    tool_ref: None,
                    tool_name_at_time: Some(tool_name),
                    ok: false,
                    elapsed: ctx.started.elapsed(),
                    error: Some(AuditError::new("ambiguous_tool", "ambiguous tool name")),
                    meta: serde_json::json!({ "tool_name": tool_name.to_string() }),
                },
            )
            .await;
            Err(super::jsonrpc_error_response(
                req_id.clone(),
                ErrorCode::INVALID_PARAMS,
                format!("ambiguous tool name '{tool_name}'; use '<source_id>:{tool_name}'"),
            ))
        }
        Err(ToolRouteLookupError::Unknown) => {
            record_tools_call_audit(
                ctx.audit_ctx,
                ToolsCallAuditEvent {
                    tool_ref: None,
                    tool_name_at_time: Some(tool_name),
                    ok: false,
                    elapsed: ctx.started.elapsed(),
                    error: Some(AuditError::new("unknown_tool", "unknown tool")),
                    meta: serde_json::json!({ "tool_name": tool_name.to_string() }),
                },
            )
            .await;
            Err(super::jsonrpc_error_response(
                req_id.clone(),
                ErrorCode::INVALID_PARAMS,
                format!("unknown tool: {tool_name}"),
            ))
        }
    }
}

async fn tools_call_validate_args_or_reject(
    tool_name: &str,
    req_id: &RequestId,
    ctx: ToolsCallCtx<'_>,
    surface: &CachedToolsSurface,
    route: &ToolRoute,
    args_value: &serde_json::Value,
) -> Result<(), Response> {
    // Validate incoming args against the *advertised* (post-transform) tool schema.
    if let Some(tool_def) = surface.tools.iter().find(|t| t.name == tool_name)
        && let Err((msg, data)) = validate_tool_arguments(tool_def, args_value)
    {
        let tool_ref = stable_tool_ref(&route.source_id, &route.original_name);
        record_tools_call_audit(
            ctx.audit_ctx,
            ToolsCallAuditEvent {
                tool_ref: Some(&tool_ref),
                tool_name_at_time: Some(tool_name),
                ok: false,
                elapsed: ctx.started.elapsed(),
                error: Some(AuditError::new("invalid_params", msg.clone())),
                meta: serde_json::json!({ "validation": data }),
            },
        )
        .await;
        return Err(super::jsonrpc_error_response_with_data(
            req_id.clone(),
            ErrorCode::INVALID_PARAMS,
            msg,
            Some(data),
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct ToolsCallAuditCtx<'a> {
    state: &'a McpState,
    profile: &'a crate::store::Profile,
    payload: &'a TokenPayloadV1,
    profile_id: &'a str,
}

struct ToolsCallAuditEvent<'a> {
    tool_ref: Option<&'a str>,
    tool_name_at_time: Option<&'a str>,
    ok: bool,
    elapsed: std::time::Duration,
    error: Option<AuditError>,
    meta: serde_json::Value,
}

impl ToolsCallAuditCtx<'_> {
    fn actor(self) -> AuditActor {
        AuditActor {
            profile_id: Uuid::parse_str(self.profile_id).ok(),
            api_key_id: self
                .payload
                .auth
                .as_ref()
                .and_then(|a| Uuid::parse_str(&a.api_key_id).ok()),
            oidc_issuer: self.payload.oidc.as_ref().map(|o| o.issuer.clone()),
            oidc_subject: self.payload.oidc.as_ref().map(|o| o.subject.clone()),
        }
    }
}

async fn record_tools_call_audit(ctx: ToolsCallAuditCtx<'_>, ev: ToolsCallAuditEvent<'_>) {
    ctx.state
        .audit
        .record(crate::audit::mcp_tools_call_event(McpToolsCallAuditEvent {
            tenant_id: ctx.profile.tenant_id.clone(),
            actor: ctx.actor(),
            tool_ref: ev.tool_ref.map(str::to_string),
            tool_name_at_time: ev.tool_name_at_time.map(str::to_string),
            ok: ev.ok,
            elapsed: ev.elapsed,
            meta: ev.meta,
            error: ev.error,
        }))
        .await;
}

async fn get_or_build_tools_surface_for_call(
    state: &McpState,
    profile_id: &str,
    profile: &crate::store::Profile,
    payload: &TokenPayloadV1,
    token: &str,
    hop: u32,
) -> Result<(CachedToolsSurface, bool), Response> {
    let fp = profile_fingerprint(profile);
    let mut surface = state.tools_cache.get(token, &fp);
    let mut built_now = false;
    if surface.is_none() {
        surface = Some(
            Box::pin(super::surface::build_tools_surface(
                state, profile_id, profile, payload, hop,
            ))
            .await?,
        );
        state.tools_cache.put(
            profile_id,
            token.to_string(),
            fp,
            surface.clone().expect("surface"),
        );
        built_now = true;
    }
    Ok((surface.expect("surface"), built_now))
}

#[derive(Debug, Clone, Copy)]
enum ToolRouteLookupError {
    Ambiguous,
    Unknown,
}

fn resolve_tool_route(
    surface: &CachedToolsSurface,
    tool_name: &str,
) -> Result<ToolRoute, ToolRouteLookupError> {
    surface.routes.get(tool_name).cloned().ok_or_else(|| {
        if surface.ambiguous_names.contains(tool_name) {
            ToolRouteLookupError::Ambiguous
        } else {
            ToolRouteLookupError::Unknown
        }
    })
}

fn build_transformed_call_args(
    profile: &crate::store::Profile,
    original_tool_name: &str,
    args_value: serde_json::Value,
) -> serde_json::Map<String, serde_json::Value> {
    let mut args = match args_value {
        serde_json::Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    profile
        .transforms
        .apply_call_transforms(original_tool_name, &mut args);
    args
}

async fn execute_local_tool_call(
    state: &McpState,
    profile: &crate::store::Profile,
    route: &ToolRoute,
    args: serde_json::Value,
) -> anyhow::Result<rmcp::model::CallToolResult> {
    match route.kind {
        ToolRouteKind::SharedLocal => {
            state
                .catalog
                .call_tool(&route.source_id, &route.original_name, args)
                .await
        }
        ToolRouteKind::TenantLocal => {
            state
                .tenant_catalog
                .call_tool(
                    state.store.as_ref(),
                    &profile.tenant_id,
                    &route.source_id,
                    &route.original_name,
                    args,
                )
                .await
        }
        ToolRouteKind::Upstream => anyhow::bail!("expected a local tool route"),
    }
}

fn inject_timeout_budget_meta(msg: &mut ClientJsonRpcMessage, remaining: std::time::Duration) {
    if let ClientJsonRpcMessage::Request(JsonRpcRequest { request, .. }) = msg {
        let ms: u64 = remaining.as_millis().try_into().unwrap_or(u64::MAX);
        let meta = request.get_meta_mut();
        meta.insert(
            "unrelated".to_string(),
            serde_json::json!({ "timeoutMs": ms }),
        );
    }
}

struct ToolCallSseLimitCtx {
    tenant_id: String,
    profile_id: String,
    upstream_id: String,
    limits: crate::transport_limits::EffectiveTransportLimits,
    audit: std::sync::Arc<dyn crate::audit::AuditSink>,
}

fn truncate_string_to_bytes(mut s: String, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    (s, true)
}

async fn enforce_tool_call_sse_limits_or_close(ctx: &ToolCallSseLimitCtx, data: &str) -> bool {
    let observed = data.len() as u64;
    if observed > ctx.limits.max_sse_event_bytes {
        super::record_payload_limit_exceeded(
            ctx.audit.as_ref(),
            super::PayloadLimitExceededAudit {
                tenant_id: &ctx.tenant_id,
                profile_id: &ctx.profile_id,
                http_method: "POST",
                http_route: "/{profile_id}/mcp",
                status_code: None,
                direction: "upstream_sse",
                action_taken: "closed_stream",
                reason: "maxSseEventBytes",
                metric: "bytes",
                observed,
                limit: ctx.limits.max_sse_event_bytes,
                upstream_id: Some(&ctx.upstream_id),
                sample: Some(truncate_string_to_bytes(data.to_string(), 4096)),
            },
        )
        .await;
        return false;
    }

    if ctx.limits.has_json_complexity_limits()
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(data)
        && let Some(vio) = crate::transport_limits::check_json_complexity(&v, ctx.limits)
    {
        super::record_payload_limit_exceeded(
            ctx.audit.as_ref(),
            super::PayloadLimitExceededAudit {
                tenant_id: &ctx.tenant_id,
                profile_id: &ctx.profile_id,
                http_method: "POST",
                http_route: "/{profile_id}/mcp",
                status_code: None,
                direction: "upstream_sse",
                action_taken: "closed_stream",
                reason: vio.kind,
                metric: "complexity",
                observed: vio.observed,
                limit: vio.limit,
                upstream_id: Some(&ctx.upstream_id),
                sample: Some(truncate_string_to_bytes(data.to_string(), 4096)),
            },
        )
        .await;
        return false;
    }

    true
}

fn sse_from_upstream_stream_with_timeout_and_limits<S>(
    stream: S,
    deadline: Instant,
    limit_ctx: ToolCallSseLimitCtx,
    mut audit: CallAudit,
) -> Response
where
    S: Stream<Item = Result<sse_stream::Sse, sse_stream::Error>> + Send + 'static,
{
    let mapped = async_stream::stream! {
        tokio::pin!(stream);
        let timeout = tokio::time::sleep_until(deadline.into());
        tokio::pin!(timeout);
        loop {
            let next = tokio::select! {
                biased;
                () = &mut timeout => {
                    audit.finish(Outcome::Timeout).await;
                    break;
                }
                next = stream.next() => next,
            };
            let Some(event) = next else {
                audit.finish(Outcome::Incomplete).await;
                break;
            };
            let mut out = axum::response::sse::Event::default();
            match event {
                Ok(sse) => {
                    if let Some(id) = sse.id {
                        out = out.id(id);
                    }
                    if let Some(data) = sse.data {
                        if !data.trim().is_empty() {
                            if !enforce_tool_call_sse_limits_or_close(&limit_ctx, &data).await {
                                audit.finish(Outcome::Limit).await;
                                break;
                            }
                            audit.observe_sse(&data).await;
                        }
                        out = out.data(data);
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "upstream sse error");
                    audit.finish(Outcome::Interrupted).await;
                    out = out.comment("upstream error");
                }
            }
            yield Ok::<_, std::convert::Infallible>(out);
        }
    };

    let mut resp = axum::response::Sse::new(mapped).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static(
            rmcp::transport::common::http_header::EVENT_STREAM_MIME_TYPE,
        ),
    );
    resp
}

struct UpstreamToolCall<'a> {
    state: &'a McpState,
    profile_id: &'a str,
    profile: &'a crate::store::Profile,
    limits: crate::transport_limits::EffectiveTransportLimits,
    payload: &'a TokenPayloadV1,
    route: &'a ToolRoute,
    req_id: &'a RequestId,
    message: ClientJsonRpcMessage,
    timeout: std::time::Duration,
    timeout_secs: u64,
    hop: u32,
}

fn upstream_request_timed_out_error(id: RequestId, timeout_secs: u64) -> Response {
    super::jsonrpc_error_response(
        id,
        ErrorCode::INTERNAL_ERROR,
        format!("upstream request timed out after {timeout_secs}s"),
    )
}

fn find_upstream_binding<'a>(
    call: &'a UpstreamToolCall<'_>,
) -> Option<&'a crate::session_token::UpstreamSessionBinding> {
    call.payload
        .bindings
        .iter()
        .find(|b| b.upstream == call.route.source_id)
}

async fn resolve_upstream_endpoint_url(
    call: &UpstreamToolCall<'_>,
    binding: &crate::session_token::UpstreamSessionBinding,
) -> Result<crate::endpoint_cache::UpstreamEndpoint, Response> {
    super::upstream::resolve_endpoint(call.state, call.profile_id, binding)
        .await?
        .ok_or_else(|| {
            super::jsonrpc_error_response(
                call.req_id.clone(),
                ErrorCode::INTERNAL_ERROR,
                "upstream endpoint not found".to_string(),
            )
        })
}

async fn post_upstream_with_retry(
    call: &UpstreamToolCall<'_>,
    binding: &crate::session_token::UpstreamSessionBinding,
    endpoint: &crate::endpoint_cache::UpstreamEndpoint,
    headers: &reqwest::header::HeaderMap,
    retry: Option<&RetryPolicy>,
    audit: &mut CallAudit,
    deadline: std::time::Instant,
) -> Result<StreamableHttpPostResponse, Response> {
    let endpoint_url = super::upstream::apply_query_auth(&endpoint.url, endpoint.auth.as_ref());
    let max_attempts: u32 = if super::modern::is_verified_continuation(&call.message) {
        1
    } else {
        retry.as_ref().map_or(1, |r| r.maximum_attempts.max(1))
    };

    let mut attempt: u32 = 1;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            audit.finish(Outcome::Timeout).await;
            return Err(upstream_request_timed_out_error(
                call.req_id.clone(),
                call.timeout_secs,
            ));
        }

        let mut msg = call.message.clone();
        inject_timeout_budget_meta(&mut msg, remaining);

        let mut body = serde_json::to_value(&msg).expect("serializable request");
        super::upstream::rewrite_request_metadata(
            &mut body,
            &call
                .profile
                .mcp
                .security
                .effective_upstream_policy(&call.route.source_id),
        );
        audit.attempts = attempt;
        let fut = streamable_http::post_value(
            call.state.http.for_class(endpoint.network_class),
            endpoint_url.clone().into(),
            body,
            binding.session.clone().map(Into::into),
            headers,
            Some(&call.route.original_input_schema),
        );

        match tokio::time::timeout(remaining, fut).await {
            Ok(Ok(r)) => return Ok(r),
            Ok(Err(e)) => {
                let retryable = should_retry_upstream_error(retry, &e);
                let msg = format!("upstream request failed: {e}");
                if !retryable || attempt >= max_attempts {
                    return Err(super::jsonrpc_error_response(
                        call.req_id.clone(),
                        ErrorCode::INTERNAL_ERROR,
                        msg,
                    ));
                }
            }
            Err(_) => {
                let msg = format!("upstream request timed out after {}s", call.timeout_secs);
                let timeout_retryable =
                    retry.is_some_and(|p| !retry_policy_disallows(p, "timeout"));
                if attempt >= max_attempts || !timeout_retryable {
                    audit.finish(Outcome::Timeout).await;
                    return Err(super::jsonrpc_error_response(
                        call.req_id.clone(),
                        ErrorCode::INTERNAL_ERROR,
                        msg,
                    ));
                }
            }
        }

        if let Some(policy) = retry {
            let delay = retry_delay(policy, attempt);
            if !delay.is_zero() {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    audit.finish(Outcome::Timeout).await;
                    return Err(upstream_request_timed_out_error(
                        call.req_id.clone(),
                        call.timeout_secs,
                    ));
                }
                if delay >= remaining {
                    audit.finish(Outcome::Timeout).await;
                    return Err(upstream_request_timed_out_error(
                        call.req_id.clone(),
                        call.timeout_secs,
                    ));
                }
                tokio::time::sleep(delay).await;
            }
        }
        attempt = attempt.saturating_add(1);
    }
}

async fn proxy_upstream_tool_call_with_retry(
    call: UpstreamToolCall<'_>,
    mut audit: CallAudit,
) -> Result<Response, Response> {
    let (resp, deadline) = match send_upstream(&call, &mut audit).await {
        Ok(reply) => reply,
        Err(response) => {
            audit.finish(Outcome::TransportError).await;
            return Err(response);
        }
    };
    match resp {
        StreamableHttpPostResponse::Accepted => {
            audit.response("accepted");
            audit.finish(Outcome::Accepted).await;
            Ok(StatusCode::ACCEPTED.into_response())
        }
        StreamableHttpPostResponse::Json(msg, ..) => {
            audit.response("json");
            audit.observe(&msg).await;
            audit.finish(Outcome::Incomplete).await;
            Ok(Json(msg).into_response())
        }
        StreamableHttpPostResponse::Sse(stream, ..) => {
            audit.response("sse");
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                audit.finish(Outcome::Timeout).await;
                return Err(upstream_request_timed_out_error(
                    call.req_id.clone(),
                    call.timeout_secs,
                ));
            }
            let limit_ctx = ToolCallSseLimitCtx {
                tenant_id: call.profile.tenant_id.clone(),
                profile_id: call.profile_id.to_string(),
                upstream_id: call.route.source_id.clone(),
                limits: call.limits,
                audit: call.state.audit.clone(),
            };
            Ok(sse_from_upstream_stream_with_timeout_and_limits(
                stream, deadline, limit_ctx, audit,
            ))
        }
        _ => {
            audit.finish(Outcome::TransportError).await;
            Err(super::jsonrpc_error_response(
                call.req_id.clone(),
                ErrorCode::INTERNAL_ERROR,
                "unsupported upstream transport response".to_string(),
            ))
        }
    }
}

async fn send_upstream(
    call: &UpstreamToolCall<'_>,
    audit: &mut CallAudit,
) -> Result<(StreamableHttpPostResponse, Instant), Response> {
    let tool_ref = stable_tool_ref(&call.route.source_id, &call.route.original_name);
    let retry = tool_retry_policy_for(call.profile, &tool_ref);
    let binding = find_upstream_binding(call).ok_or_else(|| {
        super::jsonrpc_error_response(
            call.req_id.clone(),
            ErrorCode::INTERNAL_ERROR,
            "upstream session not available".to_string(),
        )
    })?;
    let endpoint = resolve_upstream_endpoint_url(call, binding).await?;
    if call.hop >= super::upstream::MAX_HOPS {
        return Err(super::jsonrpc_error_response(
            call.req_id.clone(),
            ErrorCode::INTERNAL_ERROR,
            "proxy loop detected (max hops exceeded)".to_string(),
        ));
    }
    let headers = super::upstream::build_bound_upstream_headers(
        binding,
        endpoint.auth.as_ref(),
        call.hop + 1,
    );

    let deadline = std::time::Instant::now() + call.timeout;
    let resp = post_upstream_with_retry(
        call,
        binding,
        &endpoint,
        &headers,
        retry.as_ref(),
        audit,
        deadline,
    )
    .await?;

    Ok((resp, deadline))
}

fn stable_tool_ref(source_id: &str, original_tool_name: &str) -> String {
    format!("{source_id}:{original_tool_name}")
}

fn tool_call_timeout_secs_for(profile: &crate::store::Profile, tool_ref: &str) -> u64 {
    let max = crate::timeouts::tool_call_timeout_max_secs();
    let mut secs = crate::timeouts::tool_call_timeout_default_secs();
    if let Some(v) = profile.tool_call_timeout_secs
        && v > 0
    {
        secs = v.min(max);
    }
    if let Some(p) = profile.tool_policies.iter().find(|p| p.tool == tool_ref)
        && let Some(v) = p.timeout_secs
        && v > 0
    {
        secs = v.min(max);
    }
    secs.max(1)
}

fn tool_retry_policy_for(profile: &crate::store::Profile, tool_ref: &str) -> Option<RetryPolicy> {
    profile
        .tool_policies
        .iter()
        .find(|p| p.tool == tool_ref)
        .and_then(|p| p.retry.clone())
}

fn retry_policy_disallows(policy: &RetryPolicy, category: &str) -> bool {
    policy
        .non_retryable_error_types
        .iter()
        .any(|t| t == category)
}

pub(super) fn retry_delay(policy: &RetryPolicy, attempt: u32) -> std::time::Duration {
    // attempt starts at 1 for the initial try; delay after attempt 1 is `initial_interval`.
    if attempt == 0 {
        return std::time::Duration::from_millis(0);
    }
    let exp = attempt.saturating_sub(1).min(30);
    let coeff = policy.backoff_coefficient;
    if !coeff.is_finite() || coeff <= 0.0 {
        return std::time::Duration::from_millis(0);
    }
    let mult = coeff.powi(i32::try_from(exp).unwrap_or(30));
    if !mult.is_finite() || mult <= 0.0 {
        return std::time::Duration::from_millis(0);
    }

    let mut d = std::time::Duration::from_millis(policy.initial_interval_ms).mul_f64(mult);
    if let Some(max_ms) = policy.maximum_interval_ms {
        d = d.min(std::time::Duration::from_millis(max_ms));
    }
    d
}

fn upstream_error_category(
    e: &rmcp::transport::streamable_http_client::StreamableHttpError<reqwest::Error>,
) -> Option<&'static str> {
    use rmcp::transport::streamable_http_client::StreamableHttpError;
    match e {
        StreamableHttpError::Client(err) => {
            if err.status().is_some_and(|s| s.is_server_error()) {
                return Some("upstream_5xx");
            }
            if err.is_timeout() || err.is_connect() {
                return Some("transport");
            }
            None
        }
        StreamableHttpError::UnexpectedServerResponse(msg) => {
            let s = msg.as_ref();
            if s.contains("http 5") {
                return Some("upstream_5xx");
            }
            None
        }
        // Likely transient / transport-ish.
        StreamableHttpError::Io(_)
        | StreamableHttpError::Sse(_)
        | StreamableHttpError::UnexpectedEndOfStream
        | StreamableHttpError::TokioJoinError(_)
        | StreamableHttpError::TransportChannelClosed => Some("transport"),
        // Might be transient, but often indicates a server bug; still allow retry if configured.
        StreamableHttpError::Deserialize(_) => Some("deserialize"),

        // Default: not retryable.
        _ => None,
    }
}

fn should_retry_upstream_error(
    policy: Option<&RetryPolicy>,
    e: &rmcp::transport::streamable_http_client::StreamableHttpError<reqwest::Error>,
) -> bool {
    let Some(category) = upstream_error_category(e) else {
        return false;
    };
    !policy.is_some_and(|p| retry_policy_disallows(p, category))
}

pub(super) fn validate_tool_arguments(
    tool: &rmcp::model::Tool,
    args: &serde_json::Value,
) -> Result<(), (String, serde_json::Value)> {
    let schema = serde_json::Value::Object((*tool.input_schema).clone());
    let props = schema
        .get("properties")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let required: Vec<String> = schema
        .get("required")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();

    let args_obj = args.as_object().cloned().unwrap_or_default();
    let valid_params: Vec<String> = props.keys().cloned().collect();
    let valid_param_refs: Vec<&str> = valid_params.iter().map(String::as_str).collect();

    let mut violations: Vec<serde_json::Value> = Vec::new();

    // Unknown parameters (suggestions).
    for k in args_obj.keys() {
        if props.contains_key(k) {
            continue;
        }
        let suggestions = find_similar_strings(k, &valid_param_refs);
        violations.push(serde_json::json!({
            "type": "invalid-parameter",
            "parameter": k,
            "suggestions": suggestions,
            "validParameters": valid_params,
        }));
    }

    // Missing required parameters.
    for r in &required {
        if !args_obj.contains_key(r) {
            violations.push(serde_json::json!({
                "type": "missing-required-parameter",
                "parameter": r,
            }));
        }
    }

    // JSON Schema validation (types/constraints).
    if let Ok(compiled) = jsonschema::validator_for(&schema) {
        for e in compiled.iter_errors(args) {
            // Filter out "required" errors; we already report them with a nicer shape.
            if matches!(
                e.kind(),
                jsonschema::error::ValidationErrorKind::Required { .. }
            ) {
                continue;
            }
            let instance_path = e.instance_path().to_string();
            violations.push(serde_json::json!({
                "type": "constraint-violation",
                "message": e.to_string(),
                "instancePath": instance_path,
            }));
        }
    }

    if violations.is_empty() {
        return Ok(());
    }

    // Message: optimize for unknown-parameter typos (even if there are other violations too).
    let msg = if let Some(v) = violations
        .iter()
        .find(|v| v.get("type").and_then(|t| t.as_str()) == Some("invalid-parameter"))
    {
        let p = v.get("parameter").and_then(|v| v.as_str()).unwrap_or("?");
        let suggestion = v
            .get("suggestions")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|v| v.as_str());
        if let Some(s) = suggestion {
            format!("Invalid params: unknown parameter '{p}' (did you mean '{s}'?)")
        } else {
            format!("Invalid params: unknown parameter '{p}'")
        }
    } else {
        format!(
            "Invalid params: validation failed with {} error(s)",
            violations.len()
        )
    };

    Err((
        msg,
        serde_json::json!({
            "type": "validation-errors",
            "violations": violations,
        }),
    ))
}

fn find_similar_strings(unknown: &str, known: &[&str]) -> Vec<String> {
    let mut candidates: Vec<(f64, String)> = Vec::new();
    for k in known {
        let score = strsim::jaro(unknown, k);
        if score > 0.7 {
            candidates.push((score, (*k).to_string()));
        }
    }
    candidates.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    candidates.into_iter().map(|(_, s)| s).collect()
}
