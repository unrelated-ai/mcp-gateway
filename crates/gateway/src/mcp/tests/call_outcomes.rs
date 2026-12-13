use super::*;
use axum::response::{Sse, sse::Event};
use serde_json::json;
use std::convert::Infallible;

fn result(id: i64, error: bool) -> serde_json::Value {
    json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":"test output"}],"isError":error}})
}

#[tokio::test]
async fn json_audit_requires_a_matching_successful_result() {
    for (message, outcome, completed) in [
        (result(1, false), "success", true),
        (result(1, true), "tool_error", true),
        (result(2, false), "tool_call_incomplete", false),
        (
            json!({"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"not available"}}),
            "rpc_error",
            true,
        ),
    ] {
        let app = Router::new().route("/mcp", post(move || async move { axum::Json(message) }));
        let (resp, mut events, server) = audited_call(app).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let event = events.try_recv().expect("JSON outcome");
        assert_eq!(event.ok, outcome == "success");
        assert_eq!(event.meta["outcome"], outcome);
        assert_eq!(event.meta["transport"], "json");
        assert_eq!(event.meta["attempts"], 1);
        assert!(event.meta["firstResponseMs"].is_number());
        assert_eq!(event.duration_ms.is_some(), completed);
        assert!(!event.meta.to_string().contains("test output"));
        assert!(events.try_recv().is_err());
        server.abort();
    }
}

#[tokio::test]
async fn accepted_is_not_a_completed_tool_call() {
    let app = Router::new().route("/mcp", post(|| async { StatusCode::ACCEPTED }));
    let (resp, mut events, server) = audited_call(app).await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let event = events.try_recv().expect("accepted");
    assert!(!event.ok);
    assert_eq!(event.error_kind.as_deref(), Some("tool_call_accepted"));
    assert_eq!(event.duration_ms, None);
    server.abort();
}

fn stream_app(last: Option<serde_json::Value>, stall: bool) -> Router {
    Router::new().route("/mcp", post(move || async move {
        Sse::new(async_stream::stream! {
            let progress = json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":0.5}});
            yield Ok::<_, Infallible>(Event::default().data(progress.to_string()));
            if stall {
                std::future::pending::<()>().await;
            }
            if let Some(msg) = last {
                yield Ok(Event::default().data(msg.to_string()));
            }
        })
    }))
}

#[tokio::test]
async fn sse_audit_waits_for_the_result_and_forwards_progress_immediately() {
    for (last, outcome) in [
        (Some(result(1, false)), "success"),
        (Some(result(1, true)), "tool_error"),
        (
            Some(json!({"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"unavailable"}})),
            "rpc_error",
        ),
        (Some(result(9, false)), "tool_call_incomplete"),
        (None, "tool_call_incomplete"),
    ] {
        let (resp, mut events, server) = audited_call(stream_app(last.clone(), false)).await;
        assert!(
            events.try_recv().is_err(),
            "opening the stream is not a result"
        );
        let mut stream = resp.into_body().into_data_stream();
        let first = stream.next().await.unwrap().unwrap();
        assert!(
            std::str::from_utf8(&first)
                .unwrap()
                .contains("notifications/progress")
        );
        assert!(events.try_recv().is_err(), "progress is not a result");
        tokio::time::sleep(Duration::from_millis(10)).await;
        if let Some(last) = last {
            let terminal = stream.next().await.unwrap().unwrap();
            assert!(
                std::str::from_utf8(&terminal)
                    .unwrap()
                    .contains(&last.to_string())
            );
        }
        assert!(stream.next().await.is_none());
        let event = events.try_recv().expect("SSE outcome");
        assert_eq!(event.ok, outcome == "success");
        assert_eq!(event.meta["outcome"], outcome);
        assert_eq!(event.meta["transport"], "sse");
        let first = event.meta["firstResponseMs"]
            .as_i64()
            .expect("time to stream");
        if outcome == "tool_call_incomplete" {
            assert!(event.duration_ms.is_none());
        } else {
            assert!(event.duration_ms.unwrap() > first);
        }
        assert!(events.try_recv().is_err());
        server.abort();
    }
}

#[tokio::test]
async fn sse_deadline_and_dropped_body_are_not_successes() {
    for cancel in [true, false] {
        let (resp, mut events, server) = audited_call(stream_app(None, true)).await;
        let mut stream = resp.into_body().into_data_stream();
        assert!(stream.next().await.unwrap().is_ok());
        assert!(events.try_recv().is_err());
        if !cancel {
            assert!(
                tokio::time::timeout(Duration::from_secs(4), stream.next())
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        drop(stream);
        let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!event.ok);
        assert!(event.duration_ms.is_none());
        assert_eq!(
            event.meta["outcome"],
            if cancel {
                "tool_call_incomplete"
            } else {
                "tool_call_timeout"
            }
        );
        assert!(events.try_recv().is_err());
        server.abort();
    }
}
