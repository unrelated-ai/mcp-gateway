use rmcp::model::{Prompt, Resource, Tool};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};
use tokio::sync::broadcast;
use unrelated_mcp_support::contracts::{
    prompts_contract_hash, resources_contract_hash, tools_contract_hash,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractKind {
    Tools,
    Resources,
    Prompts,
}

impl ContractKind {
    #[must_use]
    pub fn list_changed_method(self) -> &'static str {
        match self {
            ContractKind::Tools => "notifications/tools/list_changed",
            ContractKind::Resources => "notifications/resources/list_changed",
            ContractKind::Prompts => "notifications/prompts/list_changed",
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ContractKind::Tools => "tools",
            ContractKind::Resources => "resources",
            ContractKind::Prompts => "prompts",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContractChange {
    pub profile_id: String,
    pub kind: ContractKind,
    pub contract_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContractEvent {
    pub profile_id: String,
    pub kind: ContractKind,
    pub contract_hash: String,
    pub event_id: u64,
}

#[derive(Debug, Default)]
struct SurfaceHashes {
    tools: Option<String>,
    resources: Option<String>,
    prompts: Option<String>,
}

/// Tracks "public contract" hashes (per profile) and provides best-effort notifications.
pub struct ContractTracker {
    hashes: Mutex<HashMap<String, SurfaceHashes>>,
    notifiers: Mutex<HashMap<String, broadcast::Sender<ContractEvent>>>,
    global: broadcast::Sender<ContractEvent>,
    next_event_id: AtomicU64,
}

impl ContractTracker {
    #[must_use]
    pub fn new() -> Self {
        // Global event stream: used for internal watchers (cache invalidation, metrics, etc.).
        // Larger buffer than per-profile, since consumers may be slower.
        let (global, _rx) = broadcast::channel::<ContractEvent>(256);
        Self {
            hashes: Mutex::new(HashMap::new()),
            notifiers: Mutex::new(HashMap::new()),
            global,
            next_event_id: AtomicU64::new(1),
        }
    }

    /// Subscribe to contract change notifications for a profile.
    ///
    /// This is best-effort: no replay/buffering beyond the broadcast channel.
    pub fn subscribe(&self, profile_id: &str) -> broadcast::Receiver<ContractEvent> {
        let mut map = self.notifiers.lock().expect("lock notifiers");
        let sender = map.entry(profile_id.to_string()).or_insert_with(|| {
            // Small bounded buffer; lag is acceptable in v1.
            let (tx, _rx) = broadcast::channel::<ContractEvent>(64);
            tx
        });
        sender.subscribe()
    }

    /// Subscribe to all contract change notifications (across all profiles).
    ///
    /// This stream is best-effort (bounded buffer); receivers should tolerate lag.
    pub fn subscribe_all(&self) -> broadcast::Receiver<ContractEvent> {
        self.global.subscribe()
    }

    /// Update the tools contract hash and broadcast `notifications/tools/list_changed` if it changed.
    ///
    /// # Notes
    ///
    /// - On first observation of a profile, we record the hash but do not notify.
    /// - Notifications are best-effort; if no receivers exist, we drop the notification.
    pub fn update_tools_contract(
        &self,
        profile_id: &str,
        tools: &[Tool],
    ) -> Option<ContractChange> {
        let new_hash = tools_contract_hash(tools);
        self.update_contract_hash(profile_id, ContractKind::Tools, new_hash, false)
    }

    /// Update the resources contract hash and broadcast `notifications/resources/list_changed` if it changed.
    ///
    /// # Notes
    ///
    /// - On first observation of a profile, we record the hash but do not notify.
    /// - Notifications are best-effort; if no receivers exist, we drop the notification.
    pub fn update_resources_contract(
        &self,
        profile_id: &str,
        resources: &[Resource],
    ) -> Option<ContractChange> {
        let new_hash = resources_contract_hash(resources);
        self.update_contract_hash(profile_id, ContractKind::Resources, new_hash, false)
    }

    /// Update the prompts contract hash and broadcast `notifications/prompts/list_changed` if it changed.
    ///
    /// # Notes
    ///
    /// - On first observation of a profile, we record the hash but do not notify.
    /// - Notifications are best-effort; if no receivers exist, we drop the notification.
    pub fn update_prompts_contract(
        &self,
        profile_id: &str,
        prompts: &[Prompt],
    ) -> Option<ContractChange> {
        let new_hash = prompts_contract_hash(prompts);
        self.update_contract_hash(profile_id, ContractKind::Prompts, new_hash, false)
    }

    #[must_use]
    pub fn next_local_event_id(&self) -> u64 {
        self.next_event_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Apply a contract update that originated outside this node (e.g. via HA fanout).
    ///
    /// This is idempotent: if the hash is already current, it does nothing.
    pub fn apply_remote_event(&self, event: &ContractEvent) {
        if self
            .update_contract_hash(
                &event.profile_id,
                event.kind,
                event.contract_hash.clone(),
                true,
            )
            .is_some()
        {
            self.broadcast_event(event.clone());
        }
    }

    fn update_contract_hash(
        &self,
        profile_id: &str,
        kind: ContractKind,
        new_hash: String,
        notify_on_first: bool,
    ) -> Option<ContractChange> {
        let mut hashes = self.hashes.lock().expect("lock hashes");
        let entry = hashes.entry(profile_id.to_string()).or_default();

        let prev = match kind {
            ContractKind::Tools => entry.tools.clone(),
            ContractKind::Resources => entry.resources.clone(),
            ContractKind::Prompts => entry.prompts.clone(),
        };

        if prev.as_deref() == Some(&new_hash) {
            return None;
        }

        match kind {
            ContractKind::Tools => entry.tools = Some(new_hash.clone()),
            ContractKind::Resources => entry.resources = Some(new_hash.clone()),
            ContractKind::Prompts => entry.prompts = Some(new_hash.clone()),
        }
        drop(hashes);

        // First time: just record (unless explicitly asked to notify).
        if prev.is_none() && !notify_on_first {
            return None;
        }

        Some(ContractChange {
            profile_id: profile_id.to_string(),
            kind,
            contract_hash: new_hash,
        })
    }

    pub fn broadcast_event(&self, event: ContractEvent) {
        // Always publish to global stream (best-effort).
        let _ = self.global.send(event.clone());

        if let Some(sender) = self
            .notifiers
            .lock()
            .expect("lock notifiers")
            .get(&event.profile_id)
            .cloned()
        {
            let _ = sender.send(event);
        }
    }
}

#[must_use]
pub fn list_changed_notification_json(event: &ContractEvent) -> String {
    // Event id + contract hash are embedded in params for debugging; they are not part of MCP semantics.
    let v = serde_json::json!({
        "jsonrpc": "2.0",
        "method": event.kind.list_changed_method(),
        "params": { "eventId": event.event_id, "contractHash": event.contract_hash }
    });
    serde_json::to_string(&v).expect("valid json")
}

#[cfg(test)]
mod tests {
    use super::{
        ContractEvent, ContractKind, ContractTracker, resources_contract_hash, tools_contract_hash,
    };
    use rmcp::model::{JsonObject, Prompt, PromptArgument, Resource, Tool};
    use std::sync::Arc;
    use tokio::sync::broadcast::error::TryRecvError;

    fn tool(name: &str) -> Tool {
        Tool::new(name.to_string(), "", Arc::new(JsonObject::new()))
    }

    fn resource(uri: &str, name: &str) -> Resource {
        Resource::new(uri, name)
    }

    #[test]
    fn tools_contract_first_observation_does_not_notify() {
        let tracker = ContractTracker::new();
        let mut rx = tracker.subscribe("p1");

        tracker.update_tools_contract("p1", &[tool("a")]);

        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn tools_contract_is_order_insensitive_and_only_notifies_on_change() {
        let tracker = ContractTracker::new();
        let mut rx = tracker.subscribe("p1");

        // First observation: record only.
        tracker.update_tools_contract("p1", &[tool("b"), tool("a")]);
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));

        // Same tool set, different order: no notify.
        tracker.update_tools_contract("p1", &[tool("a"), tool("b")]);
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));

        // Add a tool: notify.
        let change = tracker
            .update_tools_contract("p1", &[tool("a"), tool("b"), tool("c")])
            .expect("change");
        tracker.broadcast_event(ContractEvent {
            profile_id: change.profile_id,
            kind: change.kind,
            contract_hash: change.contract_hash,
            event_id: 1,
        });
        let evt = rx.try_recv().expect("notification event");
        assert_eq!(evt.kind, ContractKind::Tools);
    }

    #[test]
    fn resources_contract_hash_is_order_insensitive() {
        let a = resource("file:///a", "a");
        let b = resource("file:///b", "b");
        assert_eq!(
            resources_contract_hash(&[a.clone(), b.clone()]),
            resources_contract_hash(&[b, a])
        );
    }

    #[test]
    fn prompts_contract_first_observation_does_not_notify() {
        let tracker = ContractTracker::new();
        let mut rx = tracker.subscribe("p1");

        let p = Prompt::new("p1", Some("desc"), None);
        tracker.update_prompts_contract("p1", &[p]);

        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn prompts_contract_notifies_on_change() {
        let tracker = ContractTracker::new();
        let mut rx = tracker.subscribe("p1");

        // First observation: record only.
        let p = Prompt::new("p1", Some("desc"), None);
        tracker.update_prompts_contract("p1", &[p]);
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));

        // Add an argument: should notify.
        let arg = PromptArgument::new("x").with_required(true);
        let p2 = Prompt::new("p1", Some("desc"), Some(vec![arg]));
        let change = tracker
            .update_prompts_contract("p1", &[p2])
            .expect("change");
        tracker.broadcast_event(ContractEvent {
            profile_id: change.profile_id,
            kind: change.kind,
            contract_hash: change.contract_hash,
            event_id: 1,
        });
        let evt = rx.try_recv().expect("notification event");
        assert_eq!(evt.kind, ContractKind::Prompts);
    }

    #[test]
    fn tools_contract_hash_includes_schema_and_description() {
        let t1 = Tool::new(
            "a".to_string(),
            "d1".to_string(),
            Arc::new(JsonObject::new()),
        );
        let t2 = Tool::new(
            "a".to_string(),
            "d2".to_string(),
            Arc::new(JsonObject::new()),
        );
        assert_ne!(tools_contract_hash(&[t1]), tools_contract_hash(&[t2]));
    }
}
