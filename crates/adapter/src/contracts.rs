use parking_lot::RwLock;
use rmcp::{
    model::{Prompt, Resource, Tool},
    service::{Peer, RoleServer},
};
use std::collections::HashMap;
use unrelated_mcp_support::contracts::{
    prompts_contract_hash, resources_contract_hash, tools_contract_hash,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ContractHashes {
    pub tools: String,
    pub resources: String,
    pub prompts: String,
}

#[derive(Debug, Default)]
struct SurfaceHashes {
    tools: Option<String>,
    resources: Option<String>,
    prompts: Option<String>,
}

pub(crate) fn compute_contract_hashes(
    tools: &[Tool],
    resources: &[Resource],
    prompts: &[Prompt],
) -> ContractHashes {
    ContractHashes {
        tools: tools_contract_hash(tools),
        resources: resources_contract_hash(resources),
        prompts: prompts_contract_hash(prompts),
    }
}

/// Best-effort contract hashing + `list_changed` notifications for the Adapter.
///
/// The Adapter can refresh its aggregated registry at runtime (e.g. when stdio backends restart).
/// When that changes the exposed surfaces, we broadcast `notifications/*/list_changed` to all
/// connected sessions.
#[derive(Debug, Default)]
pub struct ContractNotifier {
    peers: RwLock<HashMap<String, Peer<RoleServer>>>,
    hashes: RwLock<SurfaceHashes>,
}

impl ContractNotifier {
    pub fn observe_peer(&self, session_id: &str, peer: Peer<RoleServer>) {
        self.peers.write().insert(session_id.to_string(), peer);
    }

    pub fn get_peer(&self, session_id: &str) -> Option<Peer<RoleServer>> {
        self.peers.read().get(session_id).cloned()
    }

    pub fn forget_peer(&self, session_id: &str) {
        self.peers.write().remove(session_id);
    }

    pub async fn update_and_notify(
        &self,
        tools: &[Tool],
        resources: &[Resource],
        prompts: &[Prompt],
    ) {
        let ContractHashes {
            tools: new_tools,
            resources: new_resources,
            prompts: new_prompts,
        } = compute_contract_hashes(tools, resources, prompts);

        let (notify_tools, notify_resources, notify_prompts) = {
            let mut hashes = self.hashes.write();

            let notify_tools =
                hashes.tools.as_deref() != Some(&new_tools) && hashes.tools.is_some();
            let notify_resources =
                hashes.resources.as_deref() != Some(&new_resources) && hashes.resources.is_some();
            let notify_prompts =
                hashes.prompts.as_deref() != Some(&new_prompts) && hashes.prompts.is_some();

            hashes.tools = Some(new_tools);
            hashes.resources = Some(new_resources);
            hashes.prompts = Some(new_prompts);

            (notify_tools, notify_resources, notify_prompts)
        };

        if notify_tools {
            self.notify_tool_list_changed().await;
        }
        if notify_resources {
            self.notify_resource_list_changed().await;
        }
        if notify_prompts {
            self.notify_prompt_list_changed().await;
        }
    }

    async fn notify_tool_list_changed(&self) {
        let peers: Vec<(String, Peer<RoleServer>)> = self
            .peers
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        let mut dead: Vec<String> = Vec::new();
        for (session_id, peer) in peers {
            if let Err(e) = peer.notify_tool_list_changed().await {
                tracing::debug!(mcp_session_id = %session_id, error = %e, "failed to send tools list_changed");
                dead.push(session_id);
            }
        }

        if !dead.is_empty() {
            let mut map = self.peers.write();
            for id in dead {
                map.remove(&id);
            }
        }
    }

    async fn notify_resource_list_changed(&self) {
        let peers: Vec<(String, Peer<RoleServer>)> = self
            .peers
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        let mut dead: Vec<String> = Vec::new();
        for (session_id, peer) in peers {
            if let Err(e) = peer.notify_resource_list_changed().await {
                tracing::debug!(
                    mcp_session_id = %session_id,
                    error = %e,
                    "failed to send resources list_changed"
                );
                dead.push(session_id);
            }
        }

        if !dead.is_empty() {
            let mut map = self.peers.write();
            for id in dead {
                map.remove(&id);
            }
        }
    }

    async fn notify_prompt_list_changed(&self) {
        let peers: Vec<(String, Peer<RoleServer>)> = self
            .peers
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        let mut dead: Vec<String> = Vec::new();
        for (session_id, peer) in peers {
            if let Err(e) = peer.notify_prompt_list_changed().await {
                tracing::debug!(mcp_session_id = %session_id, error = %e, "failed to send prompts list_changed");
                dead.push(session_id);
            }
        }

        if !dead.is_empty() {
            let mut map = self.peers.write();
            for id in dead {
                map.remove(&id);
            }
        }
    }
}
