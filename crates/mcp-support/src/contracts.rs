//! Stable contract fingerprints shared across transports and replicas.
use rmcp::model::{Prompt, Resource, Tool};
use serde_json::Value;
use sha2::Digest as _;

/// Hash tools by name, description, schemas and annotations.
///
/// # Panics
/// Panics if the contract cannot be serialized as JSON.
#[must_use]
pub fn tools_contract_hash(tools: &[Tool]) -> String {
    let mut entries: Vec<(String, String, Value, Value, Value)> = tools
        .iter()
        .map(|t| {
            let name = t.name.to_string();
            let description = t.description.as_deref().unwrap_or_default().to_string();
            let input_schema = canonicalize_json(&Value::Object(t.input_schema.as_ref().clone()));
            let output_schema = t.output_schema.as_ref().map_or(Value::Null, |s| {
                canonicalize_json(&Value::Object(s.as_ref().clone()))
            });
            let annotations = serde_json::to_value(&t.annotations).unwrap_or(Value::Null);
            let annotations = canonicalize_json(&annotations);
            (name, description, input_schema, output_schema, annotations)
        })
        .collect();

    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let v = Value::Array(
        entries
            .into_iter()
            .map(
                |(name, description, input_schema, output_schema, annotations)| {
                    serde_json::json!({
                        "name": name,
                        "description": description,
                        "inputSchema": input_schema,
                        "outputSchema": output_schema,
                        "annotations": annotations,
                    })
                },
            )
            .collect(),
    );

    let serialized = serde_json::to_string(&canonicalize_json(&v)).expect("valid json");
    hex::encode(sha2::Sha256::digest(serialized.as_bytes()))
}

/// Hash complete resource definitions ordered by URI.
///
/// # Panics
/// Panics if the contract cannot be serialized as JSON.
#[must_use]
pub fn resources_contract_hash(resources: &[Resource]) -> String {
    let mut entries: Vec<(String, Value)> = resources
        .iter()
        .map(|r| {
            let uri = r.uri.clone();
            let v = serde_json::to_value(r).expect("resource serializes");
            (uri, canonicalize_json(&v))
        })
        .collect();

    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let v = Value::Array(entries.into_iter().map(|(_k, v)| v).collect());
    let serialized = serde_json::to_string(&canonicalize_json(&v)).expect("valid json");
    hex::encode(sha2::Sha256::digest(serialized.as_bytes()))
}

/// Hash complete prompt definitions ordered by name.
///
/// # Panics
/// Panics if the contract cannot be serialized as JSON.
#[must_use]
pub fn prompts_contract_hash(prompts: &[Prompt]) -> String {
    let mut entries: Vec<(String, Value)> = prompts
        .iter()
        .map(|p| {
            let name = p.name.clone();
            let v = serde_json::to_value(p).expect("prompt serializes");
            (name, canonicalize_json(&v))
        })
        .collect();

    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let v = Value::Array(entries.into_iter().map(|(_k, v)| v).collect());
    let serialized = serde_json::to_string(&canonicalize_json(&v)).expect("valid json");
    hex::encode(sha2::Sha256::digest(serialized.as_bytes()))
}

#[must_use]
pub fn canonicalize_json(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().cloned().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for k in keys {
                if let Some(val) = map.get(&k) {
                    out.insert(k, canonicalize_json(val));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod digest_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn contract_digest_compatibility() {
        let mut tools: Vec<Tool> = serde_json::from_value(json!([
            {"name": "z", "inputSchema": {"type": "object"}},
            {"name": "read", "description": "Read a note", "title": "Display only",
             "inputSchema": {"properties": {"z": {"type": "number"}, "a": {"type": "string"}},
                             "required": ["z", "a"], "type": "object"},
             "outputSchema": {"type": "object", "properties": {"body": {"type": "string"}}},
             "annotations": {"readOnlyHint": true}, "_meta": {"ref": "ignored"}}
        ]))
        .unwrap();
        let mut resources = [
            Resource::new("file:///z", "Z"),
            Resource::new("file:///a", "A"),
        ];
        let mut prompts: Vec<Prompt> = serde_json::from_value(json!([
            {"name": "z"}, {"name": "a", "arguments": [{"name": "arg", "required": true}]}
        ]))
        .unwrap();

        let hashes = (
            tools_contract_hash(&tools),
            resources_contract_hash(&resources),
            prompts_contract_hash(&prompts),
        );
        // Golden digests from the two original implementations. Mixed-version
        // replicas must agree on the serialized contract.
        assert_eq!(
            hashes.0,
            "52ad4f9cee65d5497d2d109978394267d63a41fdf3ae50a21fa6805be0db42c4"
        );
        assert_eq!(
            hashes.1,
            "54b2ebb0e3a49579510fe359d8b80d54efcbb1542abf5655a96fd0cda9e1ef1b"
        );
        assert_eq!(
            hashes.2,
            "aeb196fb1367f07f0f89080fda96255fe31de473e6ab60fcfcb4252ce76c5dd8"
        );
        tools.reverse();
        resources.reverse();
        prompts.reverse();
        assert_eq!(tools_contract_hash(&tools), hashes.0);
        assert_eq!(resources_contract_hash(&resources), hashes.1);
        assert_eq!(prompts_contract_hash(&prompts), hashes.2);

        tools[0].meta = None;
        tools[0].title = None;
        assert_eq!(tools_contract_hash(&tools), hashes.0);
        let annotations = tools[0].annotations.take();
        assert_ne!(tools_contract_hash(&tools), hashes.0);
        tools[0].annotations = annotations;
        tools[0].output_schema = None;
        resources[0] = Resource::new("file:///a", "Updated");
        prompts[0].arguments = None;
        assert_ne!(tools_contract_hash(&tools), hashes.0);
        assert_ne!(resources_contract_hash(&resources), hashes.1);
        assert_ne!(prompts_contract_hash(&prompts), hashes.2);
    }
}
