//! Editor and retained-job API contracts and server-side query parameters.

use serde_json::{Value, json};

#[allow(clippy::needless_pass_by_value)]
fn parameter(name: &str, location: &str, schema: Value, description: &str) -> Value {
    json!({
        "name": name, "in": location, "required": location == "path",
        "schema": schema, "description": description
    })
}

fn text_query(name: &str, description: &str) -> Value {
    parameter(name, "query", json!({"type": "string"}), description)
}

#[allow(clippy::needless_pass_by_value)]
fn response(schema: Value) -> Value {
    json!({"description": "Success", "content": {"application/json": {"schema": schema}}})
}

#[allow(clippy::needless_pass_by_value)]
fn get(summary: &str, parameters: Vec<Value>, schema: Value) -> Value {
    json!({"get": {
        "summary": summary, "parameters": parameters,
        "responses": {
            "200": response(schema),
            "400": {"$ref": "#/components/responses/Problem"},
            "401": {"$ref": "#/components/responses/Problem"},
            "404": {"$ref": "#/components/responses/Problem"}
        }
    }})
}

#[allow(clippy::needless_pass_by_value)]
fn editor_post(summary: &str, schema: Value) -> Value {
    json!({"post": {
        "summary": summary,
        "parameters": [{"$ref": "#/components/parameters/IdempotencyKey"}],
        "requestBody": {"required": true, "content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/ConfigEditorRequest"}
        }}},
        "responses": {
            "200": response(schema),
            "400": {"$ref": "#/components/responses/Problem"},
            "401": {"$ref": "#/components/responses/Problem"},
            "404": {"$ref": "#/components/responses/Problem"},
            "413": {"$ref": "#/components/responses/Problem"},
            "422": {"$ref": "#/components/responses/Problem"},
            "429": {"$ref": "#/components/responses/Problem"}
        }
    }})
}

pub(super) fn extend(spec: &mut Value) {
    let limit = parameter(
        "limit",
        "query",
        json!({
            "type": "integer", "minimum": 1, "maximum": 5000
        }),
        "Applied after filtering; values are clamped to 1..5000.",
    );
    for path in ["/api/v1/events", "/api/v1/sandboxes/{id}/events"] {
        if let Some(parameters) = spec["paths"][path]["get"]["parameters"].as_array_mut() {
            parameters.retain(|p| p["name"] != "limit");
            parameters.extend([
                limit.clone(),
                text_query("q", "Case-insensitive substring across event text and details."),
                parameter("severity", "query", json!({"type": "string"}),
                    "Exact case-insensitive INFO, WARNING or CRITICAL. Unknown values match no events."),
                parameter("verdict", "query", json!({"type": "string"}),
                    "Exact case-insensitive ALLOW, BLOCK or AUDIT. Unknown values match no events."),
                text_query("profile", "Exact profile slug."),
            ]);
        }
    }
    let job_id = parameter(
        "job_id",
        "path",
        json!({"type": "string"}),
        "Retained job UUID.",
    );
    let q = text_query("q", "Case-insensitive substring, filtered before limit.");
    spec["paths"]["/api/v1/jobs"] = get(
        "List retained jobs, newest first. Omitted limit returns the legacy complete array.",
        vec![
            limit.clone(),
            q.clone(),
            text_query("sandbox_id", "Exact sandbox UUID."),
            text_query(
                "status",
                "Case-insensitive running, exited, failed or stopped.",
            ),
            text_query("kind", "Case-insensitive run or snapshot_create."),
        ],
        json!({"type": "array", "items": {"$ref": "#/components/schemas/SandboxJob"}}),
    );
    spec["paths"]["/api/v1/jobs/{job_id}"] = get(
        "Get retained job status by stable identity. Jobs are process-local and lost on server restart.",
        vec![job_id.clone()],
        json!({"$ref": "#/components/schemas/SandboxJob"}),
    );
    let logs_schema = json!({"type": "object", "required": ["lines"], "properties": {
        "lines": {"type": "array", "items": {"type": "string"}}
    }});
    spec["paths"]["/api/v1/jobs/{job_id}/logs"] = get(
        "Read newest matching log lines for a retained job, returned oldest first. Default limit 200.",
        vec![job_id, limit.clone(), q.clone()],
        logs_schema.clone(),
    );
    if let Some(parameters) =
        spec["paths"]["/api/v1/sandboxes/{id}/logs"]["get"]["parameters"].as_array_mut()
    {
        parameters.retain(|p| p["name"] != "limit");
        parameters.extend([limit, q]);
    }
    let config_ref = json!({"$ref": "#/components/schemas/CordonEnvironmentConfig"});
    let content_schema = json!({
        "type": "object", "required": ["format", "config_content", "config"],
        "properties": {
            "slug": {"type": "string"}, "format": {"type": "string"},
            "config_content": {"type": "string"}, "config": config_ref
        }
    });
    spec["paths"]["/api/v1/config/schema"] = get(
        "Standalone JSON Schema 2020-12 for the complete JSON configuration representation.",
        vec![],
        json!({"type": "object"}),
    );
    spec["paths"]["/api/v1/config/validate"] = editor_post(
        "Validate config syntax and declarative semantics without compiling mounts or launching host policy. Does not verify live host prerequisites.",
        json!({"type": "object", "required": ["valid", "config"], "properties": {
            "valid": {"const": true}, "config": config_ref
        }}),
    );
    spec["paths"]["/api/v1/config/normalize"] = editor_post(
        "Normalize with existing config serializers. JSON is lossless; unsupported or lossy conversions return 400 rather than discarding fields.",
        content_schema.clone(),
    );
    spec["paths"]["/api/v1/templates/{slug}"] = get(
        "Get real starter content. JSON is lossless; a requested legacy format that cannot represent the template returns 400.",
        vec![
            parameter(
                "slug",
                "path",
                json!({"type": "string"}),
                "Built-in template slug.",
            ),
            parameter(
                "format",
                "query",
                json!({
                    "type": "string", "enum": ["json", "toml", "cordonfile"], "default": "json"
                }),
                "Output syntax.",
            ),
        ],
        content_schema,
    );
    let schemas = &mut spec["components"]["schemas"];
    schemas["ConfigEditorRequest"] = json!({
        "type": "object", "required": ["config_content"], "properties": {
            "config_content": {"type": "string"},
            "format": {"type": "string", "enum": ["json", "toml", "cordonfile", "dockerfile"], "default": "cordonfile"},
            "output_format": {"type": "string", "enum": ["json", "toml", "cordonfile"], "default": "json"},
            "workspace_override": {"type": ["string", "null"]},
            "command_override": {"type": "array", "items": {"type": "string"}}
        }
    });
    let mut config_schema = super::super::config_schema::build_schema();
    if let Some(object) = config_schema.as_object_mut() {
        object.remove("$schema");
    }
    schemas["CordonEnvironmentConfig"] = config_schema;
    schemas["RawMicroVmSpec"] = super::super::config_schema::vm_schema();
    schemas["CompileConfigRequest"]["properties"]["format"] = json!({
        "type": "string", "enum": ["cordonfile", "dockerfile", "toml", "json"], "default": "cordonfile"
    });
    schemas["SandboxCreateRequest"]["properties"]["command"]["description"] = json!(
        "Nonempty saved command overrides config CMD. Empty/omitted inherits config CMD, then defaults to /bin/bash --norc. Saved workspace and present quota/VM overrides apply identically to compile and run."
    );
    schemas["SandboxJob"] = json!({
        "type": "object",
        "required": ["job_id", "sandbox_id", "status", "pid", "exit_code", "started_at", "ended_at", "command", "kind"],
        "properties": {
            "job_id": {"type": "string"}, "sandbox_id": {"type": "string"},
            "status": {"enum": ["running", "exited", "failed", "stopped"]},
            "pid": {"type": ["integer", "null"]}, "exit_code": {"type": ["integer", "null"]},
            "started_at": {"type": "string"}, "ended_at": {"type": ["string", "null"]},
            "command": {"type": "array", "items": {"type": "string"}},
            "kind": {"enum": ["run", "snapshot_create"]}, "snapshot_name": {"type": "string"}
        }
    });
    schemas["JobLogsResponse"] = logs_schema;
    for path in [
        "/api/v1/sandboxes/{id}/run",
        "/api/v1/sandboxes/{id}/snapshots",
    ] {
        spec["paths"][path]["post"]["responses"]["200"] =
            response(json!({"$ref": "#/components/schemas/SandboxJob"}));
    }
}
