//! OpenAPI 3.1.0 specification emitter for the Cordon HTTP Control Plane.

use serde_json::{Value, json};

mod extensions;

/// Builds the OpenAPI 3.1.0 specification document for the Cordon Control Plane.
#[must_use]
pub fn build_openapi_spec() -> Value {
    let mut spec = json!({
        "openapi": "3.1.0",
        "info": {
            "title": "PyCentric Cordon Control Plane API",
            "version": env!("CARGO_PKG_VERSION"),
            "license": {
                "name": "AGPL-3.0-only"
            },
            "description": "Zero-unsafe Rust Linux execution sandbox and L3-L7 network telemetry control plane."
        },
        "servers": [
            { "url": "http://127.0.0.1:8095", "description": "Local loopback control plane" }
        ],
        "paths": {
            "/health": { "get": { "summary": "Control plane health status", "responses": { "200": { "description": "Healthy" } } } },
            "/health/liveness": { "get": { "summary": "Kubernetes/systemd liveness probe", "responses": { "200": { "description": "Alive" } } } },
            "/health/readiness": { "get": { "summary": "Readiness probe", "responses": { "200": { "description": "Ready" } } } },
            "/health/dependencies": { "get": { "summary": "Host LSM and sandbox toolchain diagnostics", "responses": { "200": { "description": "Diagnostics report" } } } },
            "/metrics": { "get": { "summary": "Prometheus text exposition metrics", "responses": { "200": { "description": "Prometheus metrics" } } } },
            "/openapi.json": { "get": { "summary": "OpenAPI 3.1.0 schema document", "responses": { "200": { "description": "OpenAPI 3.1.0 JSON" } } } },
            "/api/v1/health": { "get": { "summary": "API v1 health status", "responses": { "200": { "description": "Healthy" } } } },
            "/api/v1/meta": { "get": { "summary": "Build and AGPL-3.0-only legal notice metadata", "responses": { "200": { "description": "Metadata" } } } },
            "/api/v1/profiles": { "get": { "summary": "List built-in workload isolation profiles", "responses": { "200": { "description": "Profile list" } } } },
            "/api/v1/profiles/{profile}": {
                "get": {
                    "summary": "Retrieve a single workload profile",
                    "parameters": [{ "name": "profile", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "responses": { "200": { "description": "Profile" }, "404": { "$ref": "#/components/responses/Problem" } }
                }
            },
            "/api/v1/templates": { "get": { "summary": "List reproducible Cordonfile templates", "responses": { "200": { "description": "Templates" } } } },
            "/api/v1/doctor": { "get": { "summary": "Run host kernel LSM and sandbox toolchain checks", "responses": { "200": { "description": "Doctor report" } } } },
            "/api/v1/apparmor/{profile}": {
                "get": {
                    "summary": "Render AppArmor 4.0 MAC profile",
                    "parameters": [{ "name": "profile", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "responses": { "200": { "description": "AppArmor policy" }, "404": { "$ref": "#/components/responses/Problem" } }
                }
            },
            "/api/v1/network/{profile}": {
                "get": {
                    "summary": "Render Linux network namespace setup commands",
                    "parameters": [{ "name": "profile", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "responses": { "200": { "description": "Network commands" }, "404": { "$ref": "#/components/responses/Problem" } }
                }
            },
            "/api/v1/events": {
                "get": {
                    "summary": "Fetch recent audit telemetry events",
                    "parameters": [{ "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1 } }],
                    "responses": { "200": { "description": "Audit events" } }
                }
            },
            "/api/v1/sandboxes": {
                "get": { "summary": "List stored sandbox definitions", "responses": { "200": { "description": "Sandbox list" } } },
                "post": {
                    "summary": "Create a sandbox definition",
                    "parameters": [{ "$ref": "#/components/parameters/IdempotencyKey" }],
                    "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SandboxCreateRequest" } } } },
                    "responses": { "200": { "description": "Created sandbox" }, "400": { "$ref": "#/components/responses/Problem" } }
                }
            },
            "/api/v1/sandboxes/{id}": {
                "get": {
                    "summary": "Get a sandbox definition",
                    "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "responses": { "200": { "description": "Sandbox" }, "400": { "$ref": "#/components/responses/Problem" } }
                },
                "put": {
                    "summary": "Update a sandbox definition",
                    "parameters": [
                        { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
                        { "$ref": "#/components/parameters/IdempotencyKey" }
                    ],
                    "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SandboxUpdateRequest" } } } },
                    "responses": { "200": { "description": "Updated sandbox" }, "400": { "$ref": "#/components/responses/Problem" } }
                },
                "delete": {
                    "summary": "Delete a sandbox definition",
                    "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "responses": { "200": { "description": "Deleted sandbox" }, "400": { "$ref": "#/components/responses/Problem" } }
                }
            },
            "/api/v1/sandboxes/{id}/compile": {
                "post": {
                    "summary": "Compile a stored sandbox definition",
                    "parameters": [
                        { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
                        { "$ref": "#/components/parameters/IdempotencyKey" }
                    ],
                    "responses": { "200": { "description": "Compiled launch plan" }, "400": { "$ref": "#/components/responses/Problem" } }
                }
            },
            "/api/v1/sandboxes/{id}/events": {
                "get": {
                    "summary": "List audit events associated with a sandbox",
                    "parameters": [
                        { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
                        { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1 } }
                    ],
                    "responses": { "200": { "description": "Sandbox audit events" } }
                }
            },
            "/api/v1/sandboxes/{id}/run": {
                "post": {
                    "summary": "Start a sandbox as a managed job",
                    "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "responses": { "200": { "description": "Started job" }, "422": { "$ref": "#/components/responses/Problem" } }
                }
            },
            "/api/v1/sandboxes/{id}/stop": {
                "post": {
                    "summary": "Stop the active sandbox job",
                    "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "responses": { "200": { "description": "Stopped job" }, "422": { "$ref": "#/components/responses/Problem" } }
                }
            },
            "/api/v1/sandboxes/{id}/status": {
                "get": {
                    "summary": "Get the latest sandbox job status",
                    "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "responses": { "200": { "description": "Job status or null" } }
                }
            },
            "/api/v1/sandboxes/{id}/logs": {
                "get": {
                    "summary": "Read the latest sandbox job log",
                    "parameters": [
                        { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
                        { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1 } }
                    ],
                    "responses": { "200": { "description": "Job log lines" } }
                }
            },
            "/api/v1/sandboxes/{id}/snapshots": {
                "post": {
                    "summary": "Create a named Firecracker snapshot",
                    "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "requestBody": { "required": true, "content": { "application/json": { "schema": { "type": "object", "required": ["name"], "properties": { "name": { "type": "string" } } } } } },
                    "responses": { "200": { "description": "Snapshot job" }, "422": { "$ref": "#/components/responses/Problem" } }
                }
            },
            "/api/v1/snapshots": {
                "get": { "summary": "List named snapshots", "responses": { "200": { "description": "Snapshot inventory" } } }
            },
            "/api/v1/snapshots/{name}": {
                "delete": {
                    "summary": "Delete a named snapshot",
                    "parameters": [{ "name": "name", "in": "path", "required": true, "schema": { "type": "string" } }],
                    "responses": { "200": { "description": "Deleted" }, "422": { "$ref": "#/components/responses/Problem" } }
                }
            },
            "/api/v1/jobs": {
                "get": { "summary": "List sandbox jobs", "responses": { "200": { "description": "Job list" } } }
            },
            "/api/v1/images": {
                "get": { "summary": "List allowlisted MicroVM kernel and rootfs images", "responses": { "200": { "description": "Image inventory" } } }
            },
            "/api/v1/compile": {
                "post": {
                    "summary": "Compile a sandbox launch plan",
                    "parameters": [{ "$ref": "#/components/parameters/IdempotencyKey" }],
                    "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/CompileLaunchRequest" } } } },
                    "responses": { "200": { "description": "Compiled launch plan" }, "400": { "$ref": "#/components/responses/Problem" } }
                }
            },
            "/api/v1/compile-config": {
                "post": {
                    "summary": "Compile a sandbox launch plan from Cordonfile/TOML config",
                    "parameters": [{ "$ref": "#/components/parameters/IdempotencyKey" }],
                    "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/CompileConfigRequest" } } } },
                    "responses": { "200": { "description": "Compiled launch plan" }, "400": { "$ref": "#/components/responses/Problem" } }
                }
            },
            "/api/v1/evaluate-l7": {
                "post": {
                    "summary": "Evaluate an outbound HTTP/HTTPS flow against L7 policy",
                    "parameters": [{ "$ref": "#/components/parameters/IdempotencyKey" }],
                    "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/EvaluateL7Request" } } } },
                    "responses": { "200": { "description": "L7 policy decision" }, "400": { "$ref": "#/components/responses/Problem" } }
                }
            }
        },
        "components": {
            "parameters": {
                "IdempotencyKey": {
                    "name": "Idempotency-Key",
                    "in": "header",
                    "required": false,
                    "schema": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "description": "Optional client idempotency correlation key echoed on the response."
                }
            },
            "responses": {
                "Problem": {
                    "description": "RFC 7807 Problem Details",
                    "content": { "application/problem+json": { "schema": { "$ref": "#/components/schemas/ProblemDetails" } } }
                }
            },
            "schemas": {
                "CompileLaunchRequest": {
                    "type": "object",
                    "required": ["workspace", "command"],
                    "properties": {
                        "profile": { "type": "string", "default": "ai-agent" },
                        "workspace": { "type": "string" },
                        "command": { "type": "array", "items": { "type": "string" } },
                        "extra_masked_binaries": { "type": "array", "items": { "type": "string" } },
                        "extra_rw_paths": { "type": "array", "items": { "type": "string" } },
                        "vm": { "$ref": "#/components/schemas/RawMicroVmSpec" }
                    }
                },
                "SandboxCreateRequest": {
                    "type": "object",
                    "required": ["name", "profile", "workspace"],
                    "properties": {
                        "name": { "type": "string" },
                        "profile": { "type": "string" },
                        "workspace": { "type": "string" },
                        "config_content": { "type": "string" },
                        "config_format": { "type": "string", "enum": ["cordonfile", "toml", "json"] },
                        "command": { "type": "array", "items": { "type": "string" } },
                        "memory_limit_mb": { "type": "integer", "minimum": 0 },
                        "cpu_quota_percent": { "type": "integer", "minimum": 0 },
                        "pids_max": { "type": "integer", "minimum": 0 },
                        "microvm": { "$ref": "#/components/schemas/RawMicroVmSpec" }
                    }
                },
                "SandboxUpdateRequest": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "profile": { "type": "string" },
                        "workspace": { "type": "string" },
                        "config_content": { "type": "string" },
                        "config_format": { "type": "string" },
                        "clear_config": { "type": "boolean" },
                        "command": { "type": "array", "items": { "type": "string" } },
                        "memory_limit_mb": { "type": "integer", "minimum": 0 },
                        "clear_memory_limit_mb": { "type": "boolean" },
                        "cpu_quota_percent": { "type": "integer", "minimum": 0 },
                        "clear_cpu_quota_percent": { "type": "boolean" },
                        "pids_max": { "type": "integer", "minimum": 0 },
                        "clear_pids_max": { "type": "boolean" },
                        "microvm": { "$ref": "#/components/schemas/RawMicroVmSpec" },
                        "clear_microvm": { "type": "boolean" },
                        "status": { "type": "string", "enum": ["configured", "running", "stopped", "error"] }
                    }
                },
                "RawMicroVmSpec": {
                    "type": "object",
                    "properties": {
                        "backend": { "type": "string", "enum": ["native-bwrap", "qemu-microvm", "firecracker", "krun"] },
                        "vcpus": { "type": "integer", "minimum": 1, "maximum": 32 },
                        "memory_mib": { "type": "integer", "minimum": 128, "maximum": 65536 },
                        "disk_mode": { "type": "string", "enum": ["virtio-fs-live", "ephemeral-tmpfs", "btrfs-cow-overlay", "snapshot-restore"] },
                        "kernel_image": { "type": "string" },
                        "rootfs_image": { "type": "string" },
                        "snapshot": { "type": "string" },
                        "rate_limits": {
                            "type": "object",
                            "properties": {
                                "disk_iops": { "type": "integer", "minimum": 0 },
                                "disk_bandwidth_mib_s": { "type": "integer", "minimum": 0 },
                                "net_bandwidth_mbit_s": { "type": "integer", "minimum": 0 }
                            }
                        }
                    }
                },
                "CompileConfigRequest": {
                    "type": "object",
                    "required": ["config_content"],
                    "properties": {
                        "config_content": { "type": "string" },
                        "workspace_override": { "type": "string" },
                        "format": { "type": "string", "enum": ["cordonfile", "toml"] },
                        "command_override": { "type": "array", "items": { "type": "string" } }
                    }
                },
                "EvaluateL7Request": {
                    "type": "object",
                    "required": ["profile", "url"],
                    "properties": {
                        "url": { "type": "string" },
                        "method": { "type": "string", "default": "GET" },
                        "body": { "type": ["string", "null"] },
                        "profile": { "type": "string", "default": "ai-agent" }
                    }
                },
                "ProblemDetails": {
                    "type": "object",
                    "required": ["type", "title", "status", "detail", "instance", "trace_id"],
                    "properties": {
                        "type": { "type": "string" },
                        "title": { "type": "string" },
                        "status": { "type": "integer" },
                        "detail": { "type": "string" },
                        "instance": { "type": "string" },
                        "trace_id": { "type": "string" }
                    }
                }
            }
        }
    });
    extensions::extend(&mut spec);
    spec
}

#[cfg(test)]
#[path = "openapi/openapi_tests.rs"]
mod tests;
