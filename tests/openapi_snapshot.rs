//! Zero-drift check for the checked-in OpenAPI 3.1.0 snapshot.

#[test]
fn checked_in_openapi_snapshot_matches_live_builder() {
    let snapshot = std::fs::read_to_string("docs/api/openapi.json")
        .unwrap_or_else(|e| panic!("read OpenAPI snapshot: {e}"));
    let disk: serde_json::Value =
        serde_json::from_str(&snapshot).unwrap_or_else(|e| panic!("parse snapshot: {e}"));
    let live = serde_json::to_value(cordon::api::openapi::build_openapi_spec())
        .unwrap_or_else(|e| panic!("serialize live spec: {e}"));
    assert_eq!(disk, live, "docs/api/openapi.json is stale");
}
