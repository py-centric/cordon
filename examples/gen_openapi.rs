use cordon::api::openapi::build_openapi_spec;
use std::fs;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let spec = build_openapi_spec();
    let json = serde_json::to_string_pretty(&spec)?;
    fs::write("docs/api/openapi.json", json)?;
    println!("OpenAPI spec written to docs/api/openapi.json");
    Ok(())
}
