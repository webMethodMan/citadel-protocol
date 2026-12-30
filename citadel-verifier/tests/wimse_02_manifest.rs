use citadel_verifier::mcp_manifest::{MappingSource, McpBindingManifest};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn save_report_manifest_parses_and_digest_matches() {
    let root = repo_root();
    let manifest_raw = fs::read_to_string(root.join("conformance/examples/save-report.manifest.json"))
        .expect("read save-report.manifest.json");
    let tool_raw = fs::read_to_string(root.join("conformance/fixtures/save_report.tool.json"))
        .expect("read save_report.tool.json");

    let manifest: McpBindingManifest =
        serde_json::from_str(&manifest_raw).expect("deserialize McpBindingManifest");
    assert_eq!(manifest.schema_version, "0.2");
    assert_eq!(manifest.mapping_source, MappingSource::ExplicitManifest);
    assert_eq!(manifest.tool_name, "save_report");

    let tool: Value = serde_json::from_str(&tool_raw).expect("parse save_report.tool.json");
    let payload = json!({
        "description": tool["description"],
        "inputSchema": tool["inputSchema"],
        "name": tool["name"],
    });

    let canonical = serde_json::to_vec(&payload).expect("serialize canonical payload");
    let computed = format!("sha256:{}", to_hex(&Sha256::digest(canonical)));

    assert_eq!(manifest.tool_definition_digest, computed);
}
