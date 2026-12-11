//! Export hook for `scripts/generate_operations_catalog.py`.

use eggsec_policy::catalog_export::operation_catalog_document;

const MARKER: &str = "EGGSEC_OPERATION_CATALOG_JSON:";

#[test]
fn export_operation_catalog_json_line() {
    if std::env::var("EGGSEC_EXPORT_OPERATION_CATALOG")
        .ok()
        .as_deref()
        != Some("1")
    {
        return;
    }
    let doc = operation_catalog_document();
    let json = serde_json::to_string(&doc).expect("catalog serializes");
    println!("{MARKER}{json}");
}
