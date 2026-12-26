pub mod goanywhere;
pub mod moveit;

use anyhow::Result;
use openmft_core::OpenMftConfig;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyVendor {
    GoAnywhere,
    MoveIt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationReport {
    pub source_vendor: LegacyVendor,
    pub partners_migrated: usize,
    pub workflows_migrated: usize,
    pub steps_migrated: usize,
    pub total_source_elements: usize,
    pub unsupported_elements: Vec<String>,
    pub warnings: Vec<String>,
    pub coverage_percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationResult {
    pub config: OpenMftConfig,
    pub yaml: String,
    pub report: MigrationReport,
}

pub fn migrate_xml(vendor: LegacyVendor, xml: &str) -> Result<MigrationResult> {
    match vendor {
        LegacyVendor::GoAnywhere => goanywhere::convert_goanywhere_xml(xml),
        LegacyVendor::MoveIt => moveit::convert_moveit_xml(xml),
    }
}

pub fn migrate_file(vendor: LegacyVendor, path: impl AsRef<Path>) -> Result<MigrationResult> {
    let xml = std::fs::read_to_string(path.as_ref())?;
    migrate_xml(vendor, &xml)
}

pub(crate) fn slugify(input: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in input.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('_');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "migrated_item".to_string()
    } else {
        trimmed
    }
}
