// SPDX-License-Identifier: MPL-2.0
//! The installation record saved alongside the exact template manifest.

use serde::{Deserialize, Serialize};

pub const INSTALLATION_SCHEMA_VERSION: i64 = 1;

/// Identifies a released revision. The digest is the SHA-256 of the original manifest bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateRef {
    pub id: String,
    pub revision: String,
    pub digest: String,
}

/// The record written after a successful installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallationRecord {
    pub schema_version: i64,
    pub template: TemplateRef,
}
