// SPDX-License-Identifier: MPL-2.0
//! Read and validate the exact installation template saved by the installer.

use super::{install::INSTALLATION_SCHEMA_VERSION, null_as_default, InstallationRecord};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, error::Error, fmt};

pub const TEMPLATE_SCHEMA_VERSION: i64 = 1;

/// Maximum accepted serialized template manifest size (1 MiB).
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

/// Compatibility declared by a template revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Compatibility {
    pub device_id: String,
    pub board_id: String,
    pub board_revision: String,
    pub linux_abi: String,
}

/// An artifact within the template bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    pub path: String,
    pub digest: String,
}

/// One linear NAND address space with fixed erase-block-aligned partitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NandLayout {
    #[serde(default, deserialize_with = "null_as_default")]
    pub capacity_bytes: u64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub erase_block_bytes: u64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub partitions: Vec<NandPartition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NandPartition {
    pub name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub offset_bytes: u64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub size_bytes: u64,
}

/// One immutable revision of an installation template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplateManifest {
    #[serde(default, deserialize_with = "null_as_default")]
    pub schema_version: i64,
    pub id: String,
    pub revision: String,
    pub compatibility: Compatibility,
    pub kernel: ArtifactRef,
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub patches: Vec<ArtifactRef>,
    pub nand: NandLayout,
}

#[derive(Debug)]
pub enum ContractError {
    UnsupportedInstallationSchema(i64),
    ManifestTooLarge {
        size: usize,
        limit: usize,
    },
    ManifestDigestMismatch,
    DecodeManifest(serde_json::Error),
    TrailingManifestData(serde_json::Error),
    UnsupportedTemplateSchema(i64),
    TemplateIdentityMismatch,
    MissingCompatibility,
    InvalidArtifact {
        artifact: String,
        reason: &'static str,
    },
    InvalidNandCapacity,
    MissingPartitions,
    InvalidPartition {
        name: String,
        reason: &'static str,
    },
}

impl fmt::Display for ContractError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedInstallationSchema(version) => {
                write!(
                    formatter,
                    "unsupported installation schema version {version}"
                )
            }
            Self::ManifestTooLarge { size, limit } => {
                write!(
                    formatter,
                    "template manifest size {size} bytes exceeds maximum {limit} bytes"
                )
            }
            Self::ManifestDigestMismatch => formatter
                .write_str("template manifest digest does not match the installation record"),
            Self::DecodeManifest(error) => write!(formatter, "decode template manifest: {error}"),
            Self::TrailingManifestData(_) => {
                formatter.write_str("expected a single template manifest")
            }
            Self::UnsupportedTemplateSchema(version) => {
                write!(formatter, "unsupported template schema version {version}")
            }
            Self::TemplateIdentityMismatch => formatter.write_str(
                "template manifest ID or revision does not match the installation record",
            ),
            Self::MissingCompatibility => formatter.write_str(
                "template compatibility requires a device, board, board revision and Linux ABI",
            ),
            Self::InvalidArtifact { artifact, reason } => write!(formatter, "{artifact}: {reason}"),
            Self::InvalidNandCapacity => formatter
                .write_str("NAND capacity must be a positive multiple of the erase-block size"),
            Self::MissingPartitions => {
                formatter.write_str("NAND layout requires at least one partition")
            }
            Self::InvalidPartition { name, reason } => {
                write!(formatter, "NAND partition {name:?}: {reason}")
            }
        }
    }
}

impl Error for ContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DecodeManifest(error) | Self::TrailingManifestData(error) => Some(error),
            _ => None,
        }
    }
}

/// Computes the digest to store in an installation record from the original manifest bytes.
pub fn manifest_digest(manifest: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(manifest))
}

/// Returns the layout from the exact saved manifest after checking its size, digest, revision and
/// structure. The caller supplies the original bytes and the stored installation record.
pub fn resolve_installation_layout(
    record: &InstallationRecord,
    manifest: &[u8],
) -> Result<NandLayout, ContractError> {
    if record.schema_version != INSTALLATION_SCHEMA_VERSION {
        return Err(ContractError::UnsupportedInstallationSchema(
            record.schema_version,
        ));
    }
    if manifest.len() > MAX_MANIFEST_BYTES {
        return Err(ContractError::ManifestTooLarge {
            size: manifest.len(),
            limit: MAX_MANIFEST_BYTES,
        });
    }
    if record.template.digest != manifest_digest(manifest) {
        return Err(ContractError::ManifestDigestMismatch);
    }

    let mut decoder = serde_json::Deserializer::from_slice(manifest);
    let template =
        TemplateManifest::deserialize(&mut decoder).map_err(ContractError::DecodeManifest)?;
    decoder.end().map_err(ContractError::TrailingManifestData)?;
    if template.schema_version != TEMPLATE_SCHEMA_VERSION {
        return Err(ContractError::UnsupportedTemplateSchema(
            template.schema_version,
        ));
    }
    if template.id.trim().is_empty()
        || template.id != record.template.id
        || template.revision.trim().is_empty()
        || template.revision != record.template.revision
    {
        return Err(ContractError::TemplateIdentityMismatch);
    }
    let target = &template.compatibility;
    if [
        &target.device_id,
        &target.board_id,
        &target.board_revision,
        &target.linux_abi,
    ]
    .into_iter()
    .any(|field| field.trim().is_empty())
    {
        return Err(ContractError::MissingCompatibility);
    }
    validate_artifact(&template.kernel).map_err(|reason| ContractError::InvalidArtifact {
        artifact: "kernel".to_owned(),
        reason,
    })?;
    for patch in &template.patches {
        validate_artifact(patch).map_err(|reason| ContractError::InvalidArtifact {
            artifact: format!("patch {:?}", patch.path),
            reason,
        })?;
    }
    validate_nand(&template.nand)?;
    Ok(template.nand)
}

fn validate_artifact(artifact: &ArtifactRef) -> Result<(), &'static str> {
    if artifact.path.trim() != artifact.path
        || artifact.path.chars().any(char::is_control)
        || artifact.path.contains('\\')
        || artifact
            .path
            .split('/')
            .any(|component| matches!(component, "" | "." | ".."))
    {
        return Err("artifact path must name a file relative to the template bundle");
    }
    let digest = artifact
        .digest
        .strip_prefix("sha256:")
        .filter(|digest| digest.len() == 64 && !digest.bytes().any(|b| b.is_ascii_uppercase()))
        .ok_or("artifact digest must be a lowercase SHA-256 with the sha256: prefix")?;
    if !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("artifact digest must contain only hexadecimal digits");
    }
    Ok(())
}

fn validate_nand(layout: &NandLayout) -> Result<(), ContractError> {
    let capacity = layout.capacity_bytes;
    let block = layout.erase_block_bytes;
    if block == 0 || capacity == 0 || !capacity.is_multiple_of(block) {
        return Err(ContractError::InvalidNandCapacity);
    }
    if layout.partitions.is_empty() {
        return Err(ContractError::MissingPartitions);
    }

    let mut names = HashSet::new();
    let mut previous_end = 0;
    for partition in &layout.partitions {
        let invalid = |reason| ContractError::InvalidPartition {
            name: partition.name.clone(),
            reason,
        };
        if partition.name.trim().is_empty() || !names.insert(partition.name.as_str()) {
            return Err(invalid("invalid or duplicate name"));
        }
        let start = partition.offset_bytes;
        let size = partition.size_bytes;
        if size == 0 || !start.is_multiple_of(block) || !size.is_multiple_of(block) {
            return Err(invalid(
                "requires an aligned offset and positive aligned size",
            ));
        }
        let end = start
            .checked_add(size)
            .filter(|end| start >= previous_end && *end <= capacity)
            .ok_or_else(|| invalid("out of order, overlaps or exceeds capacity"))?;
        previous_end = end;
    }
    Ok(())
}
