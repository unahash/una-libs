// SPDX-License-Identifier: MPL-2.0
//! Overview API documents, pinned installation templates, release channels, boot proofs,
//! and verification helpers.

pub mod boot;
pub mod channel;
pub mod install;
pub mod overview;
pub mod template;
pub mod verify;

pub use boot::{BootProof, ExpectedBoot};
pub use channel::{is_newer_version, parse_semver, Channel, PrereleaseId, SemVer};
pub use install::{InstallationRecord, TemplateRef, INSTALLATION_SCHEMA_VERSION};
pub use overview::{
    Adapter, Board, BoardSchema, Chip, Error, ErrorResponse, Field, Hashboards, Metric, Scalar,
    Source, Summary, Widget, WidgetContent, WidgetContribution, HASHBOARDS_PATH, HEALTH_PATH,
    SOURCE_PLUGIN, SOURCE_SOLUTION, SUMMARY_PATH,
};
pub use template::{
    manifest_digest, resolve_installation_layout, ArtifactRef, Compatibility, ContractError,
    NandLayout, NandPartition, TemplateManifest, MAX_MANIFEST_BYTES, TEMPLATE_SCHEMA_VERSION,
};
pub use verify::{
    is_valid_http_authority, is_valid_sha256_hex, parse_ed25519_key_bytes, SignedEnvelope,
    VerifyError, ED25519_SPKI_PREFIX,
};
#[cfg(feature = "ed25519")]
pub use verify::{
    parse_ed25519_key, verify_ed25519_detached, verify_signed_envelope, Signature, VerifyingKey,
};

use serde::{Deserialize, Deserializer};

// The supported Go wire accepts null as the default for optional values.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}
