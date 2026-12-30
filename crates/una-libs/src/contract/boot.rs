// SPDX-License-Identifier: MPL-2.0
//! Expected boot state and verified runtime boot proof documents.

use super::install::TemplateRef;
use serde::{Deserialize, Serialize};

/// Expected boot state persisted before booting a newly installed or staged NAND image.
///
/// `previous_boot_id` distinguishes initial installation from an in-place OTA update:
/// - `None`: initial installation written offline or by an installer before the first UNA OS boot.
/// - `Some(boot_id)`: OTA staging written from a running UNA OS instance so the runtime can prove
///   that a fresh reboot occurred (`current_boot_id != previous_boot_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedBoot {
    pub template: TemplateRef,
    pub image_bytes: u64,
    pub image_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_boot_id: Option<String>,
}

/// Runtime boot proof emitted into volatile storage once the booted image and template match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BootProof {
    pub boot_id: String,
    pub template: TemplateRef,
}
