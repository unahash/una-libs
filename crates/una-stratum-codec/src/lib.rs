// SPDX-License-Identifier: MPL-2.0
//! Wire framing for Stratum V1 and UNA's Zcash V2 extension.
#![forbid(unsafe_code)]

#[cfg(feature = "v1")]
pub mod v1;
#[cfg(feature = "zec-v2")]
pub mod zec_v2;
