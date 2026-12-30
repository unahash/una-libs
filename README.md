# una-libs

Shared Rust contracts, protocol codecs, proof verifiers, and NAND MTD primitives powering the UNAHASH open-source mining ecosystem.

[![CI](https://github.com/unahash/una-libs/actions/workflows/ci.yml/badge.svg)](https://github.com/unahash/una-libs/actions/workflows/ci.yml)
[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)
[![Rust 1.100+](https://img.shields.io/badge/rust-1.100%2B-dea584.svg)](Cargo.toml)
[![Website](https://img.shields.io/badge/web-unahash.com-18181b.svg)](https://unahash.com)
[![Docs](https://img.shields.io/badge/docs-docs.unahash.com-18181b.svg)](https://docs.unahash.com)

All crates in this workspace are licensed under the [Mozilla Public License 2.0](LICENSE) and require Rust `1.100` or newer.

> [!NOTE]
> Workspace lints set `unsafe_code = "forbid"`. Four crates (`una-libs`, `una-sv2-wire`, `una-equihash-verifier`, and `una-stratum-codec`) enforce `#![forbid(unsafe_code)]` unconditionally. `una-mtd` enforces `#![cfg_attr(not(target_os = "linux"), forbid(unsafe_code))]` and `#![deny(unsafe_op_in_unsafe_fn)]` to isolate Linux `MEMERASE` `ioctl` calls.

## Architecture & Consumers

```mermaid
flowchart LR
    subgraph LIBS["una-libs workspace (MPL-2.0)"]
        C_CORE["una-libs (contracts + Ed25519)"]
        C_SV2["una-sv2-wire (SV2 + ext 0x5343)"]
        C_EQ["una-equihash-verifier (Equihash 200,9)"]
        C_STRAT["una-stratum-codec (V1 + ZEC V2 0x5a45)"]
        C_MTD["una-mtd (Linux NAND MTD)"]
    end

    subgraph OS["una-os (AGPL-3.0-only)"]
        OS_UI["miner-ui"]
        OS_WEB["miner-web"]
        OS_RT["una-runtime"]
    end

    subgraph AXE["una-axe (GPL-3.0-or-later)"]
        AXE_FW["crates/una-sv2 (ESP32-S3 firmware)"]
        AXE_CTL["una-control (LAN companion)"]
    end

    FLASH["una-flash (AGPL-3.0-only, standalone verifier + una-mtd-helper)"]

    OS_UI --> C_CORE
    OS_WEB --> C_CORE
    OS_RT --> C_CORE

    AXE_FW --> C_SV2
    AXE_CTL --> C_SV2

    FLASH -. "compatible wire + signing contracts" .-> C_CORE
    FLASH -. "compatible NAND safety model" .-> C_MTD
```

Solid arrows represent direct Cargo git dependencies pinned to a release revision of `una-libs`; dashed arrows indicate compatible wire and safety contracts implemented independently in `una-flash`.

## Workspace Crates

| Crate | Path | Safety | Description |
| --- | --- | --- | --- |
| `una-libs` | `crates/una-libs` | `#![forbid(unsafe_code)]` | Shared UNA OS JSON wire contracts: overview provider/API types, pinned installation template validation, release channels & SemVer ordering, boot proof/expected-boot schemas, and Ed25519 / SHA-256 / authority verification helpers. |
| `una-sv2-wire` | `crates/una-sv2-wire` | `#![forbid(unsafe_code)]` | Canonical single source of truth for Stratum V2 6-byte framing, `SetupConnection` and `RequestExtensions` binary handshakes, and UNA SV2 extension `0x5343` JSON messages (with optional BIP 320 `version_mask` / `version_bits`). |
| `una-equihash-verifier` | `crates/una-equihash-verifier` | `#![forbid(unsafe_code)]` | Zcash Equihash `(200, 9)` proof validation, SHA-256d share hashing, and little-endian digest target comparison. |
| `una-stratum-codec` | `crates/una-stratum-codec` | `#![forbid(unsafe_code)]` | Bounded newline-delimited JSON framing for Stratum V1 (`v1`) and 6-byte frame headers for UNA's Zcash V2 extension `0x5a45` (`zec-v2`). |
| `una-mtd` | `crates/una-mtd` | `#![cfg_attr(not(target_os = "linux"), forbid(unsafe_code))]` | Linux NAND MTD geometry/health validation, `MEMERASE` block erase, page-aligned writes skipping erased `0xff` pages, and `0xff`-padded full-partition SHA-256 verification. |

## Feature Flags

### `una-libs`

- `default = ["ed25519"]`
- `ed25519`: enables Ed25519 public key parsing (`raw`, `hex`, and SPKI PEM) and strict detached/envelope signature verification via `ed25519-dalek`.
- `strict-overview`: rejects unknown fields on overview JSON documents, requires string values when optional `id`/`unit` fields are present, and validates `Scalar` JSON tokens before arbitrary-precision number decoding.

### `una-stratum-codec`

- `default = ["v1", "zec-v2"]`
- `v1`: enables bounded Stratum V1 JSON line framing.
- `zec-v2`: enables UNA Zcash V2 (`0x5a45`) frame header encoding and decoding.

## Quick Start (Cargo)

Pin downstream crates to a specific immutable commit revision:

```toml
[dependencies]
una-libs = { git = "https://github.com/unahash/una-libs.git", rev = "eddf5043d08b626c7836ebcc16890a3851b6cd4f", features = ["strict-overview", "ed25519"] }
una-sv2-wire = { git = "https://github.com/unahash/una-libs.git", rev = "eddf5043d08b626c7836ebcc16890a3851b6cd4f" }
```

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo test --workspace --all-features
cargo test --workspace --no-default-features
```

## License

Licensed under the [Mozilla Public License 2.0 (`MPL-2.0`)](LICENSE).

## UNAHASH Open-Source Ecosystem

| Repository | Description | License |
| --- | --- | --- |
| [`unahash/una-os`](https://github.com/unahash/una-os) | Mining OS Web UI, Telemetry Backend & On-Device Runtime | `AGPL-3.0-only` |
| [`unahash/una-flash`](https://github.com/unahash/una-flash) | Cross-Platform Installer & Ed25519 Release Verifier | `AGPL-3.0-only` |
| [`unahash/una-libs`](https://github.com/unahash/una-libs) | Shared Rust Contracts, SV2 Wire (`ext 0x5343`), Equihash, Stratum & MTD | `MPL-2.0` |
| [`unahash/una-axe`](https://github.com/unahash/una-axe) | Bitaxe / NerdQAxe++ ESP32-S3 Firmware & `una-control` Companion | `GPL-3.0-or-later` |

[Website](https://unahash.com) · [Documentation](https://docs.unahash.com) · [Releases](https://releases.unahash.com) · [OCI Hub](https://hub.unahash.com)
