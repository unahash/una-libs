<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg" />
    <img alt="una-libs — Shared Rust Contracts, Stratum V2 Wire, Equihash, Stratum &amp; MTD" src="docs/assets/banner-dark.svg" width="100%" />
  </picture>
</p>

<p align="center">
  <a href="https://github.com/unahash/una-libs/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/unahash/una-libs/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="LICENSE"><img alt="License: MPL-2.0" src="https://img.shields.io/badge/license-MPL--2.0-16795a?style=flat-square" /></a>
  <a href="Cargo.toml"><img alt="Rust 1.100+" src="https://img.shields.io/badge/rust-1.100%2B-16202b?style=flat-square" /></a>
  <a href="https://unahash.com"><img alt="Website" src="https://img.shields.io/badge/web-unahash.com-be3f1c?style=flat-square" /></a>
  <a href="https://docs.unahash.com"><img alt="Docs" src="https://img.shields.io/badge/docs-docs.unahash.com-252036?style=flat-square" /></a>
</p>

Shared Rust contracts, protocol codecs, proof verifiers, and NAND MTD primitives powering the UNAHASH open-source mining ecosystem.

All crates in this workspace are licensed under the [Mozilla Public License 2.0](LICENSE) and require Rust `1.100` or newer.

> [!NOTE]
> Workspace lints set `unsafe_code = "forbid"`. Four crates (`una-libs`, `una-sv2-wire`, `una-equihash-verifier`, and `una-stratum-codec`) enforce `#![forbid(unsafe_code)]` unconditionally. `una-mtd` enforces `#![cfg_attr(not(target_os = "linux"), forbid(unsafe_code))]` and `#![deny(unsafe_op_in_unsafe_fn)]` to isolate Linux `MEMERASE` `ioctl` calls.

---

## Architecture & Consumers

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/crates-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/crates-light.svg" />
    <img alt="una-libs Workspace Crates and Downstream Ecosystem Consumers" src="docs/assets/crates-dark.svg" width="100%" />
  </picture>
</p>

Solid arrows represent direct Cargo git dependencies pinned to a release revision of `una-libs`; dashed arrows indicate compatible wire and safety contracts implemented independently in `una-flash`.

## Workspace Crates

| Crate | Path | Safety | Description |
| :--- | :--- | :--- | :--- |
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
una-libs = { git = "https://github.com/unahash/una-libs.git", rev = "3251c168f8b12223be61ebcf516db2b14b4505cd", features = ["strict-overview", "ed25519"] }
una-sv2-wire = { git = "https://github.com/unahash/una-libs.git", rev = "3251c168f8b12223be61ebcf516db2b14b4505cd" }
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

---

## UNAHASH Open-Source Ecosystem

| Repository | Description | License |
| :--- | :--- | :--- |
| [`unahash/una-os`](https://github.com/unahash/una-os) | Mining OS Web UI, Telemetry Backend & On-Device Runtime | `AGPL-3.0-only` |
| [`unahash/una-flash`](https://github.com/unahash/una-flash) | Cross-Platform Installer & Ed25519 Release Verifier | `AGPL-3.0-only` |
| [`unahash/una-libs`](https://github.com/unahash/una-libs) | Shared Rust Contracts, SV2 Wire (`ext 0x5343`), Equihash, Stratum & MTD | `MPL-2.0` |
| [`unahash/una-axe`](https://github.com/unahash/una-axe) | Bitaxe / NerdQAxe++ ESP32-S3 Firmware | `GPL-3.0-or-later` |

[Website](https://unahash.com) · [Documentation](https://docs.unahash.com) · [Releases](https://releases.unahash.com) · [OCI Hub](https://hub.unahash.com)
