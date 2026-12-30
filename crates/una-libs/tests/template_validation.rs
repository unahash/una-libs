// SPDX-License-Identifier: MPL-2.0
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use una_libs::contract::{install::InstallationRecord, template};

fn manifest() -> Value {
    json!({"schemaVersion": 1, "id": "z15", "revision": "r1",
        "compatibility": {"deviceId": "d", "boardId": "b", "boardRevision": "r", "linuxAbi": "armv7"},
        "kernel": {"path": "kernel/uImage", "digest": format!("sha256:{}", "0".repeat(64))},
        "nand": {"capacityBytes": 1024, "eraseBlockBytes": 128,
            "partitions": [{"name": "boot", "offsetBytes": 0, "sizeBytes": 256},
                           {"name": "root", "offsetBytes": 384, "sizeBytes": 640}]}})
}

fn record(bytes: &[u8]) -> InstallationRecord {
    serde_json::from_value(
        json!({"schemaVersion": 1, "template": {"id": "z15", "revision": "r1",
        "digest": format!("sha256:{:x}", Sha256::digest(bytes))}}),
    )
    .unwrap()
}

fn check_invalid(value: Value) {
    let bytes = serde_json::to_vec(&value).unwrap();
    assert!(
        template::resolve_installation_layout(&record(&bytes), &bytes).is_err(),
        "accepted {value}"
    );
}

#[test]
fn exact_bytes_and_valid_noncontiguous_layout() {
    let bytes = serde_json::to_vec(&manifest()).unwrap();
    let rec = record(&bytes);
    let layout = template::resolve_installation_layout(&rec, &bytes).unwrap();
    assert_eq!(serde_json::to_value(layout).unwrap(), manifest()["nand"]);
    let mut altered = bytes.clone();
    altered.push(b' ');
    assert!(template::resolve_installation_layout(&rec, &altered).is_err());
    assert!(template::resolve_installation_layout(&record(&altered), &altered).is_ok());

    let mut bad_record = serde_json::to_value(rec).unwrap();
    bad_record["schemaVersion"] = json!(2);
    assert!(template::resolve_installation_layout(
        &serde_json::from_value(bad_record).unwrap(),
        &bytes
    )
    .is_err());
    for digest in [
        "bad".to_owned(),
        format!("sha256:{}", "A".repeat(64)),
        format!("sha256:{}", "0".repeat(64)),
    ] {
        let mut bad = serde_json::to_value(record(&bytes)).unwrap();
        bad["template"]["digest"] = json!(digest);
        assert!(template::resolve_installation_layout(
            &serde_json::from_value(bad).unwrap(),
            &bytes
        )
        .is_err());
    }
}

#[test]
fn oversized_manifest_is_rejected() {
    let oversized = vec![b' '; template::MAX_MANIFEST_BYTES + 1];
    let rec = record(&oversized);
    let err = template::resolve_installation_layout(&rec, &oversized).unwrap_err();
    assert!(matches!(
        err,
        template::ContractError::ManifestTooLarge { .. }
    ));
}

#[test]
fn manifest_identity_schema_and_json_are_checked_after_digest() {
    for (key, value) in [
        ("schemaVersion", json!(2)),
        ("id", json!("other")),
        ("revision", json!("other")),
    ] {
        let mut m = manifest();
        m[key] = value;
        check_invalid(m);
    }
    for field in ["deviceId", "boardId", "boardRevision", "linuxAbi"] {
        let mut m = manifest();
        m["compatibility"][field] = json!(" ");
        check_invalid(m);
    }
    let mut m = manifest();
    m["unknown"] = json!(true);
    check_invalid(m);
    let mut bytes = serde_json::to_vec(&manifest()).unwrap();
    bytes.extend_from_slice(b" {} ");
    assert!(template::resolve_installation_layout(&record(&bytes), &bytes).is_err());
}

#[test]
fn artifact_references_are_relative_and_sha256_lowercase() {
    for path in [
        "",
        ".",
        "/absolute",
        "../escape",
        "a//b",
        "a\\b",
        " kernel/uImage",
        "kernel/uImage ",
        "\tkernel/uImage",
        "kernel/uImage\n",
        "kernel/\0uImage",
        "kernel/u\x1fImage",
    ] {
        let mut m = manifest();
        m["kernel"]["path"] = json!(path);
        check_invalid(m);
    }
    for digest in [
        "sha256:00".to_owned(),
        format!("sha256:{}", "A".repeat(64)),
        format!("sha256:{}", "g".repeat(64)),
    ] {
        let mut m = manifest();
        m["kernel"]["digest"] = json!(digest);
        check_invalid(m);
    }
    let mut m = manifest();
    m["patches"] = json!([{"path": "../bad", "digest": format!("sha256:{}", "0".repeat(64))}]);
    check_invalid(m);
}

#[test]
fn nand_geometry_and_partition_boundaries_are_enforced() {
    for (field, value) in [
        ("capacityBytes", 0),
        ("capacityBytes", 1023),
        ("eraseBlockBytes", 0),
    ] {
        let mut m = manifest();
        m["nand"][field] = json!(value);
        check_invalid(m);
    }
    let cases = [
        json!([]),
        json!([{"name":"", "offsetBytes":0,"sizeBytes":128}]),
        json!([{"name":"a", "offsetBytes":0,"sizeBytes":0}]),
        json!([{"name":"a", "offsetBytes":1,"sizeBytes":128}]),
        json!([{"name":"a", "offsetBytes":0,"sizeBytes":127}]),
        json!([{"name":"a", "offsetBytes":0,"sizeBytes":256},{"name":"a","offsetBytes":256,"sizeBytes":128}]),
        json!([{"name":"a", "offsetBytes":0,"sizeBytes":256},{"name":"b","offsetBytes":128,"sizeBytes":128}]),
        json!([{"name":"a", "offsetBytes":512,"sizeBytes":128},{"name":"b","offsetBytes":0,"sizeBytes":128}]),
        json!([{"name":"a", "offsetBytes":1024,"sizeBytes":128}]),
        json!([{"name":"a", "offsetBytes":896,"sizeBytes":256}]),
    ];
    for parts in cases {
        let mut m = manifest();
        m["nand"]["partitions"] = parts;
        check_invalid(m);
    }
    let mut overflow = manifest();
    overflow["nand"]["capacityBytes"] = json!(u64::MAX - 127);
    overflow["nand"]["partitions"] =
        json!([{"name":"overflow", "offsetBytes": u64::MAX - 127, "sizeBytes":128}]);
    check_invalid(overflow);
}
