// SPDX-License-Identifier: MPL-2.0
use serde_json::json;
use una_libs::contract::{
    boot::{BootProof, ExpectedBoot},
    channel::{is_newer_version, parse_semver, Channel, SemVer},
    install::TemplateRef,
    verify::{
        is_valid_http_authority, is_valid_sha256_hex, parse_ed25519_key_bytes, SignedEnvelope,
        ED25519_SPKI_PREFIX,
    },
};

#[test]
fn channel_parsing_serde_and_rank() {
    assert_eq!(Channel::parse("stable"), Some(Channel::Stable));
    assert_eq!(Channel::parse("rc"), Some(Channel::Rc));
    assert_eq!(Channel::parse("nightly"), Some(Channel::Nightly));
    assert_eq!(Channel::parse("STABLE"), None);
    assert_eq!(Channel::parse("beta"), None);
    assert_eq!(
        Channel::parse_ascii_case_insensitive(" RC "),
        Some(Channel::Rc)
    );

    assert_eq!(Channel::Stable.as_str(), "stable");
    assert_eq!(Channel::Rc.as_str(), "rc");
    assert_eq!(Channel::Nightly.as_str(), "nightly");
    assert_eq!(Channel::Stable.rank(), 0);
    assert_eq!(Channel::Rc.rank(), 1);
    assert_eq!(Channel::Nightly.rank(), 2);
    assert!(Channel::Stable < Channel::Rc);
    assert!(Channel::Rc < Channel::Nightly);

    assert_eq!(serde_json::to_value(Channel::Rc).unwrap(), json!("rc"));
    assert_eq!(
        serde_json::from_value::<Channel>(json!("nightly")).unwrap(),
        Channel::Nightly
    );
}

#[test]
fn semver_parsing_and_ordering() {
    assert!(is_newer_version("0.2.5", "0.3.0"));
    assert!(is_newer_version("0.2.9", "0.10.0"));
    assert!(is_newer_version("0.3.0-rc.1", "0.3.0"));
    assert!(is_newer_version("0.3.0-rc.1", "0.3.0-rc.2"));
    assert!(is_newer_version("0.3.0-rc.2", "0.3.0-rc.10"));
    assert!(is_newer_version("0.3.0-1", "0.3.0-alpha"));
    assert!(is_newer_version("0.3.0-alpha", "0.3.0-alpha.1"));
    assert!(is_newer_version("0.3.0-alpha.1", "0.3.0-beta.1"));
    assert!(is_newer_version("v0.3.0", "V0.3.1"));
    assert!(!is_newer_version("0.3.0", "0.3.0"));
    assert!(!is_newer_version("0.3.0", "0.3.0-rc.1"));
    assert!(!is_newer_version("0.3.1", "0.3.0"));
    assert!(!is_newer_version("0.3.0", "0.3.0+build.5"));
    assert!(!is_newer_version("not-a-version", "0.3.0"));

    // Build metadata ignored for equality and ordering
    assert_eq!(
        parse_semver("1.2.3+meta.1").unwrap(),
        parse_semver("1.2.3+meta.2").unwrap()
    );
    assert_eq!(
        "0.8.50-dev.1".parse::<SemVer>().unwrap().to_string(),
        "0.8.50-dev.1"
    );

    // Strict rejections
    for invalid in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "01.2.3",
        "1.02.3",
        "1.2.03",
        "1.2.3-",
        "1.2.3+",
        "1.2.3-rc..1",
        "1.2.3-01",
        "1.2.3-rc_1",
        "1.2.3+build_1",
        "1.2.3+build..1",
    ] {
        assert!(
            parse_semver(invalid).is_none(),
            "accepted invalid {invalid}"
        );
    }
}

#[test]
fn expected_boot_and_boot_proof_wire_contracts() {
    let template = TemplateRef {
        id: "z15e-zynq7000".into(),
        revision: "42".into(),
        digest: format!("sha256:{}", "a".repeat(64)),
    };

    // Initial install (no previousBootId)
    let initial = ExpectedBoot {
        template: template.clone(),
        image_bytes: 12_345_678,
        image_sha256: "b".repeat(64),
        previous_boot_id: None,
    };
    let initial_json = serde_json::to_value(&initial).unwrap();
    assert!(initial_json.get("previousBootId").is_none());
    assert_eq!(
        serde_json::from_value::<ExpectedBoot>(initial_json).unwrap(),
        initial
    );

    // OTA staged boot (with previousBootId)
    let staged = ExpectedBoot {
        template: template.clone(),
        image_bytes: 12_345_678,
        image_sha256: "c".repeat(64),
        previous_boot_id: Some("11111111-2222-3333-4444-555555555555".into()),
    };
    let staged_json = serde_json::to_value(&staged).unwrap();
    assert_eq!(
        staged_json["previousBootId"],
        json!("11111111-2222-3333-4444-555555555555")
    );
    assert_eq!(
        serde_json::from_value::<ExpectedBoot>(staged_json).unwrap(),
        staged
    );

    // Explicit null previousBootId decodes as None
    let null_prev: ExpectedBoot = serde_json::from_value(json!({
        "template": template.clone(),
        "imageBytes": 100,
        "imageSha256": "d".repeat(64),
        "previousBootId": null
    }))
    .unwrap();
    assert_eq!(null_prev.previous_boot_id, None);

    // Unknown fields rejected
    assert!(serde_json::from_value::<ExpectedBoot>(json!({
        "template": template.clone(),
        "imageBytes": 100,
        "imageSha256": "d".repeat(64),
        "extra": 1
    }))
    .is_err());

    let proof = BootProof {
        boot_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
        template,
    };
    let proof_json = serde_json::to_value(&proof).unwrap();
    assert_eq!(
        serde_json::from_value::<BootProof>(proof_json).unwrap(),
        proof
    );
    assert!(serde_json::from_value::<BootProof>(json!({
        "bootId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "template": {
            "id": "z15e-zynq7000",
            "revision": "42",
            "digest": format!("sha256:{}", "a".repeat(64))
        },
        "extra": true
    }))
    .is_err());
}

#[test]
fn sha256_and_http_authority_validation() {
    assert!(is_valid_sha256_hex(&"0123456789abcdef".repeat(4)));
    assert!(!is_valid_sha256_hex(&"0123456789ABCDEF".repeat(4)));
    assert!(!is_valid_sha256_hex(&"a".repeat(63)));
    assert!(!is_valid_sha256_hex(&"a".repeat(65)));
    assert!(!is_valid_sha256_hex(&"g".repeat(64)));

    for valid in [
        "localhost",
        "localhost:8080",
        "127.0.0.1",
        "127.0.0.1:8080",
        "updates.unahash.com",
        "updates.unahash.com:443",
        "antminer-s19.local",
        "[::1]",
        "[::1]:8080",
        "[2001:db8::1]:443",
    ] {
        assert!(is_valid_http_authority(valid), "expected valid: {valid}");
    }

    for invalid in [
        "",
        " ",
        "bad host.local",
        "user@antminer.local",
        "antminer.local/path",
        "http://antminer.local",
        "antminer.local#frag",
        "antminer.local?query=1",
        "antminer.local:",
        "antminer.local:99999",
        "antminer.local:abc",
        "antminer.local:80:80",
        ":8080",
        "-bad.local",
        "bad-.local",
        ".leading.dot",
        "trailing.dot.",
        "double..dot",
        "[::1",
        "::1",
        "[not-ipv6]:80",
        "[::1]:",
        "host\nname",
        "host\\path",
    ] {
        assert!(
            !is_valid_http_authority(invalid),
            "expected invalid: {invalid}"
        );
    }
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[test]
fn parse_ed25519_key_bytes_supports_raw_hex_and_spki_pem() {
    let raw = [0x42u8; 32];
    assert_eq!(parse_ed25519_key_bytes(&raw).unwrap(), raw);

    let hex_key = to_hex(&raw);
    assert_eq!(
        parse_ed25519_key_bytes(format!("  {hex_key}\n").as_bytes()).unwrap(),
        raw
    );

    let mut der = Vec::from(ED25519_SPKI_PREFIX);
    der.extend_from_slice(&raw);
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        encode_base64(&der)
    );
    assert_eq!(parse_ed25519_key_bytes(pem.as_bytes()).unwrap(), raw);

    // Reject wrong OID
    let mut bad_der = der.clone();
    bad_der[0] = 0x31;
    let bad_pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        encode_base64(&bad_der)
    );
    assert!(parse_ed25519_key_bytes(bad_pem.as_bytes()).is_err());

    // Reject missing footer
    let truncated_pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n", encode_base64(&der));
    assert!(parse_ed25519_key_bytes(truncated_pem.as_bytes()).is_err());

    // Reject wrong lengths
    assert!(parse_ed25519_key_bytes(&[0u8; 31]).is_err());
    assert!(parse_ed25519_key_bytes(b"not-a-key").is_err());
}

#[test]
fn signed_envelope_wire_rejects_unknown_fields() {
    let raw = json!({
        "signed": "{\"ok\":true}",
        "signature": "a".repeat(128)
    });
    let env: SignedEnvelope = serde_json::from_value(raw.clone()).unwrap();
    assert_eq!(serde_json::to_value(env).unwrap(), raw);
    assert!(serde_json::from_value::<SignedEnvelope>(json!({
        "signed": "{}",
        "signature": "a".repeat(128),
        "extra": 1
    }))
    .is_err());
}

#[cfg(feature = "ed25519")]
#[test]
fn ed25519_key_parsing_detached_and_envelope_verification() {
    use ed25519_dalek::{Signer, SigningKey};
    use una_libs::contract::verify::{
        parse_ed25519_key, verify_ed25519_detached, verify_signed_envelope,
    };

    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let verifying_bytes = signing_key.verifying_key().to_bytes();

    // Parse from raw, hex, and SPKI PEM
    let k_raw = parse_ed25519_key(&verifying_bytes).unwrap();
    let k_hex = parse_ed25519_key(to_hex(&verifying_bytes).as_bytes()).unwrap();
    let mut der = Vec::from(ED25519_SPKI_PREFIX);
    der.extend_from_slice(&verifying_bytes);
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        encode_base64(&der)
    );
    let k_pem = parse_ed25519_key(pem.as_bytes()).unwrap();
    assert_eq!(k_raw, k_hex);
    assert_eq!(k_raw, k_pem);

    // Detached verification (both raw 64 bytes and 128-char hex)
    let msg = b"una-os release payload";
    let sig = signing_key.sign(msg);
    let sig_bytes = sig.to_bytes();
    let sig_hex = to_hex(&sig_bytes);

    verify_ed25519_detached(&k_raw, msg, &sig_bytes).unwrap();
    verify_ed25519_detached(&k_pem, msg, sig_hex.as_bytes()).unwrap();
    assert!(verify_ed25519_detached(&k_raw, b"tampered", &sig_bytes).is_err());
    assert!(verify_ed25519_detached(&k_raw, msg, &[0u8; 63]).is_err());

    // SignedEnvelope verification
    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    struct Payload {
        sequence: u64,
        channel: Channel,
    }

    let signed_json = r#"{"sequence":5,"channel":"rc"}"#.to_owned();
    let env_sig = signing_key.sign(signed_json.as_bytes());
    let envelope = SignedEnvelope {
        signed: signed_json,
        signature: to_hex(&env_sig.to_bytes()),
    };
    let decoded: Payload = verify_signed_envelope(&k_pem, &envelope).unwrap();
    assert_eq!(
        decoded,
        Payload {
            sequence: 5,
            channel: Channel::Rc
        }
    );

    // Tampered envelope rejected
    let mut bad_env = envelope.clone();
    bad_env.signed = r#"{"sequence":6,"channel":"rc"}"#.to_owned();
    assert!(verify_signed_envelope::<Payload>(&k_pem, &bad_env).is_err());

    // Trailing JSON data rejected even if properly signed
    let trailing_json = r#"{"sequence":5,"channel":"rc"} {}"#.to_owned();
    let trailing_sig = signing_key.sign(trailing_json.as_bytes());
    let trailing_env = SignedEnvelope {
        signed: trailing_json,
        signature: to_hex(&trailing_sig.to_bytes()),
    };
    assert!(verify_signed_envelope::<Payload>(&k_pem, &trailing_env).is_err());
}
