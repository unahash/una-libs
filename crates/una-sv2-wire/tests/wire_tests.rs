// SPDX-License-Identifier: MPL-2.0
use serde_json::json;
use una_sv2_wire::{
    build_request_extensions, build_request_extensions_error, build_request_extensions_success,
    build_setup_connection, build_setup_connection_error, build_setup_connection_success,
    decode_una_message, encode_una_message, parse_request_extensions,
    parse_request_extensions_error, parse_request_extensions_success, parse_setup_connection,
    parse_setup_connection_error, parse_setup_connection_success,
    verify_request_extensions_success, verify_setup_connection_success, Algorithm,
    RequestExtensionsError, SetupConnection, Sv2Frame, Sv2FrameHeader, UnaJob, UnaMessage,
    UnaShare, WireError, BIP320_VERSION_MASK, CHANNEL_MSG_FLAG, EXTENSION_UNA_KAS,
    EXTENSION_UNA_SCRYPT_BTC, EXTENSION_UNA_ZEC, HEADER_BYTES, MAX_FRAME_BYTES,
    WS_SUBPROTOCOL_NOISE, WS_SUBPROTOCOL_TLS,
};

#[test]
fn frame_header_supports_zero_and_64k_and_rejects_oversized() {
    assert_eq!(HEADER_BYTES, 6);
    assert_eq!(MAX_FRAME_BYTES, 65_535);
    assert_eq!(EXTENSION_UNA_SCRYPT_BTC, 0x5343);
    assert_eq!(EXTENSION_UNA_KAS, 0x4b41);
    assert_eq!(EXTENSION_UNA_ZEC, 0x5a45);
    assert_eq!(WS_SUBPROTOCOL_TLS, "una-v2-tls");
    assert_eq!(WS_SUBPROTOCOL_NOISE, "una-v2");

    // 0-byte payload allowed per SV2 spec
    let zero = Sv2FrameHeader {
        extension_type: EXTENSION_UNA_SCRYPT_BTC,
        msg_type: 0,
        msg_length: 0,
    };
    let zero_wire = zero.encode().unwrap();
    assert_eq!(zero_wire, [0x43, 0x53, 0x00, 0x00, 0x00, 0x00]);
    assert_eq!(Sv2FrameHeader::decode(zero_wire).unwrap(), zero);

    let zero_frame = Sv2Frame::new(EXTENSION_UNA_SCRYPT_BTC, 0, Vec::new());
    let zero_bytes = zero_frame.encode().unwrap();
    assert_eq!(zero_bytes.len(), HEADER_BYTES);
    let (decoded_zero, consumed) = Sv2Frame::decode(&zero_bytes).unwrap();
    assert_eq!(consumed, HEADER_BYTES);
    assert_eq!(decoded_zero, zero_frame);

    // Exact 65_535-byte payload allowed
    let max_hdr = Sv2FrameHeader {
        extension_type: CHANNEL_MSG_FLAG | EXTENSION_UNA_KAS,
        msg_type: 7,
        msg_length: MAX_FRAME_BYTES as u32,
    };
    assert!(max_hdr.is_channel_msg());
    assert_eq!(max_hdr.extension_id(), EXTENSION_UNA_KAS);
    let max_wire = max_hdr.encode().unwrap();
    assert_eq!(max_wire, [0x41, 0xcb, 0x07, 0xff, 0xff, 0x00]);
    assert_eq!(Sv2FrameHeader::decode(max_wire).unwrap(), max_hdr);

    // > 65_535 bytes rejected on both encode and decode
    let too_big_wire = [0x43, 0x53, 0x00, 0x00, 0x00, 0x01]; // 65_536
    assert!(matches!(
        Sv2FrameHeader::decode(too_big_wire),
        Err(WireError::FrameTooLarge {
            len: 65_536,
            max: 65_535
        })
    ));
    let too_big_hdr = Sv2FrameHeader {
        extension_type: EXTENSION_UNA_SCRYPT_BTC,
        msg_type: 0,
        msg_length: (MAX_FRAME_BYTES + 1) as u32,
    };
    assert!(matches!(
        too_big_hdr.encode(),
        Err(WireError::FrameTooLarge { .. })
    ));
}

#[test]
fn setup_connection_matches_canonical_pool_and_miner_bytes() {
    // Default minimal SetupConnection matches the exact 16-byte payload used in una-pools v2.rs.
    let minimal = SetupConnection::default();
    let frame = build_setup_connection(&minimal).unwrap();
    assert_eq!(frame.extension_type, 0);
    assert_eq!(frame.msg_type, 0);
    assert_eq!(
        frame.payload,
        vec![0, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(parse_setup_connection(&frame).unwrap(), minimal);

    // Full populated SetupConnection round-trips cleanly
    let full = SetupConnection::una_mining(
        "pool.unahash.com",
        3333,
        "UNAHASH",
        "una-axe",
        "0.2.0",
        "dev-01",
    );
    let full_frame = build_setup_connection(&full).unwrap();
    assert_eq!(parse_setup_connection(&full_frame).unwrap(), full);

    // SetupConnectionSuccess matches exact [2, 0, 0, 0, 0, 0]
    let ok = build_setup_connection_success(2, 0);
    assert_eq!(ok.payload, vec![2, 0, 0, 0, 0, 0]);
    verify_setup_connection_success(&ok).unwrap();
    let parsed_ok = parse_setup_connection_success(&ok).unwrap();
    assert_eq!(parsed_ok.used_version, 2);
    assert_eq!(parsed_ok.flags, 0);

    // SetupConnectionError converts to SetupRejected
    let err_frame = build_setup_connection_error(1, "unsupported-feature-flags").unwrap();
    let parsed_err = parse_setup_connection_error(&err_frame).unwrap();
    assert_eq!(parsed_err.flags, 1);
    assert_eq!(parsed_err.error_code, "unsupported-feature-flags");
    assert_eq!(
        parse_setup_connection_success(&err_frame),
        Err(WireError::SetupRejected {
            flags: 1,
            error_code: "unsupported-feature-flags".into(),
        })
    );
}

#[test]
fn request_extensions_round_trip_and_error_handling() {
    let req = build_request_extensions(1, &[EXTENSION_UNA_SCRYPT_BTC]).unwrap();
    assert_eq!(req.extension_type, 1);
    assert_eq!(req.msg_type, 0);
    assert_eq!(req.payload, vec![1, 0, 1, 0, 0x43, 0x53]);
    let parsed = parse_request_extensions(&req).unwrap();
    assert_eq!(parsed.request_id, 1);
    assert_eq!(parsed.requested_extensions, vec![EXTENSION_UNA_SCRYPT_BTC]);

    let ok = build_request_extensions_success(1, &[EXTENSION_UNA_SCRYPT_BTC, EXTENSION_UNA_KAS])
        .unwrap();
    let parsed_ok = verify_request_extensions_success(&ok, 1, EXTENSION_UNA_SCRYPT_BTC).unwrap();
    assert_eq!(
        parsed_ok.supported_extensions,
        vec![EXTENSION_UNA_SCRYPT_BTC, EXTENSION_UNA_KAS]
    );
    assert!(verify_request_extensions_success(&ok, 2, EXTENSION_UNA_SCRYPT_BTC).is_err());
    assert!(verify_request_extensions_success(&ok, 1, EXTENSION_UNA_ZEC).is_err());

    let err_frame =
        build_request_extensions_error(7, &[EXTENSION_UNA_KAS], &[EXTENSION_UNA_SCRYPT_BTC])
            .unwrap();
    let parsed_err = parse_request_extensions_error(&err_frame).unwrap();
    assert_eq!(
        parsed_err,
        RequestExtensionsError {
            request_id: 7,
            unsupported: vec![EXTENSION_UNA_KAS],
            required: vec![EXTENSION_UNA_SCRYPT_BTC],
        }
    );
    assert_eq!(
        parse_request_extensions_success(&err_frame),
        Err(WireError::ExtensionsRejected(parsed_err))
    );
}

#[test]
fn all_nine_una_messages_round_trip_and_bip320_compat() {
    let job_with_mask = UnaJob {
        id: 42,
        previous: [0x11; 32],
        coinbase1: vec![1, 2, 3],
        coinbase2: vec![4, 5, 6],
        merkle: vec![[0x22; 32]],
        version: 0x2000_0000,
        bits: 0x1d00_ffff,
        time: 1_700_000_000,
        difficulty: 1024,
        height: 850_000,
        chains: vec!["btc".into()],
        algorithm: Algorithm::Sha256d,
        version_mask: Some(BIP320_VERSION_MASK),
    };

    let messages = vec![
        UnaMessage::Authenticate {
            token: "secret".into(),
        },
        UnaMessage::Ready { prefix: [1; 8] },
        UnaMessage::MinerAuthenticate {
            worker: "bc1qtest.rig1".into(),
            token: String::new(),
        },
        UnaMessage::MinerReady {
            prefix: [2; 12],
            extranonce_size: 4,
        },
        UnaMessage::Work(job_with_mask.clone()),
        UnaMessage::Pause,
        UnaMessage::Submit {
            id: 9,
            worker: "rig1".into(),
            share: UnaShare {
                job: 42,
                extranonce: [3; 8],
                time: 1_700_000_001,
                nonce: 0xdead_beef,
                version_bits: Some(0x0000_4000),
            },
        },
        UnaMessage::MinerSubmit {
            id: 10,
            job: 42,
            extranonce: [4; 4],
            time: 1_700_000_002,
            nonce: 0xcafe_babe,
            version_bits: Some(0x0000_8000),
        },
        UnaMessage::Result {
            id: 10,
            accepted: true,
            reason: None,
        },
    ];

    for msg in messages {
        let frame = encode_una_message(&msg).unwrap();
        let wire = frame.encode().unwrap();
        let (decoded_frame, consumed) = Sv2Frame::decode(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        let decoded = decode_una_message(&decoded_frame).unwrap();
        assert_eq!(decoded, msg);
    }

    // Legacy peer JSON without version_mask / version_bits / algorithm / token decodes cleanly
    let legacy_work_json = json!({
        "type": "work",
        "data": {
            "id": 1,
            "previous": vec![0u8; 32],
            "coinbase1": [1],
            "coinbase2": [2],
            "merkle": [],
            "version": 536870912,
            "bits": 486604799,
            "time": 1700000000,
            "difficulty": 16,
            "height": 100,
            "chains": ["ltc"]
        }
    });
    let legacy_work: UnaMessage = serde_json::from_value(legacy_work_json).unwrap();
    match &legacy_work {
        UnaMessage::Work(job) => {
            assert_eq!(job.algorithm, Algorithm::Scrypt);
            assert_eq!(job.version_mask, None);
        }
        other => panic!("unexpected variant: {other:?}"),
    }
    let serialized_legacy = serde_json::to_value(&legacy_work).unwrap();
    assert!(serialized_legacy["data"].get("version_mask").is_none());

    let legacy_submit_json = json!({
        "type": "miner_submit",
        "data": {
            "id": 1,
            "job": 1,
            "extranonce": [1, 2, 3, 4],
            "time": 1700000000,
            "nonce": 12345
        }
    });
    let legacy_submit: UnaMessage = serde_json::from_value(legacy_submit_json).unwrap();
    match &legacy_submit {
        UnaMessage::MinerSubmit { version_bits, .. } => assert_eq!(*version_bits, None),
        other => panic!("unexpected variant: {other:?}"),
    }
    assert!(serde_json::to_value(&legacy_submit).unwrap()["data"]
        .get("version_bits")
        .is_none());

    // Wrong extension rejected by decode_una_message
    let wrong_ext = Sv2Frame::new(EXTENSION_UNA_ZEC, 0, b"{\"type\":\"pause\"}".to_vec());
    assert!(matches!(
        decode_una_message(&wrong_ext),
        Err(WireError::UnexpectedFrame { .. })
    ));
}
