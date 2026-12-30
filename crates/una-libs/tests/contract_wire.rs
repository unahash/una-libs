// SPDX-License-Identifier: MPL-2.0
use serde_json::json;
use una_libs::contract::{install, overview};

#[test]
fn installation_record_preserves_the_existing_wire_format() {
    let wire = json!({"schemaVersion": 1, "template": {
        "id": "z15", "revision": "r1", "digest": format!("sha256:{}", "0".repeat(64))
    }});
    let record: install::InstallationRecord = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(record).unwrap(), wire);
}

#[test]
fn installation_record_and_template_ref_reject_unknown_fields() {
    let mut bad_record = json!({
        "schemaVersion": 1,
        "template": {
            "id": "z15",
            "revision": "r1",
            "digest": format!("sha256:{}", "0".repeat(64))
        },
        "extra": true
    });
    assert!(serde_json::from_value::<install::InstallationRecord>(bad_record.clone()).is_err());

    bad_record.as_object_mut().unwrap().remove("extra");
    bad_record["template"]["unknown"] = json!("nope");
    assert!(serde_json::from_value::<install::InstallationRecord>(bad_record).is_err());

    let bad_ref = json!({
        "id": "z15",
        "revision": "r1",
        "digest": format!("sha256:{}", "0".repeat(64)),
        "unexpected": 1
    });
    assert!(serde_json::from_value::<install::TemplateRef>(bad_ref).is_err());
}

#[test]
fn overview_constants_and_summary_wire_are_compatible() {
    assert_eq!(overview::HEALTH_PATH, "/healthz");
    assert_eq!(overview::SUMMARY_PATH, "/api/v1/overview/summary");
    assert_eq!(overview::HASHBOARDS_PATH, "/api/v1/overview/hashboards");
    assert_eq!(overview::SOURCE_PLUGIN, "plugin");
    assert_eq!(overview::SOURCE_SOLUTION, "solution");

    let wire = json!({"widgets": [{
        "id": "overview", "title": "Overview",
        "source": {"kind": "plugin", "id": "miner", "name": "Miner"},
        "metrics": [
            {"label": "Rate", "value": 123.5, "unit": "TH/s"},
            {"label": "Enabled", "value": true},
            {"label": "Missing", "value": null},
            {"label": "Status", "value": "ready"}
        ]
    }]});
    let summary: overview::Summary = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(summary).unwrap(), wire);
    let mut extended = wire.clone();
    extended["widgets"][0]["source"]["futureField"] = json!("ignored");
    extended["widgets"][0]["metrics"][0]["futureField"] = json!(true);
    let decoded = serde_json::from_value::<overview::Summary>(extended);
    if cfg!(feature = "strict-overview") {
        assert!(decoded.is_err());
    } else {
        assert_eq!(serde_json::to_value(decoded.unwrap()).unwrap(), wire);
    }
    let contribution = json!({"source": {"kind": "solution", "id": "s", "name": "Solution"},
        "widgets": [{"id": "power", "title": "Power", "metrics": []}]});
    let decoded: overview::WidgetContribution =
        serde_json::from_value(contribution.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), contribution);
    // Newer producers can add a semantic ID without changing existing payloads.
    let metric: overview::Metric = serde_json::from_value(json!({
        "id": "hashrate", "label": "Rate", "value": 9, "unit": "TH/s"
    }))
    .unwrap();
    assert_eq!(
        serde_json::to_value(metric).unwrap(),
        json!({
            "id": "hashrate", "label": "Rate", "value": 9, "unit": "TH/s"
        })
    );
}

#[test]
fn overview_optional_strings_keep_the_legacy_default() {
    let metric =
        serde_json::from_str::<overview::Metric>(r#"{"label":"Rate","id":null,"unit":null}"#);
    let field = serde_json::from_str::<overview::Field>(
        r#"{"id":"temp","label":"Temperature","unit":null}"#,
    );
    if cfg!(feature = "strict-overview") {
        assert!(metric.is_err());
        assert!(field.is_err());
    } else {
        assert_eq!(
            serde_json::to_value(metric.unwrap()).unwrap(),
            json!({"label":"Rate","value":null})
        );
        assert_eq!(
            serde_json::to_value(field.unwrap()).unwrap(),
            json!({"id":"temp","label":"Temperature"})
        );
    }
}

#[cfg(feature = "strict-overview")]
#[test]
fn strict_overview_checks_json_tokens_without_losing_precision() {
    let precise = "12345678901234567890.1234567890123456789";
    let wire = format!(r#"{{"label":"Work","value":{precise}}}"#);
    let metric: overview::Metric = serde_json::from_str(&wire).unwrap();
    assert_eq!(serde_json::to_string(&metric).unwrap(), wire);

    for invalid in [
        r#"[]"#,
        r#"{"nested":1}"#,
        r#"{"$serde_json::private::Number":"12"}"#,
    ] {
        let wire = format!(r#"{{"label":"Work","value":{invalid}}}"#);
        assert!(serde_json::from_str::<overview::Metric>(&wire).is_err());
    }
}

#[test]
fn hashboard_and_error_wire_preserve_scalars_and_optional_fields() {
    let wire = json!({"adapter": {"id": "a", "name": "Adapter"},
        "schema": {"fields": [{"id": "temperature", "label": "Temperature", "unit": "°C"}],
                   "chipFields": [{"id": "status", "label": "Status"}]},
        "boards": [{"id": "b", "label": "Board", "values": {"temperature": 71.5, "missing": null},
                    "chips": [{"id": "c", "label": "Chip", "values": {"status": "ok", "active": true}}]}]});
    let data: overview::Hashboards = serde_json::from_value(wire.clone()).unwrap();
    assert!(data.validate().is_ok());
    assert_eq!(serde_json::to_value(data).unwrap(), wire);
    let empty: overview::Hashboards = serde_json::from_value(json!({"boards": []})).unwrap();
    assert!(empty.validate().is_ok());
    assert_eq!(serde_json::to_value(empty).unwrap(), json!({"boards": []}));
    let error = json!({"error": {"code": "unavailable", "message": "No adapter"}});
    let decoded: overview::ErrorResponse = serde_json::from_value(error.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), error);

    for invalid in [json!([]), json!({"nested": 1})] {
        let result: Result<overview::Metric, _> =
            serde_json::from_value(json!({"label": "bad", "value": invalid}));
        assert!(result.is_err(), "non-scalar metric must not be accepted");
    }
}

#[test]
fn hashboards_nonempty_requires_both_adapter_and_schema() {
    let board = json!({
        "id": "b0",
        "label": "Board 0",
        "values": {},
        "chips": []
    });
    let adapter = json!({"id": "a", "name": "Adapter"});
    let schema = json!({"fields": [], "chipFields": []});

    // Missing both adapter and schema
    assert!(serde_json::from_value::<overview::Hashboards>(json!({
        "boards": [board.clone()]
    }))
    .is_err());

    // Missing schema
    assert!(serde_json::from_value::<overview::Hashboards>(json!({
        "adapter": adapter.clone(),
        "boards": [board.clone()]
    }))
    .is_err());

    // Missing adapter
    assert!(serde_json::from_value::<overview::Hashboards>(json!({
        "schema": schema.clone(),
        "boards": [board.clone()]
    }))
    .is_err());

    // Both present succeeds
    let ok: overview::Hashboards = serde_json::from_value(json!({
        "adapter": adapter,
        "schema": schema,
        "boards": [board]
    }))
    .unwrap();
    assert!(ok.validate().is_ok());

    // Direct struct validate() enforces the same invariant
    let mut broken = ok;
    broken.schema = None;
    assert!(broken.validate().is_err());
}
