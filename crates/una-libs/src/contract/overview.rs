// SPDX-License-Identifier: MPL-2.0
//! API responses and provider documents for the overview.

#[cfg(not(feature = "strict-overview"))]
use super::null_as_default;
use serde::{de, Deserialize, Deserializer, Serialize};
#[cfg(feature = "strict-overview")]
use serde_json::value::RawValue;
use serde_json::{Number, Value};
use std::collections::BTreeMap;

pub const HEALTH_PATH: &str = "/healthz";
pub const SUMMARY_PATH: &str = "/api/v1/overview/summary";
pub const HASHBOARDS_PATH: &str = "/api/v1/overview/hashboards";
pub const SOURCE_PLUGIN: &str = "plugin";
pub const SOURCE_SOLUTION: &str = "solution";

/// A JSON scalar. Numeric values retain the precision of the source JSON.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Scalar {
    #[default]
    Null,
    Bool(bool),
    Number(Number),
    String(String),
}

impl<'de> Deserialize<'de> for Scalar {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[cfg(not(feature = "strict-overview"))]
        let value = Value::deserialize(deserializer)?;
        #[cfg(feature = "strict-overview")]
        let value = {
            // Check the JSON token before serde_json interprets its arbitrary-precision numbers.
            let raw = Box::<RawValue>::deserialize(deserializer)?;
            if raw.get().trim_start().starts_with(['[', '{']) {
                return Err(de::Error::custom("expected a JSON scalar"));
            }
            serde_json::from_str(raw.get()).map_err(de::Error::custom)?
        };
        match value {
            Value::Null => Ok(Self::Null),
            Value::Bool(value) => Ok(Self::Bool(value)),
            Value::Number(value) => Ok(Self::Number(value)),
            Value::String(value) => Ok(Self::String(value)),
            _ => Err(de::Error::custom("expected a JSON scalar")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "strict-overview", serde(deny_unknown_fields))]
pub struct Source {
    pub kind: String,
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "strict-overview", serde(deny_unknown_fields))]
pub struct Metric {
    /// Optional stable identifier used by the overview to select the matching card.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    #[cfg_attr(
        not(feature = "strict-overview"),
        serde(deserialize_with = "null_as_default")
    )]
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub value: Scalar,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    #[cfg_attr(
        not(feature = "strict-overview"),
        serde(deserialize_with = "null_as_default")
    )]
    pub unit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "strict-overview", serde(deny_unknown_fields))]
pub struct WidgetContent {
    pub id: String,
    pub title: String,
    pub metrics: Vec<Metric>,
}

/// The document provided by one plugin or solution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "strict-overview", serde(deny_unknown_fields))]
pub struct WidgetContribution {
    pub source: Source,
    pub widgets: Vec<WidgetContent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "strict-overview", serde(deny_unknown_fields))]
pub struct Widget {
    pub id: String,
    pub title: String,
    pub metrics: Vec<Metric>,
    pub source: Source,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "strict-overview", serde(deny_unknown_fields))]
pub struct Summary {
    pub widgets: Vec<Widget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "strict-overview", serde(deny_unknown_fields))]
pub struct Adapter {
    pub id: String,
    pub name: String,
}

/// Describes a value in a board or chip table. The containing list determines display order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "strict-overview", serde(deny_unknown_fields))]
pub struct Field {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    #[cfg_attr(
        not(feature = "strict-overview"),
        serde(deserialize_with = "null_as_default")
    )]
    pub unit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "strict-overview", serde(deny_unknown_fields))]
pub struct BoardSchema {
    pub fields: Vec<Field>,
    pub chip_fields: Vec<Field>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "strict-overview", serde(deny_unknown_fields))]
pub struct Chip {
    pub id: String,
    pub label: String,
    pub values: BTreeMap<String, Scalar>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "strict-overview", serde(deny_unknown_fields))]
pub struct Board {
    pub id: String,
    pub label: String,
    pub values: BTreeMap<String, Scalar>,
    pub chips: Vec<Chip>,
}

/// The adapter document and overview API response. A nonempty board list requires an adapter
/// and its schema.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct Hashboards {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adapter: Option<Adapter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<BoardSchema>,
    pub boards: Vec<Board>,
}

impl Hashboards {
    /// Checks the documented invariant: a nonempty board list requires both `adapter` and `schema`.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.boards.is_empty() && (self.adapter.is_none() || self.schema.is_none()) {
            return Err("nonempty hashboard list requires both adapter and schema");
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for Hashboards {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[cfg_attr(feature = "strict-overview", serde(deny_unknown_fields))]
        struct RawHashboards {
            adapter: Option<Adapter>,
            schema: Option<BoardSchema>,
            boards: Vec<Board>,
        }

        let raw = RawHashboards::deserialize(deserializer)?;
        let value = Self {
            adapter: raw.adapter,
            schema: raw.schema,
            boards: raw.boards,
        };
        value.validate().map_err(de::Error::custom)?;
        Ok(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "strict-overview", serde(deny_unknown_fields))]
pub struct Error {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "strict-overview", serde(deny_unknown_fields))]
pub struct ErrorResponse {
    pub error: Error,
}
