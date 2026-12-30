// SPDX-License-Identifier: MPL-2.0
//! Release channel identifiers and strict Semantic Versioning (2.0.0) ordering.

use serde::{Deserialize, Serialize};
use std::{cmp::Ordering, fmt, str::FromStr};

/// Release distribution channel ordered from most stable (`Stable`) to most experimental (`Nightly`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Stable,
    Rc,
    Nightly,
}

impl Channel {
    /// Parses an exact lowercase channel identifier (`"stable"`, `"rc"`, or `"nightly"`).
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "stable" => Some(Self::Stable),
            "rc" => Some(Self::Rc),
            "nightly" => Some(Self::Nightly),
            _ => None,
        }
    }

    /// Parses a channel identifier case-insensitively after trimming surrounding whitespace.
    pub fn parse_ascii_case_insensitive(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.eq_ignore_ascii_case("stable") {
            Some(Self::Stable)
        } else if trimmed.eq_ignore_ascii_case("rc") {
            Some(Self::Rc)
        } else if trimmed.eq_ignore_ascii_case("nightly") {
            Some(Self::Nightly)
        } else {
            None
        }
    }

    /// Canonical lowercase channel name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Rc => "rc",
            Self::Nightly => "nightly",
        }
    }

    /// Deterministic display/sort rank (`stable = 0`, `rc = 1`, `nightly = 2`).
    pub const fn rank(self) -> u8 {
        match self {
            Self::Stable => 0,
            Self::Rc => 1,
            Self::Nightly => 2,
        }
    }
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Channel {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or("unknown release channel")
    }
}

/// One dot-separated SemVer 2.0.0 pre-release identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PrereleaseId {
    Numeric(u64),
    AlphaNum(String),
}

impl Ord for PrereleaseId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNum(_)) => Ordering::Less,
            (Self::AlphaNum(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNum(a), Self::AlphaNum(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PrereleaseId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for PrereleaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Numeric(n) => write!(f, "{n}"),
            Self::AlphaNum(s) => f.write_str(s),
        }
    }
}

/// Strictly parsed Semantic Version (`MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]`).
///
/// Build metadata is validated during parsing and ignored for equality and precedence per
/// SemVer 2.0.0 §10.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<PrereleaseId>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.prerelease.is_empty() {
            f.write_str("-")?;
            for (i, id) in self.prerelease.iter().enumerate() {
                if i > 0 {
                    f.write_str(".")?;
                }
                write!(f, "{id}")?;
            }
        }
        Ok(())
    }
}

impl FromStr for SemVer {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_semver(s).ok_or("invalid semantic version")
    }
}

fn parse_numeric_id(part: &str) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse::<u64>().ok()
}

fn is_valid_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

/// Strictly parses a SemVer 2.0.0 string, accepting an optional leading `v` or `V`.
///
/// Rejects empty or malformed core components, leading zeros on multi-digit numeric identifiers,
/// empty pre-release or build metadata segments, and characters outside `[0-9A-Za-z-]`.
pub fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);

    let (without_build, build) = match without_v.split_once('+') {
        Some((rest, b)) => (rest, Some(b)),
        None => (without_v, None),
    };
    if let Some(build_str) = build {
        if build_str.is_empty() {
            return None;
        }
        for part in build_str.split('.') {
            if part.is_empty() || !part.bytes().all(is_valid_ident_char) {
                return None;
            }
        }
    }

    let (core_str, pre_str) = match without_build.split_once('-') {
        Some((c, p)) if !p.is_empty() => (c, Some(p)),
        Some(_) => return None,
        None => (without_build, None),
    };

    let mut core_parts = core_str.split('.');
    let major = parse_numeric_id(core_parts.next()?)?;
    let minor = parse_numeric_id(core_parts.next()?)?;
    let patch = parse_numeric_id(core_parts.next()?)?;
    if core_parts.next().is_some() {
        return None;
    }

    let mut prerelease = Vec::new();
    if let Some(pre) = pre_str {
        for part in pre.split('.') {
            if part.is_empty() || !part.bytes().all(is_valid_ident_char) {
                return None;
            }
            if part.bytes().all(|b| b.is_ascii_digit()) {
                prerelease.push(PrereleaseId::Numeric(parse_numeric_id(part)?));
            } else {
                prerelease.push(PrereleaseId::AlphaNum(part.to_owned()));
            }
        }
    }

    Some(SemVer {
        major,
        minor,
        patch,
        prerelease,
    })
}

/// Returns `true` when both strings are valid SemVer 2.0.0 versions and `candidate > current`.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}
