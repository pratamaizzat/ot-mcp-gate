//! Strict ISA-95 hierarchical path and prefix validation.

use std::fmt;

use super::error::GateError;

/// Minimum number of segments required for a full [`Isa95Path`].
pub const MIN_PATH_SEGMENTS: usize = 2;

/// Minimum number of segments required for an [`Isa95Prefix`].
pub const MIN_PREFIX_SEGMENTS: usize = 1;

/// Maximum number of segments allowed for an ISA-95 path or prefix.
pub const MAX_SEGMENTS: usize = 5;

/// Maximum length in ASCII bytes of a single ISA-95 segment.
pub const MAX_SEGMENT_LEN: usize = 64;

/// Validated 2-to-5 segment ISA-95 asset path.
///
/// Format: `enterprise/site[/area[/work-center[/work-unit]]]`.
///
/// # Examples
///
/// ```
/// use ot_mcp_gate_core::domain::isa95::Isa95Path;
///
/// let path = Isa95Path::parse("acme/plant-1/line_2").unwrap();
/// assert_eq!(path.segments().len(), 3);
/// assert_eq!(path.as_str(), "acme/plant-1/line_2");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Isa95Path {
    canonical: String,
    segments: Vec<String>,
}

/// Validated 1-to-5 segment ISA-95 prefix for asset filtering.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Isa95Prefix {
    canonical: String,
    segments: Vec<String>,
}

impl Isa95Path {
    /// Parses and validates an ISA-95 asset path containing 2 to 5 segments.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InvalidIsa95Path`] if the input violates segment
    /// count, length, ASCII character set, or edge-character rules.
    pub fn parse(raw: &str) -> Result<Self, GateError> {
        let segments = parse_segments(raw, MIN_PATH_SEGMENTS, MAX_SEGMENTS)?;
        Ok(Self {
            canonical: raw.to_owned(),
            segments,
        })
    }

    /// Returns the canonical slash-delimited path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Returns the validated path segments in hierarchy order.
    #[must_use]
    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// Returns `true` when this path starts with all segments of `prefix`.
    #[must_use]
    pub fn starts_with(&self, prefix: &Isa95Prefix) -> bool {
        self.segments.len() >= prefix.segments.len()
            && self
                .segments
                .iter()
                .zip(prefix.segments.iter())
                .all(|(lhs, rhs)| lhs == rhs)
    }
}

impl Isa95Prefix {
    /// Parses and validates an ISA-95 prefix containing 1 to 5 segments.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InvalidIsa95Path`] if the input violates segment
    /// count, length, ASCII character set, or edge-character rules.
    pub fn parse(raw: &str) -> Result<Self, GateError> {
        let segments = parse_segments(raw, MIN_PREFIX_SEGMENTS, MAX_SEGMENTS)?;
        Ok(Self {
            canonical: raw.to_owned(),
            segments,
        })
    }

    /// Returns the canonical slash-delimited prefix string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Returns the validated prefix segments in hierarchy order.
    #[must_use]
    pub fn segments(&self) -> &[String] {
        &self.segments
    }
}

impl AsRef<str> for Isa95Path {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for Isa95Prefix {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for Isa95Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for Isa95Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn parse_segments(
    raw: &str,
    min_segments: usize,
    max_segments: usize,
) -> Result<Vec<String>, GateError> {
    if raw.is_empty() {
        return Err(GateError::InvalidIsa95Path {
            reason: "path must not be empty".to_owned(),
        });
    }
    let parts: Vec<&str> = raw.split('/').collect();
    if parts.len() < min_segments || parts.len() > max_segments {
        return Err(GateError::InvalidIsa95Path {
            reason: format!(
                "segment count {} outside allowed range {min_segments}..={max_segments}",
                parts.len()
            ),
        });
    }
    let mut validated = Vec::with_capacity(parts.len());
    for part in parts {
        validate_segment(part)?;
        validated.push(part.to_owned());
    }
    Ok(validated)
}

fn validate_segment(segment: &str) -> Result<(), GateError> {
    if segment.is_empty() || segment.len() > MAX_SEGMENT_LEN {
        return Err(GateError::InvalidIsa95Path {
            reason: format!(
                "segment length {} outside allowed range 1..={MAX_SEGMENT_LEN}",
                segment.len()
            ),
        });
    }
    let mut bytes = segment.bytes();
    let Some(first) = bytes.next() else {
        return Err(GateError::InvalidIsa95Path {
            reason: "segment must not be empty".to_owned(),
        });
    };
    let last = bytes.next_back().unwrap_or(first);
    if !is_lower_alnum(first) || !is_lower_alnum(last) {
        return Err(GateError::InvalidIsa95Path {
            reason: format!("segment `{segment}` must start and end with [a-z0-9]"),
        });
    }
    if bytes.any(|b| !is_valid_inner_byte(b)) {
        return Err(GateError::InvalidIsa95Path {
            reason: format!("segment `{segment}` contains invalid characters"),
        });
    }
    Ok(())
}

fn is_lower_alnum(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

fn is_valid_inner_byte(byte: u8) -> bool {
    is_lower_alnum(byte) || byte == b'-' || byte == b'_'
}

#[cfg(test)]
mod tests {
    use super::{Isa95Path, Isa95Prefix, MAX_SEGMENT_LEN};
    use crate::domain::error::GateError;

    #[test]
    fn accepts_valid_segment_counts_and_lengths() {
        let two = Isa95Path::parse("a/b").unwrap();
        assert_eq!(two.segments(), &["a", "b"]);
        assert_eq!(two.as_str(), "a/b");
        assert_eq!(two.to_string(), "a/b");
        assert_eq!(two.as_ref(), "a/b");

        let five = Isa95Path::parse("acme_1/plant-2/area3/line_4/cell-5").unwrap();
        assert_eq!(five.segments().len(), 5);

        let max_seg_a = "a".repeat(MAX_SEGMENT_LEN);
        let max_seg_z = "z".repeat(MAX_SEGMENT_LEN);
        let boundary = format!("{max_seg_a}/{max_seg_z}");
        let parsed = Isa95Path::parse(&boundary).unwrap();
        assert_eq!(parsed.segments().len(), 2);
        assert_eq!(parsed.segments()[0].len(), 64);
        assert_eq!(parsed.segments()[1].len(), 64);
    }

    #[test]
    fn rejects_invalid_segment_counts() {
        for raw in ["", "enterprise", "a/b/c/d/e/f"] {
            assert!(matches!(
                Isa95Path::parse(raw),
                Err(GateError::InvalidIsa95Path { .. })
            ));
        }
    }

    #[test]
    fn rejects_invalid_segment_lengths() {
        let too_long = format!("a/{}", "x".repeat(MAX_SEGMENT_LEN + 1));
        for raw in ["a/", "/b", "a//b", too_long.as_str()] {
            assert!(matches!(
                Isa95Path::parse(raw),
                Err(GateError::InvalidIsa95Path { .. })
            ));
        }
    }

    #[test]
    fn rejects_invalid_characters_and_edges() {
        let cases = [
            "Acme/site",
            "a/b c",
            "a/..",
            "a/*",
            "a/café",
            "a/-bad",
            "a/bad-",
            "a/_bad",
            "a/bad_",
            "-a/b",
            "_a/b",
            "a/b.c",
            "a/b!",
        ];
        for raw in cases {
            assert!(
                matches!(
                    Isa95Path::parse(raw),
                    Err(GateError::InvalidIsa95Path { .. })
                ),
                "expected rejection for `{raw}`"
            );
        }
    }

    #[test]
    fn prefix_matching_respects_segment_boundaries() {
        let path = Isa95Path::parse("acme/plant1/area2").unwrap();
        let exact = Isa95Prefix::parse("acme/plant1/area2").unwrap();
        let one = Isa95Prefix::parse("acme").unwrap();
        let two = Isa95Prefix::parse("acme/plant1").unwrap();
        let partial_name = Isa95Prefix::parse("acme/plant").unwrap();
        let deeper = Isa95Prefix::parse("acme/plant1/area2/line3").unwrap();
        let other = Isa95Prefix::parse("other/plant1").unwrap();

        assert_eq!(one.as_str(), "acme");
        assert_eq!(one.as_ref(), "acme");
        assert_eq!(one.to_string(), "acme");
        assert_eq!(one.segments(), &["acme"]);
        assert!(path.starts_with(&one));
        assert!(path.starts_with(&two));
        assert!(path.starts_with(&exact));
        assert!(!path.starts_with(&partial_name));
        assert!(!path.starts_with(&deeper));
        assert!(!path.starts_with(&other));
        assert!(matches!(
            Isa95Prefix::parse(""),
            Err(GateError::InvalidIsa95Path { .. })
        ));
        assert!(matches!(
            Isa95Prefix::parse("a/b/c/d/e/f"),
            Err(GateError::InvalidIsa95Path { .. })
        ));
    }
}
