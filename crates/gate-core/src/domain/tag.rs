//! Strongly typed tag identifiers, values, and inclusive bounds.

use std::cmp::Ordering;
use std::fmt;

use super::error::GateError;

/// Validated non-empty tag identifier within an asset allowlist.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TagName(String);

impl TagName {
    /// Parses and validates a tag name.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InvalidTagName`] if empty, untrimmed, or containing
    /// whitespace or control characters.
    pub fn parse(raw: &str) -> Result<Self, GateError> {
        if raw.is_empty() {
            return Err(GateError::InvalidTagName {
                reason: "tag name must not be empty".to_owned(),
            });
        }
        if raw.trim() != raw {
            return Err(GateError::InvalidTagName {
                reason: "tag name must not have leading or trailing whitespace".to_owned(),
            });
        }
        if raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            return Err(GateError::InvalidTagName {
                reason: "tag name must not contain whitespace or control characters".to_owned(),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the tag name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for TagName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for TagName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported industrial tag data types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DataType {
    /// Boolean coil or discrete value.
    Bool,
    /// Signed 64-bit integer value.
    Int64,
    /// Finite IEEE-754 64-bit floating-point value.
    Float64,
    /// UTF-8 string value.
    String,
}

impl DataType {
    /// Returns the canonical lowercase type name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::Int64 => "int64",
            Self::Float64 => "float64",
            Self::String => "string",
        }
    }
}

impl fmt::Display for DataType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Finite IEEE-754 64-bit floating-point value with `-0.0` normalized to `0.0`.
#[derive(Debug, Clone, Copy)]
pub struct FiniteF64(f64);

impl FiniteF64 {
    /// Constructs a [`FiniteF64`], rejecting `NaN`, `+Infinity`, and `-Infinity`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::NonFiniteFloat`] if `value` is not finite.
    pub fn new(value: f64) -> Result<Self, GateError> {
        if !value.is_finite() {
            return Err(GateError::NonFiniteFloat);
        }
        let normalized = if value == 0.0 { 0.0 } else { value };
        Ok(Self(normalized))
    }

    /// Returns the inner finite `f64` value.
    #[must_use]
    pub const fn value(self) -> f64 {
        self.0
    }

    /// Rounds this finite `f64` into the nearest finite `f32` (ties to even).
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] when the value overflows IEEE-754 `f32` range.
    pub fn to_finite_f32(self) -> Result<f32, GateError> {
        f64_to_finite_f32(self.0)
    }
}

/// Converts an `f64` to the nearest finite IEEE-754 `f32` (ties to even),
/// preserving `-0.0`.
///
/// # Errors
///
/// Returns [`GateError::NonFiniteFloat`] if `value` is `NaN` or infinite, or
/// [`GateError::ConnectorError`] if `value` overflows finite `f32` bounds.
pub fn f64_to_finite_f32(value: f64) -> Result<f32, GateError> {
    if !value.is_finite() {
        return Err(GateError::NonFiniteFloat);
    }
    let bits = value.to_bits();
    let sign_f32 = if (bits >> 63) != 0 {
        1_u32 << 31
    } else {
        0_u32
    };
    let exp64 = (bits >> 52) & 0x7FF;
    let frac64 = bits & 0x000F_FFFF_FFFF_FFFF;

    if exp64 >= 1151 {
        return Err(GateError::ConnectorError {
            reason: format!("float value {value} overflows IEEE-754 f32 range"),
        });
    }
    if exp64 >= 897 {
        return round_normal_f32(value, sign_f32, exp64, frac64);
    }
    round_subnormal_f32(sign_f32, exp64, frac64)
}

fn round_normal_f32(value: f64, sign_f32: u32, exp64: u64, frac64: u64) -> Result<f32, GateError> {
    let exp32 = exp64.saturating_sub(896);
    let mant_hi = frac64 >> 29;
    let rem = frac64 & 0x1FFF_FFFF;
    let half = 0x1000_0000_u64;
    let round_up = rem > half || (rem == half && (mant_hi & 1) == 1);
    let rounded_mant = mant_hi.saturating_add(u64::from(round_up));

    let (final_exp, final_frac) = if rounded_mant == 0x0080_0000 {
        (exp32.saturating_add(1), 0_u64)
    } else {
        (exp32, rounded_mant)
    };
    if final_exp >= 255 {
        return Err(GateError::ConnectorError {
            reason: format!("float value {value} overflows IEEE-754 f32 range"),
        });
    }
    let exp_u32 = u32::try_from(final_exp).map_err(|err| GateError::ConnectorError {
        reason: format!("f32 exponent conversion overflow: {err}"),
    })?;
    let frac_u32 = u32::try_from(final_frac).map_err(|err| GateError::ConnectorError {
        reason: format!("f32 mantissa conversion overflow: {err}"),
    })?;
    Ok(f32::from_bits(
        sign_f32.wrapping_add(exp_u32 << 23).wrapping_add(frac_u32),
    ))
}

fn round_subnormal_f32(sign_f32: u32, exp64: u64, frac64: u64) -> Result<f32, GateError> {
    if exp64 < 873 {
        return Ok(f32::from_bits(sign_f32));
    }
    let sig = (1_u64 << 52).wrapping_add(frac64);
    let shift = 926_u64.saturating_sub(exp64);
    let shift_u32 = u32::try_from(shift).map_err(|err| GateError::ConnectorError {
        reason: format!("f32 subnormal shift conversion overflow: {err}"),
    })?;
    let mant_hi = sig >> shift_u32;
    let mask = (1_u64 << shift_u32).saturating_sub(1);
    let rem = sig & mask;
    let half = 1_u64 << shift_u32.saturating_sub(1);
    let round_up = rem > half || (rem == half && (mant_hi & 1) == 1);
    let rounded_mant = mant_hi.saturating_add(u64::from(round_up));
    let mant_u32 = u32::try_from(rounded_mant).map_err(|err| GateError::ConnectorError {
        reason: format!("f32 subnormal mantissa conversion overflow: {err}"),
    })?;
    Ok(f32::from_bits(sign_f32.wrapping_add(mant_u32)))
}

impl PartialEq for FiniteF64 {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

impl Eq for FiniteF64 {}

impl PartialOrd for FiniteF64 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FiniteF64 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

impl fmt::Display for FiniteF64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Strongly typed industrial tag value.
///
/// # Examples
///
/// ```
/// use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
///
/// let val = TagValue::float64(25.5).unwrap();
/// assert_eq!(val.data_type(), DataType::Float64);
/// assert!(TagValue::float64(f64::NAN).is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum TagValue {
    /// Boolean value.
    Bool(bool),
    /// Signed 64-bit integer value.
    Int64(i64),
    /// Validated finite 64-bit floating-point value.
    Float64(FiniteF64),
    /// UTF-8 string value.
    String(String),
}

impl TagValue {
    /// Constructs a finite floating-point [`TagValue`].
    ///
    /// # Errors
    ///
    /// Returns [`GateError::NonFiniteFloat`] if `value` is `NaN` or infinite.
    pub fn float64(value: f64) -> Result<Self, GateError> {
        Ok(Self::Float64(FiniteF64::new(value)?))
    }

    /// Returns the [`DataType`] matching this value variant.
    #[must_use]
    pub const fn data_type(&self) -> DataType {
        match self {
            Self::Bool(_) => DataType::Bool,
            Self::Int64(_) => DataType::Int64,
            Self::Float64(_) => DataType::Float64,
            Self::String(_) => DataType::String,
        }
    }

    /// Normalizes a proposed write value to `target` without loss of precision.
    ///
    /// Converts [`TagValue::Int64`] values with magnitude up to `2^53`
    /// (`9_007_199_254_740_992`) into [`TagValue::Float64`] when `target` is
    /// [`DataType::Float64`]. All other mismatches, including non-exact integers
    /// and [`TagValue::Float64`] targeting [`DataType::Int64`], fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::TypeMismatch`] when the value cannot be represented
    /// losslessly as `target`.
    pub fn coerce_for_write(self, target: DataType) -> Result<Self, GateError> {
        match (self, target) {
            (Self::Int64(n), DataType::Float64) => exact_i64_to_finite_f64(n)
                .map(Self::Float64)
                .ok_or(GateError::TypeMismatch {
                    expected: "float64",
                    actual: "int64 (not exactly representable as float64; magnitude exceeds 2^53)",
                }),
            (val, expected) if val.data_type() == expected => Ok(val),
            (val, expected) => Err(GateError::TypeMismatch {
                expected: expected.as_str(),
                actual: val.data_type().as_str(),
            }),
        }
    }
}

const MAX_EXACT_FLOAT64_INT: u64 = 1_u64 << 53;
const TWO_POW_32: f64 = 4_294_967_296.0;

fn exact_i64_to_finite_f64(value: i64) -> Option<FiniteF64> {
    let mag = value.unsigned_abs();
    if mag > MAX_EXACT_FLOAT64_INT {
        return None;
    }
    let hi = u32::try_from(mag >> 32).ok()?;
    let lo = u32::try_from(mag & u64::from(u32::MAX)).ok()?;
    let abs_f64 = f64::from(hi).mul_add(TWO_POW_32, f64::from(lo));
    let signed = if value.is_negative() {
        f64::copysign(abs_f64, -1.0)
    } else {
        abs_f64
    };
    FiniteF64::new(signed).ok()
}

impl fmt::Display for TagValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool(v) => write!(f, "{v}"),
            Self::Int64(v) => write!(f, "{v}"),
            Self::Float64(v) => write!(f, "{v}"),
            Self::String(v) => f.write_str(v),
        }
    }
}

/// Optional validation bounds configured on a tag policy.
///
/// Numeric bounds (`min`, `max`) are inclusive. `max_string_len` is measured in
/// UTF-8 bytes and is inclusive.
///
/// # Examples
///
/// ```
/// use ot_mcp_gate_core::domain::tag::{DataType, TagValue, ValueBounds};
///
/// let bounds = ValueBounds {
///     min: Some(10.0),
///     max: Some(50.0),
///     allowed_values: None,
///     max_string_len: None,
/// };
/// assert_eq!(bounds.validate_for(DataType::Float64), Ok(()));
/// assert_eq!(bounds.check(DataType::Float64, &TagValue::float64(10.0).unwrap()), Ok(()));
/// assert!(bounds.check(DataType::Float64, &TagValue::float64(9.99).unwrap()).is_err());
/// ```
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ValueBounds {
    /// Inclusive lower numeric bound for `Int64` or `Float64` tags.
    pub min: Option<f64>,
    /// Inclusive upper numeric bound for `Int64` or `Float64` tags.
    pub max: Option<f64>,
    /// Optional explicit allowlist of exact permitted values.
    pub allowed_values: Option<Vec<TagValue>>,
    /// Optional inclusive maximum UTF-8 byte length for `String` tags.
    pub max_string_len: Option<usize>,
}

impl ValueBounds {
    /// Validates internal consistency of these bounds for `data_type`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] when bounds are non-finite,
    /// inverted (`min > max`), inapplicable to `data_type`, or conflict with
    /// `allowed_values`.
    pub fn validate_for(&self, data_type: DataType) -> Result<(), GateError> {
        self.validate_numeric_bounds(data_type)?;
        if self.max_string_len.is_some() && data_type != DataType::String {
            return Err(GateError::PolicyInvalid {
                reason: format!("max_string_len is not applicable to {data_type} tags"),
            });
        }
        if let Some(allowed) = &self.allowed_values {
            for candidate in allowed {
                if candidate.data_type() != data_type {
                    return Err(GateError::PolicyInvalid {
                        reason: format!(
                            "allowed_values entry has type {}, expected {data_type}",
                            candidate.data_type()
                        ),
                    });
                }
                self.check_without_allowed(candidate)
                    .map_err(|err| GateError::PolicyInvalid {
                        reason: format!(
                            "allowed_values entry `{candidate}` violates bounds: {err}"
                        ),
                    })?;
            }
        }
        Ok(())
    }

    /// Validates `value` against `data_type` and all configured bounds.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::TypeMismatch`] if `value.data_type() != data_type`,
    /// or [`GateError::BoundsViolation`] if any bound fails.
    pub fn check(&self, data_type: DataType, value: &TagValue) -> Result<(), GateError> {
        if value.data_type() != data_type {
            return Err(GateError::TypeMismatch {
                expected: data_type.as_str(),
                actual: value.data_type().as_str(),
            });
        }
        self.check_without_allowed(value)?;
        if let Some(allowed) = &self.allowed_values
            && !allowed.iter().any(|entry| entry == value)
        {
            return Err(GateError::BoundsViolation {
                reason: format!("value `{value}` is not in allowed_values"),
            });
        }
        Ok(())
    }

    fn validate_numeric_bounds(&self, data_type: DataType) -> Result<(), GateError> {
        let has_numeric = self.min.is_some() || self.max.is_some();
        if has_numeric && matches!(data_type, DataType::Bool | DataType::String) {
            return Err(GateError::PolicyInvalid {
                reason: format!("min/max bounds are not applicable to {data_type} tags"),
            });
        }
        if let Some(min_val) = self.min
            && !min_val.is_finite()
        {
            return Err(GateError::PolicyInvalid {
                reason: "min bound must be finite".to_owned(),
            });
        }
        if let Some(max_val) = self.max
            && !max_val.is_finite()
        {
            return Err(GateError::PolicyInvalid {
                reason: "max bound must be finite".to_owned(),
            });
        }
        if let (Some(min_val), Some(max_val)) = (self.min, self.max)
            && min_val > max_val
        {
            return Err(GateError::PolicyInvalid {
                reason: format!("min bound ({min_val}) exceeds max bound ({max_val})"),
            });
        }
        Ok(())
    }

    fn check_without_allowed(&self, value: &TagValue) -> Result<(), GateError> {
        match value {
            TagValue::Bool(_) => Ok(()),
            TagValue::Int64(num) => check_int64_bounds(*num, self.min, self.max),
            TagValue::Float64(num) => check_float64_bounds(num.value(), self.min, self.max),
            TagValue::String(text) => {
                if let Some(max_len) = self.max_string_len
                    && text.len() > max_len
                {
                    return Err(GateError::BoundsViolation {
                        reason: format!(
                            "string byte length {} exceeds max_string_len {max_len}",
                            text.len()
                        ),
                    });
                }
                Ok(())
            }
        }
    }
}

fn check_int64_bounds(value: i64, min: Option<f64>, max: Option<f64>) -> Result<(), GateError> {
    if let Some(min_bound) = min
        && cmp_i64_f64(value, min_bound) == Ordering::Less
    {
        return Err(GateError::BoundsViolation {
            reason: format!("value {value} is below min bound {min_bound}"),
        });
    }
    if let Some(max_bound) = max
        && cmp_i64_f64(value, max_bound) == Ordering::Greater
    {
        return Err(GateError::BoundsViolation {
            reason: format!("value {value} exceeds max bound {max_bound}"),
        });
    }
    Ok(())
}

fn check_float64_bounds(value: f64, min: Option<f64>, max: Option<f64>) -> Result<(), GateError> {
    if let Some(min_bound) = min
        && value < min_bound
    {
        return Err(GateError::BoundsViolation {
            reason: format!("value {value} is below min bound {min_bound}"),
        });
    }
    if let Some(max_bound) = max
        && value > max_bound
    {
        return Err(GateError::BoundsViolation {
            reason: format!("value {value} exceeds max bound {max_bound}"),
        });
    }
    Ok(())
}

fn cmp_i64_f64(n: i64, bound: f64) -> Ordering {
    let bits = bound.to_bits();
    let bound_neg = (bits >> 63) != 0;
    let exp_bits = (bits >> 52) & 0x7FF;
    let frac = bits & ((1_u64 << 52) - 1);

    if exp_bits == 0 {
        if frac == 0 {
            return n.cmp(&0);
        }
        return if bound_neg {
            if n >= 0 {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        } else if n <= 0 {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }

    match (bound_neg, n.cmp(&0)) {
        (true, Ordering::Greater | Ordering::Equal) => return Ordering::Greater,
        (false, Ordering::Less | Ordering::Equal) => return Ordering::Less,
        (true, Ordering::Less) | (false, Ordering::Greater) => {}
    }

    let exp = i64::try_from(exp_bits).unwrap_or(0).saturating_sub(1023);
    let cmp_mag = cmp_u64_abs_f64(n.unsigned_abs(), exp, frac);
    if bound_neg {
        cmp_mag.reverse()
    } else {
        cmp_mag
    }
}

fn cmp_u64_abs_f64(abs_n: u64, exp: i64, frac: u64) -> Ordering {
    if exp < 0 {
        return Ordering::Greater;
    }
    if exp >= 64 {
        return Ordering::Less;
    }
    let mantissa = (1_u64 << 52).saturating_add(frac);
    match exp.cmp(&52) {
        Ordering::Less => {
            let shift = 52_i64.saturating_sub(exp);
            let shift_u32 = u32::try_from(shift).unwrap_or(52);
            let int_part = mantissa >> shift_u32;
            let rem_mask = (1_u64 << shift_u32).saturating_sub(1);
            let rem = mantissa & rem_mask;
            match abs_n.cmp(&int_part) {
                Ordering::Equal => {
                    if rem > 0 {
                        Ordering::Less
                    } else {
                        Ordering::Equal
                    }
                }
                other @ (Ordering::Less | Ordering::Greater) => other,
            }
        }
        Ordering::Equal => abs_n.cmp(&mantissa),
        Ordering::Greater => {
            let shift = exp.saturating_sub(52);
            let shift_u32 = u32::try_from(shift).unwrap_or(0);
            let bound_u64 = mantissa << shift_u32;
            abs_n.cmp(&bound_u64)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::{
        DataType, FiniteF64, TagName, TagValue, ValueBounds, cmp_i64_f64, f64_to_finite_f32,
    };
    use crate::domain::error::GateError;

    #[test]
    fn tag_name_validation() {
        let ok = TagName::parse("sp_temp-1").unwrap();
        assert_eq!(ok.as_str(), "sp_temp-1");
        assert_eq!(ok.as_ref(), "sp_temp-1");
        assert_eq!(ok.to_string(), "sp_temp-1");

        for bad in ["", " lead", "trail ", "a b", "a\tb", "a\nb", "a\0b"] {
            assert!(matches!(
                TagName::parse(bad),
                Err(GateError::InvalidTagName { .. })
            ));
        }
    }

    #[test]
    fn tag_value_and_finite_f64_validation() {
        assert_eq!(TagValue::Bool(true).data_type(), DataType::Bool);
        assert_eq!(TagValue::Bool(true).to_string(), "true");
        assert_eq!(TagValue::Int64(i64::MIN).data_type(), DataType::Int64);
        assert_eq!(TagValue::Int64(i64::MAX).data_type(), DataType::Int64);
        assert_eq!(TagValue::Int64(-7).to_string(), "-7");
        assert_eq!(TagValue::float64(0.0).unwrap().to_string(), "0");
        assert_eq!(
            TagValue::float64(-42.5).unwrap().data_type(),
            DataType::Float64
        );
        assert_eq!(
            TagValue::String("running".to_owned()).data_type(),
            DataType::String
        );
        assert_eq!(TagValue::String("ok".to_owned()).to_string(), "ok");

        let pos_zero = FiniteF64::new(0.0).unwrap();
        let neg_zero = FiniteF64::new(-0.0).unwrap();
        assert_eq!(pos_zero, neg_zero);
        assert_ne!(pos_zero, FiniteF64::new(1.0).unwrap());
        assert_eq!(DataType::Bool.to_string(), "bool");
        assert_eq!(DataType::Int64.to_string(), "int64");
        assert_eq!(DataType::Float64.to_string(), "float64");
        assert_eq!(DataType::String.to_string(), "string");
        assert_eq!(pos_zero.cmp(&neg_zero), Ordering::Equal);
        assert_eq!(pos_zero.partial_cmp(&neg_zero), Some(Ordering::Equal));

        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(TagValue::float64(bad), Err(GateError::NonFiniteFloat));
        }
    }

    #[test]
    fn value_bounds_policy_validation_rejects_inconsistent_definitions() {
        let inverted = ValueBounds {
            min: Some(100.0),
            max: Some(99.9),
            ..ValueBounds::default()
        };
        assert!(matches!(
            inverted.validate_for(DataType::Float64),
            Err(GateError::PolicyInvalid { .. })
        ));

        let nan_min = ValueBounds {
            min: Some(f64::NAN),
            max: Some(10.0),
            ..ValueBounds::default()
        };
        assert!(matches!(
            nan_min.validate_for(DataType::Float64),
            Err(GateError::PolicyInvalid { .. })
        ));

        let inf_max = ValueBounds {
            min: Some(0.0),
            max: Some(f64::INFINITY),
            ..ValueBounds::default()
        };
        assert!(matches!(
            inf_max.validate_for(DataType::Float64),
            Err(GateError::PolicyInvalid { .. })
        ));

        let wrong_allowed_type = ValueBounds {
            allowed_values: Some(vec![TagValue::String("on".to_owned())]),
            ..ValueBounds::default()
        };
        assert!(matches!(
            wrong_allowed_type.validate_for(DataType::Int64),
            Err(GateError::PolicyInvalid { .. })
        ));

        let allowed_out_of_range = ValueBounds {
            min: Some(10.0),
            max: Some(20.0),
            allowed_values: Some(vec![TagValue::float64(20.1).unwrap()]),
            ..ValueBounds::default()
        };
        assert!(matches!(
            allowed_out_of_range.validate_for(DataType::Float64),
            Err(GateError::PolicyInvalid { .. })
        ));

        let numeric_on_bool = ValueBounds {
            min: Some(0.0),
            ..ValueBounds::default()
        };
        assert!(matches!(
            numeric_on_bool.validate_for(DataType::Bool),
            Err(GateError::PolicyInvalid { .. })
        ));

        let numeric_on_string = ValueBounds {
            max: Some(5.0),
            ..ValueBounds::default()
        };
        assert!(matches!(
            numeric_on_string.validate_for(DataType::String),
            Err(GateError::PolicyInvalid { .. })
        ));

        let strlen_on_int = ValueBounds {
            max_string_len: Some(4),
            ..ValueBounds::default()
        };
        assert!(matches!(
            strlen_on_int.validate_for(DataType::Int64),
            Err(GateError::PolicyInvalid { .. })
        ));
    }

    #[test]
    fn value_bounds_inclusive_float_and_string_checks() {
        let float_bounds = ValueBounds {
            min: Some(10.0),
            max: Some(50.0),
            ..ValueBounds::default()
        };
        assert_eq!(float_bounds.validate_for(DataType::Float64), Ok(()));
        let equal_bounds = ValueBounds {
            min: Some(10.0),
            max: Some(10.0),
            ..ValueBounds::default()
        };
        assert_eq!(equal_bounds.validate_for(DataType::Float64), Ok(()));
        assert_eq!(
            equal_bounds.check(DataType::Float64, &TagValue::float64(10.0).unwrap()),
            Ok(())
        );
        assert_eq!(
            float_bounds.check(DataType::Float64, &TagValue::float64(10.0).unwrap()),
            Ok(())
        );
        assert_eq!(
            float_bounds.check(DataType::Float64, &TagValue::float64(50.0).unwrap()),
            Ok(())
        );
        assert!(matches!(
            float_bounds.check(DataType::Float64, &TagValue::float64(9.999_999).unwrap()),
            Err(GateError::BoundsViolation { .. })
        ));
        assert!(matches!(
            float_bounds.check(DataType::Float64, &TagValue::float64(50.000_001).unwrap()),
            Err(GateError::BoundsViolation { .. })
        ));
    }

    #[test]
    fn value_bounds_string_allowed_values_and_utf8_len() {
        let str_allowed = ValueBounds {
            allowed_values: Some(vec![
                TagValue::String("auto".to_owned()),
                TagValue::String("manual".to_owned()),
            ]),
            max_string_len: Some(6),
            ..ValueBounds::default()
        };
        assert_eq!(str_allowed.validate_for(DataType::String), Ok(()));
        assert_eq!(
            str_allowed.check(DataType::String, &TagValue::String("auto".to_owned())),
            Ok(())
        );
        assert!(matches!(
            str_allowed.check(DataType::String, &TagValue::String("other".to_owned())),
            Err(GateError::BoundsViolation { .. })
        ));
        assert!(matches!(
            str_allowed.check(DataType::String, &TagValue::String("override".to_owned())),
            Err(GateError::BoundsViolation { .. })
        ));

        let utf8_bounds = ValueBounds {
            max_string_len: Some(8),
            ..ValueBounds::default()
        };
        assert_eq!(
            utf8_bounds.check(DataType::String, &TagValue::String("12345678".to_owned())),
            Ok(())
        );
        assert!(matches!(
            utf8_bounds.check(DataType::String, &TagValue::String("123456789".to_owned())),
            Err(GateError::BoundsViolation { .. })
        ));
        assert_eq!(
            utf8_bounds.check(DataType::String, &TagValue::String("123456é".to_owned())),
            Ok(())
        );
        assert!(matches!(
            utf8_bounds.check(DataType::String, &TagValue::String("1234567é".to_owned())),
            Err(GateError::BoundsViolation { .. })
        ));
    }

    #[test]
    fn exact_int64_vs_float64_comparison_boundaries() {
        let two_pow_63 = f64::from_bits(0x43E0_0000_0000_0000);
        let neg_two_pow_63 = f64::from_bits(0xC3E0_0000_0000_0000);
        let cases = [
            (0_i64, 0.0_f64, Ordering::Equal),
            (0, -0.0, Ordering::Equal),
            (0, 1e-320, Ordering::Less),
            (1, 1e-320, Ordering::Greater),
            (0, -1e-320, Ordering::Greater),
            (-1, -1e-320, Ordering::Less),
            (0, 0.5, Ordering::Less),
            (1, 0.5, Ordering::Greater),
            (0, -0.5, Ordering::Greater),
            (-1, -0.5, Ordering::Less),
            (10, 10.0, Ordering::Equal),
            (10, 10.5, Ordering::Less),
            (11, 10.5, Ordering::Greater),
            (-10, -10.5, Ordering::Greater),
            (-11, -10.5, Ordering::Less),
            (i64::MAX, two_pow_63, Ordering::Less),
            (i64::MIN, neg_two_pow_63, Ordering::Equal),
            (i64::MAX, 1e20, Ordering::Less),
            (i64::MIN, -1e20, Ordering::Greater),
            (10, -1.0, Ordering::Greater),
            (-10, 1.0, Ordering::Less),
            (1, 1.0, Ordering::Equal),
            (2, 1.0, Ordering::Greater),
            (1, 0.25, Ordering::Greater),
            (
                4_503_599_627_370_496,
                4_503_599_627_370_496.0,
                Ordering::Equal,
            ),
            (
                4_503_599_627_370_497,
                4_503_599_627_370_496.0,
                Ordering::Greater,
            ),
            (
                9_007_199_254_740_993,
                9_007_199_254_740_992.0,
                Ordering::Greater,
            ),
        ];
        for (n, bound, expected) in cases {
            assert_eq!(cmp_i64_f64(n, bound), expected, "n={n}, bound={bound}");
        }
    }

    #[test]
    fn value_bounds_int64_inclusive_and_type_mismatch() {
        let int_bounds = ValueBounds {
            min: Some(10.0),
            max: Some(50.0),
            ..ValueBounds::default()
        };
        assert_eq!(int_bounds.validate_for(DataType::Int64), Ok(()));
        assert_eq!(
            int_bounds.check(DataType::Int64, &TagValue::Int64(10)),
            Ok(())
        );
        assert_eq!(
            int_bounds.check(DataType::Int64, &TagValue::Int64(50)),
            Ok(())
        );
        assert!(matches!(
            int_bounds.check(DataType::Int64, &TagValue::Int64(9)),
            Err(GateError::BoundsViolation { .. })
        ));
        assert!(matches!(
            int_bounds.check(DataType::Int64, &TagValue::Int64(51)),
            Err(GateError::BoundsViolation { .. })
        ));
        assert!(matches!(
            int_bounds.check(DataType::Int64, &TagValue::Bool(true)),
            Err(GateError::TypeMismatch {
                expected: "int64",
                actual: "bool",
            })
        ));
    }

    #[test]
    fn f64_to_finite_f32_narrowing_and_rounding() {
        for expected in [
            0.0_f32,
            -0.0_f32,
            1.0_f32,
            12.5_f32,
            -42.25_f32,
            f32::MAX,
            f32::MIN,
            f32::MIN_POSITIVE,
            f32::from_bits(1),
        ] {
            let actual = f64_to_finite_f32(f64::from(expected)).unwrap();
            assert_eq!(actual.to_bits(), expected.to_bits());
        }

        let one_bits = 1.0_f64.to_bits();
        let exact_tie_even = f64::from_bits(one_bits.wrapping_add(0x1000_0000));
        assert_eq!(
            f64_to_finite_f32(exact_tie_even).unwrap().to_bits(),
            1.0_f32.to_bits()
        );
        let one_odd_bits = 1.0_f64.to_bits().wrapping_add(0x2000_0000);
        let exact_tie_odd = f64::from_bits(one_odd_bits.wrapping_add(0x1000_0000));
        assert_eq!(
            f64_to_finite_f32(exact_tie_odd).unwrap().to_bits(),
            1.0_f32.to_bits().wrapping_add(2)
        );
        let above_half_even = f64::from_bits(one_bits.wrapping_add(0x1000_0001));
        assert_eq!(
            f64_to_finite_f32(above_half_even).unwrap().to_bits(),
            1.0_f32.to_bits().wrapping_add(1)
        );

        let just_below_overflow = f64::from_bits(0x47EF_FFFF_EFFF_FFFF);
        assert_eq!(
            f64_to_finite_f32(just_below_overflow).unwrap().to_bits(),
            f32::MAX.to_bits()
        );
        assert!(matches!(
            f64_to_finite_f32(f64::from_bits(0x47EF_FFFF_F000_0000)),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            f64_to_finite_f32(f64::from(f32::MAX) * 2.0),
            Err(GateError::ConnectorError { .. })
        ));
        assert_eq!(f64_to_finite_f32(f64::NAN), Err(GateError::NonFiniteFloat));
        assert_eq!(
            f64_to_finite_f32(f64::INFINITY),
            Err(GateError::NonFiniteFloat)
        );
        assert_eq!(
            f64_to_finite_f32(f64::NEG_INFINITY),
            Err(GateError::NonFiniteFloat)
        );

        assert_eq!(
            f64_to_finite_f32(f64::from_bits(0x3690_0000_0000_0000))
                .unwrap()
                .to_bits(),
            0
        );
        assert_eq!(
            f64_to_finite_f32(f64::from_bits(0x3690_0000_0000_0001))
                .unwrap()
                .to_bits(),
            1
        );
        assert_eq!(
            f64_to_finite_f32(f64::from_bits(0x380F_FFFF_E000_0000))
                .unwrap()
                .to_bits(),
            f32::MIN_POSITIVE.to_bits()
        );
        assert_eq!(
            f64_to_finite_f32(1e-50).unwrap().to_bits(),
            0.0_f32.to_bits()
        );
        assert_eq!(
            f64_to_finite_f32(-1e-50).unwrap().to_bits(),
            (-0.0_f32).to_bits()
        );
        assert_eq!(FiniteF64::new(3.5).unwrap().to_finite_f32().unwrap(), 3.5);
    }

    #[test]
    fn coerce_for_write_converts_exact_int64_to_float64_and_rejects_lossy_or_reverse() {
        const MAX_EXACT: i64 = 1_i64 << 53;

        for (n, expected) in [
            (0_i64, 0.0_f64),
            (100, 100.0),
            (-42, -42.0),
            (MAX_EXACT - 1, 9_007_199_254_740_991.0),
            (MAX_EXACT, 9_007_199_254_740_992.0),
            (-MAX_EXACT, -9_007_199_254_740_992.0),
        ] {
            assert_eq!(
                TagValue::Int64(n).coerce_for_write(DataType::Float64),
                Ok(TagValue::float64(expected).unwrap()),
                "expected exact Float64 conversion for {n}"
            );
        }

        let zero = TagValue::Int64(0)
            .coerce_for_write(DataType::Float64)
            .unwrap();
        let TagValue::Float64(zero_f) = zero else {
            panic!("expected Float64(0.0)");
        };
        assert_eq!(zero_f.value().to_bits(), 0.0_f64.to_bits());

        for n in [
            MAX_EXACT + 1,
            -(MAX_EXACT + 1),
            MAX_EXACT + 2,
            i64::MAX,
            i64::MIN,
        ] {
            assert_eq!(
                TagValue::Int64(n).coerce_for_write(DataType::Float64),
                Err(GateError::TypeMismatch {
                    expected: "float64",
                    actual: "int64 (not exactly representable as float64; magnitude exceeds 2^53)",
                }),
                "expected rejection for {n}"
            );
        }

        for f in [100.0, 100.5] {
            assert_eq!(
                TagValue::float64(f)
                    .unwrap()
                    .coerce_for_write(DataType::Int64),
                Err(GateError::TypeMismatch {
                    expected: "int64",
                    actual: "float64",
                })
            );
        }

        assert_eq!(
            TagValue::Bool(true).coerce_for_write(DataType::Bool),
            Ok(TagValue::Bool(true))
        );
        assert_eq!(
            TagValue::Int64(7).coerce_for_write(DataType::Int64),
            Ok(TagValue::Int64(7))
        );
        assert_eq!(
            TagValue::float64(3.25)
                .unwrap()
                .coerce_for_write(DataType::Float64),
            Ok(TagValue::float64(3.25).unwrap())
        );
        assert_eq!(
            TagValue::String("auto".to_owned()).coerce_for_write(DataType::String),
            Ok(TagValue::String("auto".to_owned()))
        );
        assert_eq!(
            TagValue::Bool(true).coerce_for_write(DataType::Float64),
            Err(GateError::TypeMismatch {
                expected: "float64",
                actual: "bool",
            })
        );
        assert_eq!(
            TagValue::String("100".to_owned()).coerce_for_write(DataType::Float64),
            Err(GateError::TypeMismatch {
                expected: "float64",
                actual: "string",
            })
        );
    }
}
