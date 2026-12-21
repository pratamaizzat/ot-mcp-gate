//! Pure Modbus 16-bit register encoding and decoding helpers.

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::tag::TagValue;

use super::address::{WireType, WordOrder};

/// Decodes raw 16-bit Modbus registers into a strongly typed [`TagValue`].
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if `wire_type` is [`WireType::Bool`]
/// or `regs.len()` does not match `wire_type.register_count()`, or
/// [`GateError::NonFiniteFloat`] if decoded floating-point bits are `NaN` or infinite.
pub fn decode_registers(
    regs: &[u16],
    wire_type: WireType,
    word_order: WordOrder,
) -> Result<TagValue, GateError> {
    match wire_type {
        WireType::Bool => Err(GateError::ConnectorError {
            reason: "bool wire type cannot be decoded from Modbus registers".to_owned(),
        }),
        WireType::U16 => {
            let [w0] = regs else {
                return Err(wrong_register_count(wire_type, regs.len()));
            };
            Ok(TagValue::Int64(i64::from(*w0)))
        }
        WireType::I16 => {
            let [w0] = regs else {
                return Err(wrong_register_count(wire_type, regs.len()));
            };
            let signed = i16::from_be_bytes(w0.to_be_bytes());
            Ok(TagValue::Int64(i64::from(signed)))
        }
        WireType::U32 => {
            let [a, b] = regs else {
                return Err(wrong_register_count(wire_type, regs.len()));
            };
            Ok(TagValue::Int64(i64::from(u32_from_words(
                *a, *b, word_order,
            ))))
        }
        WireType::I32 => {
            let [a, b] = regs else {
                return Err(wrong_register_count(wire_type, regs.len()));
            };
            let bits = u32_from_words(*a, *b, word_order);
            let signed = i32::from_be_bytes(bits.to_be_bytes());
            Ok(TagValue::Int64(i64::from(signed)))
        }
        WireType::F32 => {
            let [a, b] = regs else {
                return Err(wrong_register_count(wire_type, regs.len()));
            };
            let value = f32::from_bits(u32_from_words(*a, *b, word_order));
            TagValue::float64(f64::from(value))
        }
        WireType::F64 => {
            let [a, b, c, d] = regs else {
                return Err(wrong_register_count(wire_type, regs.len()));
            };
            let value = f64::from_bits(u64_from_words([*a, *b, *c, *d], word_order));
            TagValue::float64(value)
        }
    }
}

/// Encodes a strongly typed [`TagValue`] into raw 16-bit Modbus registers.
///
/// # Errors
///
/// Returns [`GateError::TypeMismatch`] when `value` does not match the
/// expected data type for `wire_type`, [`GateError::NonFiniteFloat`] for
/// non-finite floats, or [`GateError::ConnectorError`] for [`WireType::Bool`],
/// out-of-range integers, or `f64` values overflowing IEEE-754 `f32`.
pub fn encode_registers(
    value: &TagValue,
    wire_type: WireType,
    word_order: WordOrder,
) -> Result<Vec<u16>, GateError> {
    match (wire_type, value) {
        (WireType::Bool, _) => Err(GateError::ConnectorError {
            reason: "bool wire type cannot be encoded into Modbus registers".to_owned(),
        }),
        (WireType::U16, TagValue::Int64(num)) => {
            let word = u16::try_from(*num).map_err(|err| int_out_of_range(wire_type, *num, err))?;
            Ok(vec![word])
        }
        (WireType::I16, TagValue::Int64(num)) => {
            let signed =
                i16::try_from(*num).map_err(|err| int_out_of_range(wire_type, *num, err))?;
            Ok(vec![u16::from_be_bytes(signed.to_be_bytes())])
        }
        (WireType::U32, TagValue::Int64(num)) => {
            let raw = u32::try_from(*num).map_err(|err| int_out_of_range(wire_type, *num, err))?;
            Ok(words_from_u32(raw, word_order).to_vec())
        }
        (WireType::I32, TagValue::Int64(num)) => {
            let signed =
                i32::try_from(*num).map_err(|err| int_out_of_range(wire_type, *num, err))?;
            let raw = u32::from_be_bytes(signed.to_be_bytes());
            Ok(words_from_u32(raw, word_order).to_vec())
        }
        (WireType::F32, TagValue::Float64(num)) => {
            let narrowed = f64_to_finite_f32(num.value())?;
            Ok(words_from_u32(narrowed.to_bits(), word_order).to_vec())
        }
        (WireType::F64, TagValue::Float64(num)) => {
            Ok(words_from_u64(num.value().to_bits(), word_order).to_vec())
        }
        (
            WireType::U16
            | WireType::I16
            | WireType::U32
            | WireType::I32
            | WireType::F32
            | WireType::F64,
            TagValue::Bool(_) | TagValue::Int64(_) | TagValue::Float64(_) | TagValue::String(_),
        ) => Err(GateError::TypeMismatch {
            expected: wire_type.expected_data_type().as_str(),
            actual: value.data_type().as_str(),
        }),
    }
}

fn wrong_register_count(wire_type: WireType, actual: usize) -> GateError {
    GateError::ConnectorError {
        reason: format!(
            "Modbus register count mismatch for {wire_type:?}: expected {}, got {actual}",
            wire_type.register_count()
        ),
    }
}

fn int_out_of_range(wire_type: WireType, value: i64, err: std::num::TryFromIntError) -> GateError {
    GateError::ConnectorError {
        reason: format!("integer value {value} is out of range for Modbus {wire_type:?}: {err}"),
    }
}

fn u32_from_words(a: u16, b: u16, word_order: WordOrder) -> u32 {
    let (hi, lo) = match word_order {
        WordOrder::BigEndian => (a, b),
        WordOrder::LittleEndian => (b, a),
    };
    let [h0, h1] = hi.to_be_bytes();
    let [l0, l1] = lo.to_be_bytes();
    u32::from_be_bytes([h0, h1, l0, l1])
}

fn words_from_u32(value: u32, word_order: WordOrder) -> [u16; 2] {
    let [b0, b1, b2, b3] = value.to_be_bytes();
    let hi = u16::from_be_bytes([b0, b1]);
    let lo = u16::from_be_bytes([b2, b3]);
    match word_order {
        WordOrder::BigEndian => [hi, lo],
        WordOrder::LittleEndian => [lo, hi],
    }
}

fn u64_from_words(words: [u16; 4], word_order: WordOrder) -> u64 {
    let [a, b, c, d] = words;
    let [w0, w1, w2, w3] = match word_order {
        WordOrder::BigEndian => [a, b, c, d],
        WordOrder::LittleEndian => [d, c, b, a],
    };
    let [b0, b1] = w0.to_be_bytes();
    let [b2, b3] = w1.to_be_bytes();
    let [b4, b5] = w2.to_be_bytes();
    let [b6, b7] = w3.to_be_bytes();
    u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

fn words_from_u64(value: u64, word_order: WordOrder) -> [u16; 4] {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = value.to_be_bytes();
    let w0 = u16::from_be_bytes([b0, b1]);
    let w1 = u16::from_be_bytes([b2, b3]);
    let w2 = u16::from_be_bytes([b4, b5]);
    let w3 = u16::from_be_bytes([b6, b7]);
    match word_order {
        WordOrder::BigEndian => [w0, w1, w2, w3],
        WordOrder::LittleEndian => [w3, w2, w1, w0],
    }
}

fn f64_to_finite_f32(value: f64) -> Result<f32, GateError> {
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

#[cfg(test)]
mod tests {
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::tag::TagValue;

    use super::{decode_registers, encode_registers, f64_to_finite_f32};
    use crate::modbus::address::{WireType, WordOrder};

    #[test]
    fn roundtrips_integer_wire_types_in_both_word_orders() {
        for order in [WordOrder::BigEndian, WordOrder::LittleEndian] {
            for (wire, val) in [
                (WireType::U16, 0_i64),
                (WireType::U16, 65_535_i64),
                (WireType::I16, i64::from(i16::MIN)),
                (WireType::I16, -42_i64),
                (WireType::I16, i64::from(i16::MAX)),
                (WireType::U32, 0_i64),
                (WireType::U32, 0x1234_5678_i64),
                (WireType::U32, i64::from(u32::MAX)),
                (WireType::I32, i64::from(i32::MIN)),
                (WireType::I32, -123_456_i64),
                (WireType::I32, i64::from(i32::MAX)),
            ] {
                let encoded = encode_registers(&TagValue::Int64(val), wire, order).unwrap();
                assert_eq!(encoded.len(), usize::from(wire.register_count()));
                let decoded = decode_registers(&encoded, wire, order).unwrap();
                assert_eq!(decoded, TagValue::Int64(val));
            }
        }

        assert_eq!(
            encode_registers(
                &TagValue::Int64(0x1234_5678),
                WireType::U32,
                WordOrder::BigEndian
            )
            .unwrap(),
            vec![0x1234, 0x5678]
        );
        assert_eq!(
            encode_registers(
                &TagValue::Int64(0x1234_5678),
                WireType::U32,
                WordOrder::LittleEndian
            )
            .unwrap(),
            vec![0x5678, 0x1234]
        );
    }

    #[test]
    fn roundtrips_float_wire_types_and_word_swap() {
        for order in [WordOrder::BigEndian, WordOrder::LittleEndian] {
            for val in [0.0_f64, 1.0, 12.5, -42.25, f64::from(f32::MAX)] {
                let input = TagValue::float64(val).unwrap();
                let encoded = encode_registers(&input, WireType::F32, order).unwrap();
                assert_eq!(decode_registers(&encoded, WireType::F32, order), Ok(input));
            }
            for val in [0.0_f64, -123.456_789, f64::MAX, f64::MIN] {
                let input = TagValue::float64(val).unwrap();
                let encoded = encode_registers(&input, WireType::F64, order).unwrap();
                assert_eq!(decode_registers(&encoded, WireType::F64, order), Ok(input));
            }
        }

        assert_eq!(
            encode_registers(
                &TagValue::float64(f64::from_bits(0x0102_0304_0506_0708)).unwrap(),
                WireType::F64,
                WordOrder::BigEndian
            )
            .unwrap(),
            vec![0x0102, 0x0304, 0x0506, 0x0708]
        );
        assert_eq!(
            encode_registers(
                &TagValue::float64(f64::from_bits(0x0102_0304_0506_0708)).unwrap(),
                WireType::F64,
                WordOrder::LittleEndian
            )
            .unwrap(),
            vec![0x0708, 0x0506, 0x0304, 0x0102]
        );
    }

    #[test]
    fn f64_to_finite_f32_matches_exact_ieee754_boundaries() {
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

        let just_below_overflow = f64::from_bits(0x47EF_FFFF_EFFF_FFFF);
        assert_eq!(
            f64_to_finite_f32(just_below_overflow).unwrap().to_bits(),
            f32::MAX.to_bits()
        );

        let exact_overflow_halfway = f64::from_bits(0x47EF_FFFF_F000_0000);
        assert!(matches!(
            f64_to_finite_f32(exact_overflow_halfway),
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

        let half_smallest_subnormal = f64::from_bits(0x3690_0000_0000_0000);
        assert_eq!(
            f64_to_finite_f32(half_smallest_subnormal)
                .unwrap()
                .to_bits(),
            0
        );
        let above_half_smallest_subnormal = f64::from_bits(0x3690_0000_0000_0001);
        assert_eq!(
            f64_to_finite_f32(above_half_smallest_subnormal)
                .unwrap()
                .to_bits(),
            1
        );
        let subnormal_carry_to_normal = f64::from_bits(0x380F_FFFF_E000_0000);
        assert_eq!(
            f64_to_finite_f32(subnormal_carry_to_normal)
                .unwrap()
                .to_bits(),
            f32::MIN_POSITIVE.to_bits()
        );
    }

    #[test]
    fn rejects_invalid_counts_ranges_non_finite_and_mismatched_types() {
        assert_eq!(
            decode_registers(&[0x7FC0, 0x0000], WireType::F32, WordOrder::BigEndian),
            Err(GateError::NonFiniteFloat)
        );
        assert_eq!(
            decode_registers(
                &[0x7FF0, 0x0000, 0x0000, 0x0000],
                WireType::F64,
                WordOrder::BigEndian
            ),
            Err(GateError::NonFiniteFloat)
        );
        assert!(matches!(
            decode_registers(&[1], WireType::U32, WordOrder::BigEndian),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            decode_registers(&[1], WireType::Bool, WordOrder::BigEndian),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            encode_registers(&TagValue::Bool(true), WireType::Bool, WordOrder::BigEndian),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            encode_registers(
                &TagValue::Int64(70_000),
                WireType::U16,
                WordOrder::BigEndian
            ),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            encode_registers(
                &TagValue::Int64(-40_000),
                WireType::I16,
                WordOrder::BigEndian
            ),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            encode_registers(
                &TagValue::Int64(i64::from(u32::MAX).saturating_add(1)),
                WireType::U32,
                WordOrder::BigEndian
            ),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            encode_registers(
                &TagValue::Int64(i64::from(i32::MIN).saturating_sub(1)),
                WireType::I32,
                WordOrder::BigEndian
            ),
            Err(GateError::ConnectorError { .. })
        ));
        assert_eq!(
            encode_registers(&TagValue::Bool(true), WireType::U16, WordOrder::BigEndian),
            Err(GateError::TypeMismatch {
                expected: "int64",
                actual: "bool",
            })
        );
    }

    #[test]
    fn f64_to_finite_f32_rounds_normal_ties_and_above_half_correctly() {
        let one_bits = 1.0_f64.to_bits();
        let exact_tie_even = f64::from_bits(one_bits.wrapping_add(0x1000_0000));
        assert_eq!(
            f64_to_finite_f32(exact_tie_even).unwrap().to_bits(),
            1.0_f32.to_bits()
        );

        let above_half_even = f64::from_bits(one_bits.wrapping_add(0x1000_0001));
        assert_eq!(
            f64_to_finite_f32(above_half_even).unwrap().to_bits(),
            1.0_f32.to_bits().wrapping_add(1)
        );
    }
}
