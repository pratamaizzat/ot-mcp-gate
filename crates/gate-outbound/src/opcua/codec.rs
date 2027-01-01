//! Pure-Rust OPC-UA binary encoding and decoding primitives.

use std::collections::BTreeMap;
use std::fmt;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::tag::{DataType, TagValue, f64_to_finite_f32};

/// Maximum permitted length for a decoded OPC-UA string or byte string.
pub const MAX_STRING_BYTES: usize = 1024 * 1024;

/// Maximum permitted element count for a decoded OPC-UA array.
pub const MAX_ARRAY_LEN: usize = 1024;

const NODE_ID_TWO_BYTE: u8 = 0x00;
const NODE_ID_FOUR_BYTE: u8 = 0x01;
const NODE_ID_NUMERIC: u8 = 0x02;
const NODE_ID_STRING: u8 = 0x03;
const NODE_ID_GUID: u8 = 0x04;
const NODE_ID_BYTE_STRING: u8 = 0x05;

const EXPANDED_NODE_ID_TYPE_MASK: u8 = 0x3F;
const EXPANDED_NODE_ID_FLAG_SERVER_INDEX: u8 = 0x40;
const EXPANDED_NODE_ID_FLAG_NAMESPACE_URI: u8 = 0x80;

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const LOCALIZED_MASK_LOCALE: u8 = 0x01;
const LOCALIZED_MASK_TEXT: u8 = 0x02;
const LOCALIZED_MASK_KNOWN: u8 = 0x03;

const DATA_VALUE_MASK_VALUE: u8 = 0x01;
const DATA_VALUE_MASK_STATUS: u8 = 0x02;
const DATA_VALUE_MASK_SOURCE_TS: u8 = 0x04;
const DATA_VALUE_MASK_SERVER_TS: u8 = 0x08;
const DATA_VALUE_MASK_SOURCE_PICO: u8 = 0x10;
const DATA_VALUE_MASK_SERVER_PICO: u8 = 0x20;
const DATA_VALUE_MASK_KNOWN: u8 = 0x3F;

const VARIANT_TYPE_BOOLEAN: u8 = 1;
const VARIANT_TYPE_SBYTE: u8 = 2;
const VARIANT_TYPE_BYTE: u8 = 3;
const VARIANT_TYPE_INT16: u8 = 4;
const VARIANT_TYPE_UINT16: u8 = 5;
const VARIANT_TYPE_INT32: u8 = 6;
const VARIANT_TYPE_UINT32: u8 = 7;
const VARIANT_TYPE_INT64: u8 = 8;
const VARIANT_TYPE_UINT64: u8 = 9;
const VARIANT_TYPE_FLOAT: u8 = 10;
const VARIANT_TYPE_DOUBLE: u8 = 11;
const VARIANT_TYPE_STRING: u8 = 12;
const VARIANT_TYPE_NODE_ID: u8 = 17;
const VARIANT_TYPE_MASK: u8 = 0x3F;
const VARIANT_FLAG_ARRAY: u8 = 0x80;
const VARIANT_ENCODING_STRING_ARRAY: u8 = VARIANT_FLAG_ARRAY | VARIANT_TYPE_STRING;

const STATUS_SEVERITY_MASK: u32 = 0xC000_0000;
const STATUS_CODE_MASK: u32 = 0xFFFF_0000;

/// Helper constructing a [`GateError::ConnectorError`] with a message.
pub(crate) fn codec_err(reason: impl Into<String>) -> GateError {
    GateError::ConnectorError {
        reason: reason.into(),
    }
}

/// Bounds-checked little-endian binary reader over an immutable byte slice.
#[derive(Debug, Clone)]
pub struct ByteCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    /// Creates a new cursor positioned at byte offset `0`.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Returns the current byte offset within the underlying slice.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Returns the number of unread bytes remaining.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    /// Consumes and returns exactly `len` bytes without panicking or slicing.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if fewer than `len` bytes remain
    /// or the offset computation overflows.
    pub fn take_bytes(&mut self, len: usize) -> Result<&'a [u8], GateError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| codec_err("OPC-UA cursor offset overflow"))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| codec_err("truncated OPC-UA binary payload"))?;
        self.pos = end;
        Ok(slice)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], GateError> {
        let bytes = self.take_bytes(N)?;
        bytes
            .try_into()
            .map_err(|err| codec_err(format!("unexpected OPC-UA primitive byte width: {err}")))
    }

    /// Reads an unsigned 8-bit integer.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if the cursor is truncated.
    pub fn read_u8(&mut self) -> Result<u8, GateError> {
        let [byte] = self.take_array::<1>()?;
        Ok(byte)
    }

    /// Reads a signed 8-bit integer.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if the cursor is truncated.
    pub fn read_i8(&mut self) -> Result<i8, GateError> {
        Ok(i8::from_le_bytes(self.take_array::<1>()?))
    }

    /// Reads an OPC-UA boolean byte (`0` is `false`, any non-zero value is `true`).
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if the cursor is truncated.
    pub fn read_bool(&mut self) -> Result<bool, GateError> {
        Ok(self.read_u8()? != 0)
    }

    /// Reads a little-endian signed 16-bit integer.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if fewer than 2 bytes remain.
    pub fn read_i16(&mut self) -> Result<i16, GateError> {
        Ok(i16::from_le_bytes(self.take_array::<2>()?))
    }

    /// Reads a little-endian unsigned 16-bit integer.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if fewer than 2 bytes remain.
    pub fn read_u16(&mut self) -> Result<u16, GateError> {
        Ok(u16::from_le_bytes(self.take_array::<2>()?))
    }

    /// Reads a little-endian signed 32-bit integer.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if fewer than 4 bytes remain.
    pub fn read_i32(&mut self) -> Result<i32, GateError> {
        Ok(i32::from_le_bytes(self.take_array::<4>()?))
    }

    /// Reads a little-endian unsigned 32-bit integer.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if fewer than 4 bytes remain.
    pub fn read_u32(&mut self) -> Result<u32, GateError> {
        Ok(u32::from_le_bytes(self.take_array::<4>()?))
    }

    /// Reads a little-endian signed 64-bit integer.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if fewer than 8 bytes remain.
    pub fn read_i64(&mut self) -> Result<i64, GateError> {
        Ok(i64::from_le_bytes(self.take_array::<8>()?))
    }

    /// Reads a little-endian unsigned 64-bit integer.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if fewer than 8 bytes remain.
    pub fn read_u64(&mut self) -> Result<u64, GateError> {
        Ok(u64::from_le_bytes(self.take_array::<8>()?))
    }

    /// Reads a little-endian IEEE-754 32-bit float.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if fewer than 4 bytes remain.
    pub fn read_f32(&mut self) -> Result<f32, GateError> {
        Ok(f32::from_le_bytes(self.take_array::<4>()?))
    }

    /// Reads a little-endian IEEE-754 64-bit float.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if fewer than 8 bytes remain.
    pub fn read_f64(&mut self) -> Result<f64, GateError> {
        Ok(f64::from_le_bytes(self.take_array::<8>()?))
    }

    /// Reads an OPC-UA UTF-8 string capped at `max_len` bytes.
    ///
    /// A length prefix of `-1` decodes to `Ok(None)`. Any negative length
    /// smaller than `-1`, or length exceeding `max_len` or remaining bytes,
    /// fails closed.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on invalid length, truncation, or
    /// non-UTF-8 bytes.
    pub fn read_ua_string(&mut self, max_len: usize) -> Result<Option<String>, GateError> {
        let Some(bytes) = self.read_length_prefixed(max_len, "string")? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(bytes)
            .map_err(|err| codec_err(format!("invalid UTF-8 in OPC-UA string: {err}")))?;
        Ok(Some(text.to_owned()))
    }

    /// Reads an OPC-UA byte string capped at `max_len` bytes.
    ///
    /// A length prefix of `-1` decodes to `Ok(None)`. Any negative length
    /// smaller than `-1`, or length exceeding `max_len` or remaining bytes,
    /// fails closed.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on invalid length or truncation.
    pub fn read_ua_byte_string(&mut self, max_len: usize) -> Result<Option<Vec<u8>>, GateError> {
        let Some(bytes) = self.read_length_prefixed(max_len, "byte string")? else {
            return Ok(None);
        };
        Ok(Some(bytes.to_vec()))
    }

    fn read_length_prefixed(
        &mut self,
        max_len: usize,
        label: &str,
    ) -> Result<Option<&'a [u8]>, GateError> {
        let raw_len = self.read_i32()?;
        if raw_len == -1 {
            return Ok(None);
        }
        let Ok(len) = usize::try_from(raw_len) else {
            return Err(codec_err(format!(
                "invalid negative OPC-UA {label} length {raw_len}"
            )));
        };
        if len > max_len {
            return Err(codec_err(format!(
                "OPC-UA {label} length {len} exceeds maximum {max_len}"
            )));
        }
        if len > self.remaining() {
            return Err(codec_err(format!(
                "OPC-UA {label} length {len} exceeds remaining {} bytes",
                self.remaining()
            )));
        }
        self.take_bytes(len).map(Some)
    }

    /// Reads a validated OPC-UA array element count (`-1` maps to `0`).
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] for lengths below `-1` or above
    /// `max_items`.
    pub fn read_array_len(&mut self, max_items: usize) -> Result<usize, GateError> {
        let raw_len = self.read_i32()?;
        if raw_len == -1 {
            return Ok(0);
        }
        let Ok(len) = usize::try_from(raw_len) else {
            return Err(codec_err(format!(
                "invalid negative OPC-UA array length {raw_len}"
            )));
        };
        if len > max_items {
            return Err(codec_err(format!(
                "OPC-UA array length {len} exceeds maximum {max_items}"
            )));
        }
        Ok(len)
    }

    /// Reads an OPC-UA [`UaNodeId`] in two-byte, four-byte, numeric, string,
    /// GUID, or byte-string encoding.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] for unsupported encoding masks,
    /// empty or null string/byte-string identifiers, or truncated payloads.
    pub fn read_node_id(&mut self) -> Result<UaNodeId, GateError> {
        let encoding = self.read_u8()?;
        self.read_node_id_with_encoding(encoding)
    }

    /// Reads an OPC-UA `ExpandedNodeId`, consuming optional `NamespaceUri` and
    /// `ServerIndex` fields when flags `0x80` or `0x40` are set.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] for unsupported inner `NodeId`
    /// encodings or truncated payloads.
    pub fn read_expanded_node_id(&mut self) -> Result<UaNodeId, GateError> {
        let encoding = self.read_u8()?;
        let has_namespace_uri = (encoding & EXPANDED_NODE_ID_FLAG_NAMESPACE_URI) != 0;
        let has_server_index = (encoding & EXPANDED_NODE_ID_FLAG_SERVER_INDEX) != 0;
        let node_id = self.read_node_id_with_encoding(encoding & EXPANDED_NODE_ID_TYPE_MASK)?;
        if has_namespace_uri {
            let _namespace_uri = self.read_ua_string(MAX_STRING_BYTES)?;
        }
        if has_server_index {
            let _server_index = self.read_u32()?;
        }
        Ok(node_id)
    }

    fn read_node_id_with_encoding(&mut self, encoding: u8) -> Result<UaNodeId, GateError> {
        match encoding {
            NODE_ID_TWO_BYTE => Ok(UaNodeId::Numeric {
                namespace: 0,
                identifier: u32::from(self.read_u8()?),
            }),
            NODE_ID_FOUR_BYTE => Ok(UaNodeId::Numeric {
                namespace: u16::from(self.read_u8()?),
                identifier: u32::from(self.read_u16()?),
            }),
            NODE_ID_NUMERIC => Ok(UaNodeId::Numeric {
                namespace: self.read_u16()?,
                identifier: self.read_u32()?,
            }),
            NODE_ID_STRING => {
                let namespace = self.read_u16()?;
                let Some(identifier) = self.read_ua_string(MAX_STRING_BYTES)? else {
                    return Err(codec_err("OPC-UA string NodeId must not be null"));
                };
                if identifier.is_empty() {
                    return Err(codec_err("OPC-UA string NodeId must not be empty"));
                }
                Ok(UaNodeId::String {
                    namespace,
                    identifier,
                })
            }
            NODE_ID_GUID => {
                let namespace = self.read_u16()?;
                let identifier = self.read_guid()?;
                Ok(UaNodeId::Guid {
                    namespace,
                    identifier,
                })
            }
            NODE_ID_BYTE_STRING => {
                let namespace = self.read_u16()?;
                let Some(identifier) = self.read_ua_byte_string(MAX_STRING_BYTES)? else {
                    return Err(codec_err("OPC-UA byte-string NodeId must not be null"));
                };
                if identifier.is_empty() {
                    return Err(codec_err("OPC-UA byte-string NodeId must not be empty"));
                }
                Ok(UaNodeId::ByteString {
                    namespace,
                    identifier,
                })
            }
            other => Err(codec_err(format!(
                "unsupported OPC-UA NodeId encoding byte 0x{other:02X}"
            ))),
        }
    }

    fn read_guid(&mut self) -> Result<[u8; 16], GateError> {
        let d1 = self.read_u32()?.to_be_bytes();
        let d2 = self.read_u16()?.to_be_bytes();
        let d3 = self.read_u16()?.to_be_bytes();
        let d4 = self.take_array::<8>()?;
        Ok([
            d1[0], d1[1], d1[2], d1[3], d2[0], d2[1], d3[0], d3[1], d4[0], d4[1], d4[2], d4[3],
            d4[4], d4[5], d4[6], d4[7],
        ])
    }

    /// Reads an OPC-UA [`QualifiedName`].
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on truncation or invalid string data.
    pub fn read_qualified_name(&mut self) -> Result<QualifiedName, GateError> {
        let namespace_index = self.read_u16()?;
        let name = self.read_ua_string(MAX_STRING_BYTES)?;
        Ok(QualifiedName {
            namespace_index,
            name,
        })
    }

    /// Reads an OPC-UA [`LocalizedText`], rejecting unknown mask bits.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on unknown mask bits or truncation.
    pub fn read_localized_text(&mut self) -> Result<LocalizedText, GateError> {
        let mask = self.read_u8()?;
        if (mask & !LOCALIZED_MASK_KNOWN) != 0 {
            return Err(codec_err(format!(
                "unknown OPC-UA LocalizedText encoding mask 0x{mask:02X}"
            )));
        }
        let locale = if (mask & LOCALIZED_MASK_LOCALE) != 0 {
            self.read_ua_string(MAX_STRING_BYTES)?
        } else {
            None
        };
        let text = if (mask & LOCALIZED_MASK_TEXT) != 0 {
            self.read_ua_string(MAX_STRING_BYTES)?
        } else {
            None
        };
        Ok(LocalizedText { locale, text })
    }

    /// Reads an OPC-UA [`StatusCode`].
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if fewer than 4 bytes remain.
    pub fn read_status_code(&mut self) -> Result<StatusCode, GateError> {
        Ok(StatusCode(self.read_u32()?))
    }

    /// Reads a scalar OPC-UA [`Variant`] or a `StringArray` (`0x8C`), rejecting
    /// other array/matrix flags and unsupported type IDs.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] for unsupported array flags,
    /// oversized arrays/strings, unsupported type IDs, or truncated payloads.
    pub fn read_variant(&mut self) -> Result<Variant, GateError> {
        let encoding = self.read_u8()?;
        if encoding == VARIANT_ENCODING_STRING_ARRAY {
            let count = self.read_array_len(MAX_ARRAY_LEN)?;
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                items.push(self.read_ua_string(MAX_STRING_BYTES)?);
            }
            return Ok(Variant::StringArray(items));
        }
        if (encoding & !VARIANT_TYPE_MASK) != 0 {
            return Err(codec_err(format!(
                "unsupported OPC-UA Variant flags in encoding byte 0x{encoding:02X}"
            )));
        }
        match encoding {
            VARIANT_TYPE_BOOLEAN => Ok(Variant::Boolean(self.read_bool()?)),
            VARIANT_TYPE_SBYTE => Ok(Variant::SByte(self.read_i8()?)),
            VARIANT_TYPE_BYTE => Ok(Variant::Byte(self.read_u8()?)),
            VARIANT_TYPE_INT16 => Ok(Variant::Int16(self.read_i16()?)),
            VARIANT_TYPE_UINT16 => Ok(Variant::UInt16(self.read_u16()?)),
            VARIANT_TYPE_INT32 => Ok(Variant::Int32(self.read_i32()?)),
            VARIANT_TYPE_UINT32 => Ok(Variant::UInt32(self.read_u32()?)),
            VARIANT_TYPE_INT64 => Ok(Variant::Int64(self.read_i64()?)),
            VARIANT_TYPE_UINT64 => Ok(Variant::UInt64(self.read_u64()?)),
            VARIANT_TYPE_FLOAT => Ok(Variant::Float(self.read_f32()?)),
            VARIANT_TYPE_DOUBLE => Ok(Variant::Double(self.read_f64()?)),
            VARIANT_TYPE_STRING => Ok(Variant::String(self.read_ua_string(MAX_STRING_BYTES)?)),
            VARIANT_TYPE_NODE_ID => Ok(Variant::NodeId(self.read_node_id()?)),
            other => Err(codec_err(format!(
                "unsupported OPC-UA Variant type ID {other}"
            ))),
        }
    }

    /// Reads an OPC-UA [`DataValue`] in standard wire order, rejecting unknown mask bits.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on unknown mask bits, invalid
    /// nested fields, or truncation.
    pub fn read_data_value(&mut self) -> Result<DataValue, GateError> {
        let mask = self.read_u8()?;
        if (mask & !DATA_VALUE_MASK_KNOWN) != 0 {
            return Err(codec_err(format!(
                "unknown OPC-UA DataValue encoding mask 0x{mask:02X}"
            )));
        }
        let value = if (mask & DATA_VALUE_MASK_VALUE) != 0 {
            Some(self.read_variant()?)
        } else {
            None
        };
        let status = if (mask & DATA_VALUE_MASK_STATUS) != 0 {
            Some(self.read_status_code()?)
        } else {
            None
        };
        let source_timestamp = if (mask & DATA_VALUE_MASK_SOURCE_TS) != 0 {
            Some(self.read_i64()?)
        } else {
            None
        };
        let source_picoseconds = if (mask & DATA_VALUE_MASK_SOURCE_PICO) != 0 {
            Some(self.read_u16()?)
        } else {
            None
        };
        let server_timestamp = if (mask & DATA_VALUE_MASK_SERVER_TS) != 0 {
            Some(self.read_i64()?)
        } else {
            None
        };
        let server_picoseconds = if (mask & DATA_VALUE_MASK_SERVER_PICO) != 0 {
            Some(self.read_u16()?)
        } else {
            None
        };
        Ok(DataValue {
            value,
            status,
            source_timestamp,
            source_picoseconds,
            server_timestamp,
            server_picoseconds,
        })
    }
}

/// Little-endian binary writer for OPC-UA payloads.
#[derive(Debug, Clone, Default)]
pub struct ByteWriter {
    buf: Vec<u8>,
}

impl ByteWriter {
    /// Creates an empty writer.
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Creates an empty writer with pre-allocated capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Returns the encoded bytes written so far.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Returns the number of bytes written.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` when no bytes have been written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Consumes the writer and returns the backing byte vector.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Appends raw bytes without a length prefix.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Appends an unsigned 8-bit integer.
    pub fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    /// Appends a signed 8-bit integer.
    pub fn write_i8(&mut self, value: i8) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Appends an OPC-UA boolean byte (`0` or `1`).
    pub fn write_bool(&mut self, value: bool) {
        self.buf.push(u8::from(value));
    }

    /// Appends a little-endian signed 16-bit integer.
    pub fn write_i16(&mut self, value: i16) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Appends a little-endian unsigned 16-bit integer.
    pub fn write_u16(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Appends a little-endian signed 32-bit integer.
    pub fn write_i32(&mut self, value: i32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Appends a little-endian unsigned 32-bit integer.
    pub fn write_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Appends a little-endian signed 64-bit integer.
    pub fn write_i64(&mut self, value: i64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Appends a little-endian unsigned 64-bit integer.
    pub fn write_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Appends a little-endian IEEE-754 32-bit float.
    pub fn write_f32(&mut self, value: f32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Appends a little-endian IEEE-754 64-bit float.
    pub fn write_f64(&mut self, value: f64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Appends an OPC-UA UTF-8 string (`-1` for `None`).
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if the byte length overflows `i32`.
    pub fn write_ua_string(&mut self, value: Option<&str>) -> Result<(), GateError> {
        match value {
            None => {
                self.write_i32(-1);
                Ok(())
            }
            Some(text) => self.write_ua_byte_string(Some(text.as_bytes())),
        }
    }

    /// Appends an OPC-UA byte string (`-1` for `None`).
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if the byte length overflows `i32`.
    pub fn write_ua_byte_string(&mut self, value: Option<&[u8]>) -> Result<(), GateError> {
        let Some(bytes) = value else {
            self.write_i32(-1);
            return Ok(());
        };
        let len = i32::try_from(bytes.len()).map_err(|err| {
            codec_err(format!(
                "OPC-UA string or byte string length exceeds i32::MAX: {err}"
            ))
        })?;
        self.write_i32(len);
        self.write_bytes(bytes);
        Ok(())
    }

    /// Appends an OPC-UA [`UaNodeId`] using the compact binary encoding.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if a string identifier length
    /// overflows `i32`.
    pub fn write_node_id(&mut self, node_id: &UaNodeId) -> Result<(), GateError> {
        match node_id {
            UaNodeId::Numeric {
                namespace,
                identifier,
            } => {
                if *namespace == 0
                    && let Ok(id_u8) = u8::try_from(*identifier)
                {
                    self.write_u8(NODE_ID_TWO_BYTE);
                    self.write_u8(id_u8);
                    return Ok(());
                }
                if let (Ok(ns_u8), Ok(id_u16)) =
                    (u8::try_from(*namespace), u16::try_from(*identifier))
                {
                    self.write_u8(NODE_ID_FOUR_BYTE);
                    self.write_u8(ns_u8);
                    self.write_u16(id_u16);
                    return Ok(());
                }
                self.write_u8(NODE_ID_NUMERIC);
                self.write_u16(*namespace);
                self.write_u32(*identifier);
                Ok(())
            }
            UaNodeId::String {
                namespace,
                identifier,
            } => {
                self.write_u8(NODE_ID_STRING);
                self.write_u16(*namespace);
                self.write_ua_string(Some(identifier.as_str()))
            }
            UaNodeId::Guid {
                namespace,
                identifier,
            } => {
                self.write_u8(NODE_ID_GUID);
                self.write_u16(*namespace);
                self.write_guid(identifier);
                Ok(())
            }
            UaNodeId::ByteString {
                namespace,
                identifier,
            } => {
                if identifier.is_empty() {
                    return Err(codec_err("OPC-UA byte-string NodeId must not be empty"));
                }
                self.write_u8(NODE_ID_BYTE_STRING);
                self.write_u16(*namespace);
                self.write_ua_byte_string(Some(identifier.as_slice()))
            }
        }
    }

    fn write_guid(&mut self, bytes: &[u8; 16]) {
        self.write_u32(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
        self.write_u16(u16::from_be_bytes([bytes[4], bytes[5]]));
        self.write_u16(u16::from_be_bytes([bytes[6], bytes[7]]));
        self.write_bytes(&[
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
    }

    /// Appends an OPC-UA [`QualifiedName`].
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if `name` overflows `i32`.
    pub fn write_qualified_name(&mut self, qname: &QualifiedName) -> Result<(), GateError> {
        self.write_u16(qname.namespace_index);
        self.write_ua_string(qname.name.as_deref())
    }

    /// Appends an OPC-UA [`LocalizedText`].
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if `locale` or `text` overflows `i32`.
    pub fn write_localized_text(&mut self, localized: &LocalizedText) -> Result<(), GateError> {
        let mut mask = 0_u8;
        if localized.locale.is_some() {
            mask |= LOCALIZED_MASK_LOCALE;
        }
        if localized.text.is_some() {
            mask |= LOCALIZED_MASK_TEXT;
        }
        self.write_u8(mask);
        if let Some(locale) = localized.locale.as_deref() {
            self.write_ua_string(Some(locale))?;
        }
        if let Some(text) = localized.text.as_deref() {
            self.write_ua_string(Some(text))?;
        }
        Ok(())
    }

    /// Appends an OPC-UA [`StatusCode`].
    pub fn write_status_code(&mut self, status: StatusCode) {
        self.write_u32(status.0);
    }

    /// Appends a scalar OPC-UA [`Variant`].
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if a string variant overflows `i32`.
    pub fn write_variant(&mut self, variant: &Variant) -> Result<(), GateError> {
        self.write_u8(variant.type_id());
        match variant {
            Variant::Boolean(v) => self.write_bool(*v),
            Variant::SByte(v) => self.write_i8(*v),
            Variant::Byte(v) => self.write_u8(*v),
            Variant::Int16(v) => self.write_i16(*v),
            Variant::UInt16(v) => self.write_u16(*v),
            Variant::Int32(v) => self.write_i32(*v),
            Variant::UInt32(v) => self.write_u32(*v),
            Variant::Int64(v) => self.write_i64(*v),
            Variant::UInt64(v) => self.write_u64(*v),
            Variant::Float(v) => self.write_f32(*v),
            Variant::Double(v) => self.write_f64(*v),
            Variant::String(v) => self.write_ua_string(v.as_deref())?,
            Variant::NodeId(node_id) => self.write_node_id(node_id)?,
            Variant::StringArray(items) => {
                let count = i32::try_from(items.len()).map_err(|err| {
                    codec_err(format!("OPC-UA StringArray length overflows i32: {err}"))
                })?;
                self.write_i32(count);
                for item in items {
                    self.write_ua_string(item.as_deref())?;
                }
            }
        }
        Ok(())
    }

    /// Appends an OPC-UA [`DataValue`] in standard wire order.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if the embedded variant fails to encode.
    pub fn write_data_value(&mut self, data_value: &DataValue) -> Result<(), GateError> {
        let mut mask = 0_u8;
        if data_value.value.is_some() {
            mask |= DATA_VALUE_MASK_VALUE;
        }
        if data_value.status.is_some() {
            mask |= DATA_VALUE_MASK_STATUS;
        }
        if data_value.source_timestamp.is_some() {
            mask |= DATA_VALUE_MASK_SOURCE_TS;
        }
        if data_value.source_picoseconds.is_some() {
            mask |= DATA_VALUE_MASK_SOURCE_PICO;
        }
        if data_value.server_timestamp.is_some() {
            mask |= DATA_VALUE_MASK_SERVER_TS;
        }
        if data_value.server_picoseconds.is_some() {
            mask |= DATA_VALUE_MASK_SERVER_PICO;
        }
        self.write_u8(mask);
        if let Some(value) = &data_value.value {
            self.write_variant(value)?;
        }
        if let Some(status) = data_value.status {
            self.write_status_code(status);
        }
        if let Some(ts) = data_value.source_timestamp {
            self.write_i64(ts);
        }
        if let Some(pico) = data_value.source_picoseconds {
            self.write_u16(pico);
        }
        if let Some(ts) = data_value.server_timestamp {
            self.write_i64(ts);
        }
        if let Some(pico) = data_value.server_picoseconds {
            self.write_u16(pico);
        }
        Ok(())
    }
}

/// Supported OPC-UA node identifier forms.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum UaNodeId {
    /// Numeric node identifier (`ns=<u16>;i=<u32>`).
    Numeric {
        /// Namespace index.
        namespace: u16,
        /// Numeric identifier.
        identifier: u32,
    },
    /// String node identifier (`ns=<u16>;s=<str>`).
    String {
        /// Namespace index.
        namespace: u16,
        /// Non-empty string identifier.
        identifier: String,
    },
    /// GUID node identifier (`ns=<u16>;g=<uuid>`) in canonical RFC-4122 big-endian bytes.
    Guid {
        /// Namespace index.
        namespace: u16,
        /// 16-byte UUID in canonical big-endian order.
        identifier: [u8; 16],
    },
    /// Opaque byte-string node identifier (`ns=<u16>;b=<base64>`).
    ByteString {
        /// Namespace index.
        namespace: u16,
        /// Non-empty opaque byte identifier.
        identifier: Vec<u8>,
    },
}

impl UaNodeId {
    /// Constructs a numeric [`UaNodeId`].
    #[must_use]
    pub const fn numeric(namespace: u16, identifier: u32) -> Self {
        Self::Numeric {
            namespace,
            identifier,
        }
    }

    /// Constructs a GUID [`UaNodeId`] from canonical RFC-4122 big-endian bytes.
    #[must_use]
    pub const fn guid(namespace: u16, identifier: [u8; 16]) -> Self {
        Self::Guid {
            namespace,
            identifier,
        }
    }

    /// Constructs a byte-string [`UaNodeId`].
    #[must_use]
    pub const fn byte_string(namespace: u16, identifier: Vec<u8>) -> Self {
        Self::ByteString {
            namespace,
            identifier,
        }
    }

    /// Parses `"ns=<u16>;i=<u32>"`, `"ns=<u16>;s=<str>"`, `"ns=<u16>;g=<uuid>"`,
    /// or `"ns=<u16>;b=<base64>"` strictly.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] for malformed syntax, invalid
    /// namespace indices, empty identifiers, or unknown identifier types.
    pub fn parse(raw: &str) -> Result<Self, GateError> {
        validate_node_text(raw)?;
        let Some((ns_part, id_part)) = raw.split_once(';') else {
            return Err(codec_err(format!(
                "OPC-UA NodeId `{raw}` is missing `;` separator"
            )));
        };
        let Some(ns_digits) = ns_part.strip_prefix("ns=") else {
            return Err(codec_err(format!(
                "OPC-UA NodeId `{raw}` must start with `ns=`"
            )));
        };
        let namespace = parse_ns_index(raw, ns_digits)?;
        let identifier = parse_node_identifier(raw, id_part)?;
        Ok(identifier.into_node_id(namespace))
    }
}

fn validate_node_text(raw: &str) -> Result<(), GateError> {
    if raw.is_empty() || raw.trim() != raw || raw.chars().any(char::is_control) {
        return Err(codec_err(format!("malformed OPC-UA NodeId `{raw}`")));
    }
    Ok(())
}

fn parse_ns_index(raw: &str, ns_digits: &str) -> Result<u16, GateError> {
    if ns_digits.is_empty() || !ns_digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(codec_err(format!(
            "OPC-UA NodeId `{raw}` has invalid namespace `{ns_digits}`"
        )));
    }
    ns_digits.parse::<u16>().map_err(|err| {
        codec_err(format!(
            "OPC-UA NodeId `{raw}` namespace overflows u16: `{ns_digits}` ({err})"
        ))
    })
}

fn parse_node_identifier(raw: &str, id_part: &str) -> Result<UaNodeIdentifier, GateError> {
    if let Some(id_digits) = id_part.strip_prefix("i=") {
        if id_digits.is_empty() || !id_digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(codec_err(format!(
                "OPC-UA NodeId `{raw}` has invalid numeric identifier `{id_digits}`"
            )));
        }
        let identifier = id_digits.parse::<u32>().map_err(|err| {
            codec_err(format!(
                "OPC-UA NodeId `{raw}` numeric identifier overflows u32: `{id_digits}` ({err})"
            ))
        })?;
        return Ok(UaNodeIdentifier::Numeric(identifier));
    }
    if let Some(id_text) = id_part.strip_prefix("s=") {
        if id_text.is_empty() {
            return Err(codec_err(format!(
                "OPC-UA NodeId `{raw}` has empty string identifier"
            )));
        }
        return Ok(UaNodeIdentifier::String(id_text.to_owned()));
    }
    if let Some(guid_text) = id_part.strip_prefix("g=") {
        return Ok(UaNodeIdentifier::Guid(parse_guid(raw, guid_text)?));
    }
    if let Some(b64_text) = id_part.strip_prefix("b=") {
        return Ok(UaNodeIdentifier::ByteString(decode_base64(raw, b64_text)?));
    }
    Err(codec_err(format!(
        "OPC-UA NodeId `{raw}` has unsupported identifier type"
    )))
}

fn fmt_guid(f: &mut fmt::Formatter<'_>, b: &[u8; 16]) -> fmt::Result {
    write!(
        f,
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15],
    )
}

impl fmt::Display for UaNodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Numeric {
                namespace,
                identifier,
            } => write!(f, "ns={namespace};i={identifier}"),
            Self::String {
                namespace,
                identifier,
            } => write!(f, "ns={namespace};s={identifier}"),
            Self::Guid {
                namespace,
                identifier,
            } => {
                write!(f, "ns={namespace};g=")?;
                fmt_guid(f, identifier)
            }
            Self::ByteString {
                namespace,
                identifier,
            } => write!(f, "ns={namespace};b={}", encode_base64(identifier)),
        }
    }
}

/// Namespace-independent portion of an OPC-UA node identifier (`i=`, `s=`, `g=`, `b=`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum UaNodeIdentifier {
    /// Numeric identifier (`i=<u32>`).
    Numeric(u32),
    /// Non-empty string identifier (`s=<str>`).
    String(String),
    /// GUID identifier (`g=<uuid>`) in canonical RFC-4122 big-endian bytes.
    Guid([u8; 16]),
    /// Non-empty opaque byte-string identifier (`b=<base64>`).
    ByteString(Vec<u8>),
}

impl UaNodeIdentifier {
    /// Combines a cloned identifier with a resolved numeric namespace index.
    #[must_use]
    pub fn with_namespace(&self, namespace: u16) -> UaNodeId {
        match self {
            Self::Numeric(identifier) => UaNodeId::Numeric {
                namespace,
                identifier: *identifier,
            },
            Self::String(identifier) => UaNodeId::String {
                namespace,
                identifier: identifier.clone(),
            },
            Self::Guid(identifier) => UaNodeId::Guid {
                namespace,
                identifier: *identifier,
            },
            Self::ByteString(identifier) => UaNodeId::ByteString {
                namespace,
                identifier: identifier.clone(),
            },
        }
    }

    /// Consumes this identifier and combines it with a resolved numeric namespace index.
    #[must_use]
    pub fn into_node_id(self, namespace: u16) -> UaNodeId {
        match self {
            Self::Numeric(identifier) => UaNodeId::Numeric {
                namespace,
                identifier,
            },
            Self::String(identifier) => UaNodeId::String {
                namespace,
                identifier,
            },
            Self::Guid(identifier) => UaNodeId::Guid {
                namespace,
                identifier,
            },
            Self::ByteString(identifier) => UaNodeId::ByteString {
                namespace,
                identifier,
            },
        }
    }
}

impl fmt::Display for UaNodeIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Numeric(identifier) => write!(f, "i={identifier}"),
            Self::String(identifier) => write!(f, "s={identifier}"),
            Self::Guid(identifier) => {
                f.write_str("g=")?;
                fmt_guid(f, identifier)
            }
            Self::ByteString(identifier) => write!(f, "b={}", encode_base64(identifier)),
        }
    }
}

/// Parsed policy node address supporting both numeric (`ns=`) and URI (`nsu=`) namespaces.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum UaNodeTarget {
    /// Concrete indexed node identifier (`ns=<u16>;<id>`).
    Indexed(UaNodeId),
    /// Namespace-URI-addressed node (`nsu=<namespace-uri>;<id>`), resolved per session.
    NamespaceUri {
        /// Stable OPC-UA namespace URI from the policy `node` field.
        namespace_uri: String,
        /// Namespace-independent node identifier (`i=`, `s=`, `g=`, or `b=`).
        identifier: UaNodeIdentifier,
    },
}

impl UaNodeTarget {
    /// Parses `"ns=<u16>;<id>"` or `"nsu=<namespace-uri>;<id>"` strictly.
    ///
    /// Splits once on `;` so string identifiers containing embedded semicolons
    /// are preserved intact.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] for empty, untrimmed, control-character,
    /// missing-separator, invalid-prefix, empty/whitespace URI, or malformed
    /// identifier inputs.
    pub fn parse(raw: &str) -> Result<Self, GateError> {
        validate_node_text(raw)?;
        let Some((ns_part, id_part)) = raw.split_once(';') else {
            return Err(codec_err(format!(
                "OPC-UA NodeId `{raw}` is missing `;` separator"
            )));
        };
        if let Some(ns_digits) = ns_part.strip_prefix("ns=") {
            let namespace = parse_ns_index(raw, ns_digits)?;
            let identifier = parse_node_identifier(raw, id_part)?;
            return Ok(Self::Indexed(identifier.into_node_id(namespace)));
        }
        if let Some(uri) = ns_part.strip_prefix("nsu=") {
            if uri.is_empty() || uri.chars().any(char::is_whitespace) {
                return Err(codec_err(format!(
                    "OPC-UA NodeId `{raw}` has empty or whitespace namespace URI"
                )));
            }
            let identifier = parse_node_identifier(raw, id_part)?;
            return Ok(Self::NamespaceUri {
                namespace_uri: uri.to_owned(),
                identifier,
            });
        }
        Err(codec_err(format!(
            "OPC-UA NodeId `{raw}` must start with `ns=` or `nsu=`"
        )))
    }
}

impl fmt::Display for UaNodeTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Indexed(node_id) => fmt::Display::fmt(node_id, f),
            Self::NamespaceUri {
                namespace_uri,
                identifier,
            } => write!(f, "nsu={namespace_uri};{identifier}"),
        }
    }
}

/// Validated per-session mapping from OPC-UA namespace URIs to numeric indexes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceTable {
    uri_to_index: BTreeMap<String, u16>,
}

impl NamespaceTable {
    /// Builds a validated [`NamespaceTable`] from a decoded `NamespaceArray` [`Variant`].
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if `variant` is not a
    /// [`Variant::StringArray`] or fails entry validation.
    pub fn from_variant(variant: &Variant) -> Result<Self, GateError> {
        match variant {
            Variant::StringArray(entries) => Self::from_entries(entries),
            Variant::Boolean(_)
            | Variant::SByte(_)
            | Variant::Byte(_)
            | Variant::Int16(_)
            | Variant::UInt16(_)
            | Variant::Int32(_)
            | Variant::UInt32(_)
            | Variant::Int64(_)
            | Variant::UInt64(_)
            | Variant::Float(_)
            | Variant::Double(_)
            | Variant::String(_)
            | Variant::NodeId(_) => Err(codec_err(format!(
                "OPC-UA NamespaceArray returned non-StringArray variant type ID {}",
                variant.type_id()
            ))),
        }
    }

    /// Validates and indexes raw `NamespaceArray` string entries strictly.
    ///
    /// Rejects empty arrays, null entries, empty/whitespace/control-character
    /// URIs, indexes exceeding `u16::MAX`, and duplicate/ambiguous URIs.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on any invalid or ambiguous table.
    pub fn from_entries(entries: &[Option<String>]) -> Result<Self, GateError> {
        if entries.is_empty() {
            return Err(codec_err("OPC-UA NamespaceArray is empty"));
        }
        let mut uri_to_index = BTreeMap::new();
        for (idx, entry) in entries.iter().enumerate() {
            let ns_index = u16::try_from(idx).map_err(|err| {
                codec_err(format!(
                    "OPC-UA NamespaceArray index {idx} overflows u16: {err}"
                ))
            })?;
            let Some(uri) = entry.as_deref() else {
                return Err(codec_err(format!(
                    "OPC-UA NamespaceArray contains null entry at index {ns_index}"
                )));
            };
            if uri.is_empty() || uri.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
                return Err(codec_err(format!(
                    "OPC-UA NamespaceArray contains malformed URI `{uri}` at index {ns_index}"
                )));
            }
            if let Some(prev_index) = uri_to_index.insert(uri.to_owned(), ns_index) {
                return Err(codec_err(format!(
                    "OPC-UA NamespaceArray contains ambiguous duplicate URI `{uri}` at indices {prev_index} and {ns_index}"
                )));
            }
        }
        Ok(Self { uri_to_index })
    }

    /// Resolves an exact namespace URI to its numeric index in this table.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if `uri` is absent.
    pub fn resolve_uri(&self, uri: &str) -> Result<u16, GateError> {
        self.uri_to_index.get(uri).copied().ok_or_else(|| {
            codec_err(format!(
                "OPC-UA namespace URI `{uri}` not found in server NamespaceArray"
            ))
        })
    }

    /// Resolves a [`UaNodeTarget`] to a concrete [`UaNodeId`] using this table.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if a `nsu=` URI is missing.
    pub fn resolve_target(&self, target: &UaNodeTarget) -> Result<UaNodeId, GateError> {
        match target {
            UaNodeTarget::Indexed(node_id) => Ok(node_id.clone()),
            UaNodeTarget::NamespaceUri {
                namespace_uri,
                identifier,
            } => {
                let namespace = self.resolve_uri(namespace_uri)?;
                Ok(identifier.with_namespace(namespace))
            }
        }
    }
}

fn parse_guid(raw: &str, text: &str) -> Result<[u8; 16], GateError> {
    let Ok(
        [
            a0,
            a1,
            a2,
            a3,
            a4,
            a5,
            a6,
            a7,
            d0,
            b0,
            b1,
            b2,
            b3,
            d1,
            c0,
            c1,
            c2,
            c3,
            d2,
            e0,
            e1,
            e2,
            e3,
            d3,
            f0,
            f1,
            f2,
            f3,
            f4,
            f5,
            f6,
            f7,
            f8,
            f9,
            f10,
            f11,
        ],
    ) = <[u8; 36]>::try_from(text.as_bytes())
    else {
        return Err(codec_err(format!(
            "OPC-UA NodeId `{raw}` has invalid GUID length"
        )));
    };
    if d0 != b'-' || d1 != b'-' || d2 != b'-' || d3 != b'-' {
        return Err(codec_err(format!(
            "OPC-UA NodeId `{raw}` has malformed GUID hyphen placement"
        )));
    }
    Ok([
        hex_byte(raw, a0, a1)?,
        hex_byte(raw, a2, a3)?,
        hex_byte(raw, a4, a5)?,
        hex_byte(raw, a6, a7)?,
        hex_byte(raw, b0, b1)?,
        hex_byte(raw, b2, b3)?,
        hex_byte(raw, c0, c1)?,
        hex_byte(raw, c2, c3)?,
        hex_byte(raw, e0, e1)?,
        hex_byte(raw, e2, e3)?,
        hex_byte(raw, f0, f1)?,
        hex_byte(raw, f2, f3)?,
        hex_byte(raw, f4, f5)?,
        hex_byte(raw, f6, f7)?,
        hex_byte(raw, f8, f9)?,
        hex_byte(raw, f10, f11)?,
    ])
}

fn hex_byte(raw: &str, hi: u8, lo: u8) -> Result<u8, GateError> {
    let hi_val = hex_nibble(raw, hi)?;
    let lo_val = hex_nibble(raw, lo)?;
    Ok((hi_val << 4).saturating_add(lo_val))
}

fn hex_nibble(raw: &str, ch: u8) -> Result<u8, GateError> {
    match ch {
        b'0'..=b'9' => Ok(ch.saturating_sub(b'0')),
        b'a'..=b'f' => Ok(ch.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Ok(ch.saturating_sub(b'A').saturating_add(10)),
        other => Err(codec_err(format!(
            "OPC-UA NodeId `{raw}` has non-hex GUID byte 0x{other:02X}"
        ))),
    }
}

fn b64_char(idx: u8) -> char {
    char::from(
        BASE64_ALPHABET
            .get(usize::from(idx))
            .copied()
            .unwrap_or(b'='),
    )
}

fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    let (chunks, remainder) = bytes.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        out.push(b64_char(b0 >> 2));
        out.push(b64_char(((b0 & 0x03) << 4).saturating_add(b1 >> 4)));
        out.push(b64_char(((b1 & 0x0F) << 2).saturating_add(b2 >> 6)));
        out.push(b64_char(b2 & 0x3F));
    }
    match *remainder {
        [b0] => {
            out.push(b64_char(b0 >> 2));
            out.push(b64_char((b0 & 0x03) << 4));
            out.push('=');
            out.push('=');
        }
        [b0, b1] => {
            out.push(b64_char(b0 >> 2));
            out.push(b64_char(((b0 & 0x03) << 4).saturating_add(b1 >> 4)));
            out.push(b64_char((b1 & 0x0F) << 2));
            out.push('=');
        }
        _ => {}
    }
    out
}

fn b64_val(raw: &str, ch: u8) -> Result<u8, GateError> {
    match ch {
        b'A'..=b'Z' => Ok(ch.saturating_sub(b'A')),
        b'a'..=b'z' => Ok(ch.saturating_sub(b'a').saturating_add(26)),
        b'0'..=b'9' => Ok(ch.saturating_sub(b'0').saturating_add(52)),
        b'+' => Ok(62),
        b'/' => Ok(63),
        other => Err(codec_err(format!(
            "OPC-UA NodeId `{raw}` has invalid base64 byte 0x{other:02X}"
        ))),
    }
}

fn decode_base64(raw: &str, text: &str) -> Result<Vec<u8>, GateError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len().checked_rem(4) != Some(0) {
        return Err(codec_err(format!(
            "OPC-UA NodeId `{raw}` has invalid base64 byte-string length"
        )));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4).saturating_mul(3));
    let mut saw_padding = false;
    for &[c0, c1, c2, c3] in bytes.as_chunks::<4>().0 {
        if saw_padding {
            return Err(codec_err(format!(
                "OPC-UA NodeId `{raw}` has non-trailing base64 padding"
            )));
        }
        let v0 = b64_val(raw, c0)?;
        let v1 = b64_val(raw, c1)?;
        out.push((v0 << 2).saturating_add(v1 >> 4));
        match (c2, c3) {
            (b'=', b'=') => {
                if (v1 & 0x0F) != 0 {
                    return Err(codec_err(format!(
                        "OPC-UA NodeId `{raw}` has non-zero base64 padding bits"
                    )));
                }
                saw_padding = true;
            }
            (b'=', _) => {
                return Err(codec_err(format!(
                    "OPC-UA NodeId `{raw}` has malformed base64 padding"
                )));
            }
            (_, b'=') => {
                let v2 = b64_val(raw, c2)?;
                if (v2 & 0x03) != 0 {
                    return Err(codec_err(format!(
                        "OPC-UA NodeId `{raw}` has non-zero base64 padding bits"
                    )));
                }
                out.push((v1 << 4).saturating_add(v2 >> 2));
                saw_padding = true;
            }
            (_, _) => {
                let v2 = b64_val(raw, c2)?;
                let v3 = b64_val(raw, c3)?;
                out.push((v1 << 4).saturating_add(v2 >> 2));
                out.push((v2 << 6).saturating_add(v3));
            }
        }
    }
    Ok(out)
}

/// OPC-UA qualified name pairing a namespace index with an optional string name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualifiedName {
    /// Namespace index.
    pub namespace_index: u16,
    /// Optional name text.
    pub name: Option<String>,
}

impl QualifiedName {
    /// Returns a null qualified name (`namespace_index: 0, name: None`).
    #[must_use]
    pub const fn null() -> Self {
        Self {
            namespace_index: 0,
            name: None,
        }
    }
}

/// OPC-UA localized text with optional locale and text strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalizedText {
    /// Optional locale tag.
    pub locale: Option<String>,
    /// Optional localized text body.
    pub text: Option<String>,
}

impl LocalizedText {
    /// Returns an empty localized text with neither locale nor text set.
    #[must_use]
    pub const fn null() -> Self {
        Self {
            locale: None,
            text: None,
        }
    }
}

/// OPC-UA 32-bit status code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusCode(pub u32);

impl StatusCode {
    /// Status code indicating success (`0x0000_0000`).
    pub const GOOD: Self = Self(0);

    /// Status code indicating an invalid or expired secure channel (`0x8022_0000`).
    pub const BAD_SECURE_CHANNEL_ID_INVALID: Self = Self(0x8022_0000);

    /// Status code indicating an invalid or expired session (`0x8025_0000`).
    pub const BAD_SESSION_ID_INVALID: Self = Self(0x8025_0000);

    /// Status code indicating the session was closed by the client or server (`0x8026_0000`).
    pub const BAD_SESSION_CLOSED: Self = Self(0x8026_0000);

    /// Status code indicating the session has not been activated (`0x8027_0000`).
    pub const BAD_SESSION_NOT_ACTIVATED: Self = Self(0x8027_0000);

    /// Status code indicating an unknown `NodeId` (`0x8034_0000`).
    pub const BAD_NODE_ID_UNKNOWN: Self = Self(0x8034_0000);

    /// Status code indicating a value data type mismatch (`0x8074_0000`).
    pub const BAD_TYPE_MISMATCH: Self = Self(0x8074_0000);

    /// Status code indicating the secure channel has been closed (`0x8086_0000`).
    pub const BAD_SECURE_CHANNEL_CLOSED: Self = Self(0x8086_0000);

    /// Returns `true` when both severity bits (`0xC000_0000`) are zero.
    #[must_use]
    pub const fn is_good(self) -> bool {
        (self.0 & STATUS_SEVERITY_MASK) == 0
    }

    /// Returns `true` when the upper 16-bit status code identifies a dead session or channel.
    #[must_use]
    pub const fn is_dead_session_or_channel(self) -> bool {
        let code = self.0 & STATUS_CODE_MASK;
        code == Self::BAD_SECURE_CHANNEL_ID_INVALID.0
            || code == Self::BAD_SESSION_ID_INVALID.0
            || code == Self::BAD_SESSION_CLOSED.0
            || code == Self::BAD_SESSION_NOT_ACTIVATED.0
            || code == Self::BAD_SECURE_CHANNEL_CLOSED.0
    }
}

impl fmt::Display for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:08X}", self.0)
    }
}

/// Built-in OPC-UA scalar data types supported for target-width reads and writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OpcuaScalarType {
    /// Boolean value (`ns=0;i=1`).
    Boolean,
    /// Signed 8-bit integer (`ns=0;i=2`).
    SByte,
    /// Unsigned 8-bit integer (`ns=0;i=3`).
    Byte,
    /// Signed 16-bit integer (`ns=0;i=4`).
    Int16,
    /// Unsigned 16-bit integer (`ns=0;i=5`).
    UInt16,
    /// Signed 32-bit integer (`ns=0;i=6`).
    Int32,
    /// Unsigned 32-bit integer (`ns=0;i=7`).
    UInt32,
    /// Signed 64-bit integer (`ns=0;i=8`).
    Int64,
    /// Unsigned 64-bit integer (`ns=0;i=9`).
    UInt64,
    /// IEEE-754 32-bit floating-point value (`ns=0;i=10`).
    Float,
    /// IEEE-754 64-bit floating-point value (`ns=0;i=11`).
    Double,
    /// UTF-8 string value (`ns=0;i=12`).
    String,
}

impl OpcuaScalarType {
    /// Resolves a built-in scalar type from an OPC-UA `DataType` attribute `NodeId`.
    ///
    /// Only concrete namespace-0 built-in scalar types `1..=12` are permitted;
    /// custom or abstract `DataType` nodes fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] for non-`ns=0` or unsupported `NodeId`s.
    pub fn from_data_type_node_id(node_id: &UaNodeId) -> Result<Self, GateError> {
        let UaNodeId::Numeric {
            namespace: 0,
            identifier,
        } = node_id
        else {
            return Err(codec_err(format!(
                "unsupported OPC-UA target DataType NodeId `{node_id}`"
            )));
        };
        match *identifier {
            1 => Ok(Self::Boolean),
            2 => Ok(Self::SByte),
            3 => Ok(Self::Byte),
            4 => Ok(Self::Int16),
            5 => Ok(Self::UInt16),
            6 => Ok(Self::Int32),
            7 => Ok(Self::UInt32),
            8 => Ok(Self::Int64),
            9 => Ok(Self::UInt64),
            10 => Ok(Self::Float),
            11 => Ok(Self::Double),
            12 => Ok(Self::String),
            _ => Err(codec_err(format!(
                "unsupported OPC-UA target DataType NodeId `{node_id}`"
            ))),
        }
    }

    /// Returns the standard namespace-0 `DataType` `NodeId` for this scalar type.
    #[must_use]
    pub const fn to_data_type_node_id(self) -> UaNodeId {
        match self {
            Self::Boolean => UaNodeId::numeric(0, 1),
            Self::SByte => UaNodeId::numeric(0, 2),
            Self::Byte => UaNodeId::numeric(0, 3),
            Self::Int16 => UaNodeId::numeric(0, 4),
            Self::UInt16 => UaNodeId::numeric(0, 5),
            Self::Int32 => UaNodeId::numeric(0, 6),
            Self::UInt32 => UaNodeId::numeric(0, 7),
            Self::Int64 => UaNodeId::numeric(0, 8),
            Self::UInt64 => UaNodeId::numeric(0, 9),
            Self::Float => UaNodeId::numeric(0, 10),
            Self::Double => UaNodeId::numeric(0, 11),
            Self::String => UaNodeId::numeric(0, 12),
        }
    }

    /// Returns the OPC-UA binary `Variant` built-in type ID (`1..=12`).
    #[must_use]
    pub const fn type_id(self) -> u8 {
        match self {
            Self::Boolean => VARIANT_TYPE_BOOLEAN,
            Self::SByte => VARIANT_TYPE_SBYTE,
            Self::Byte => VARIANT_TYPE_BYTE,
            Self::Int16 => VARIANT_TYPE_INT16,
            Self::UInt16 => VARIANT_TYPE_UINT16,
            Self::Int32 => VARIANT_TYPE_INT32,
            Self::UInt32 => VARIANT_TYPE_UINT32,
            Self::Int64 => VARIANT_TYPE_INT64,
            Self::UInt64 => VARIANT_TYPE_UINT64,
            Self::Float => VARIANT_TYPE_FLOAT,
            Self::Double => VARIANT_TYPE_DOUBLE,
            Self::String => VARIANT_TYPE_STRING,
        }
    }

    /// Returns the canonical domain [`DataType`] associated with this OPC-UA scalar type.
    #[must_use]
    pub const fn expected_data_type(self) -> DataType {
        match self {
            Self::Boolean => DataType::Bool,
            Self::SByte
            | Self::Byte
            | Self::Int16
            | Self::UInt16
            | Self::Int32
            | Self::UInt32
            | Self::Int64
            | Self::UInt64 => DataType::Int64,
            Self::Float | Self::Double => DataType::Float64,
            Self::String => DataType::String,
        }
    }

    /// Returns the canonical OPC-UA type name for error diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Boolean => "Boolean",
            Self::SByte => "SByte",
            Self::Byte => "Byte",
            Self::Int16 => "Int16",
            Self::UInt16 => "UInt16",
            Self::Int32 => "Int32",
            Self::UInt32 => "UInt32",
            Self::Int64 => "Int64",
            Self::UInt64 => "UInt64",
            Self::Float => "Float",
            Self::Double => "Double",
            Self::String => "String",
        }
    }
}

/// Supported OPC-UA variant values.
#[derive(Debug, Clone, PartialEq)]
pub enum Variant {
    /// Boolean value (type ID 1).
    Boolean(bool),
    /// Signed 8-bit integer (type ID 2).
    SByte(i8),
    /// Unsigned 8-bit integer (type ID 3).
    Byte(u8),
    /// Signed 16-bit integer (type ID 4).
    Int16(i16),
    /// Unsigned 16-bit integer (type ID 5).
    UInt16(u16),
    /// Signed 32-bit integer (type ID 6).
    Int32(i32),
    /// Unsigned 32-bit integer (type ID 7).
    UInt32(u32),
    /// Signed 64-bit integer (type ID 8).
    Int64(i64),
    /// Unsigned 64-bit integer (type ID 9).
    UInt64(u64),
    /// IEEE-754 32-bit floating-point value (type ID 10).
    Float(f32),
    /// IEEE-754 64-bit floating-point value (type ID 11).
    Double(f64),
    /// Optional UTF-8 string value (type ID 12).
    String(Option<String>),
    /// OPC-UA `NodeId` value (type ID 17), used when reading `AttributeId::DataType`.
    NodeId(UaNodeId),
    /// One-dimensional OPC-UA UTF-8 string array (encoding byte `0x8C`), used
    /// when reading `Server_NamespaceArray` (`ns=0;i=2255`).
    StringArray(Vec<Option<String>>),
}

impl Variant {
    /// Returns the OPC-UA built-in type ID byte (including the `0x80` array
    /// flag for [`Variant::StringArray`]).
    #[must_use]
    pub const fn type_id(&self) -> u8 {
        match self {
            Self::Boolean(_) => VARIANT_TYPE_BOOLEAN,
            Self::SByte(_) => VARIANT_TYPE_SBYTE,
            Self::Byte(_) => VARIANT_TYPE_BYTE,
            Self::Int16(_) => VARIANT_TYPE_INT16,
            Self::UInt16(_) => VARIANT_TYPE_UINT16,
            Self::Int32(_) => VARIANT_TYPE_INT32,
            Self::UInt32(_) => VARIANT_TYPE_UINT32,
            Self::Int64(_) => VARIANT_TYPE_INT64,
            Self::UInt64(_) => VARIANT_TYPE_UINT64,
            Self::Float(_) => VARIANT_TYPE_FLOAT,
            Self::Double(_) => VARIANT_TYPE_DOUBLE,
            Self::String(_) => VARIANT_TYPE_STRING,
            Self::NodeId(_) => VARIANT_TYPE_NODE_ID,
            Self::StringArray(_) => VARIANT_ENCODING_STRING_ARRAY,
        }
    }

    /// Returns the scalar [`OpcuaScalarType`] for scalar variants, or `None`
    /// for `NodeId` and `StringArray`.
    #[must_use]
    pub const fn scalar_type(&self) -> Option<OpcuaScalarType> {
        match self {
            Self::Boolean(_) => Some(OpcuaScalarType::Boolean),
            Self::SByte(_) => Some(OpcuaScalarType::SByte),
            Self::Byte(_) => Some(OpcuaScalarType::Byte),
            Self::Int16(_) => Some(OpcuaScalarType::Int16),
            Self::UInt16(_) => Some(OpcuaScalarType::UInt16),
            Self::Int32(_) => Some(OpcuaScalarType::Int32),
            Self::UInt32(_) => Some(OpcuaScalarType::UInt32),
            Self::Int64(_) => Some(OpcuaScalarType::Int64),
            Self::UInt64(_) => Some(OpcuaScalarType::UInt64),
            Self::Float(_) => Some(OpcuaScalarType::Float),
            Self::Double(_) => Some(OpcuaScalarType::Double),
            Self::String(_) => Some(OpcuaScalarType::String),
            Self::NodeId(_) | Self::StringArray(_) => None,
        }
    }

    /// Converts this OPC-UA variant into a domain [`TagValue`], checking float
    /// finiteness and `UInt64 <= i64::MAX`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::NonFiniteFloat`] for `NaN`/infinite floats, or
    /// [`GateError::ConnectorError`] for `UInt64 > i64::MAX`, a null string
    /// variant, a `NodeId` variant, or a `StringArray` variant.
    pub fn to_tag_value(&self) -> Result<TagValue, GateError> {
        match self {
            Self::Boolean(v) => Ok(TagValue::Bool(*v)),
            Self::SByte(v) => Ok(TagValue::Int64(i64::from(*v))),
            Self::Byte(v) => Ok(TagValue::Int64(i64::from(*v))),
            Self::Int16(v) => Ok(TagValue::Int64(i64::from(*v))),
            Self::UInt16(v) => Ok(TagValue::Int64(i64::from(*v))),
            Self::Int32(v) => Ok(TagValue::Int64(i64::from(*v))),
            Self::UInt32(v) => Ok(TagValue::Int64(i64::from(*v))),
            Self::Int64(v) => Ok(TagValue::Int64(*v)),
            Self::UInt64(v) => i64::try_from(*v)
                .map(TagValue::Int64)
                .map_err(|_err| codec_err(format!("OPC-UA UInt64 value {v} exceeds i64::MAX"))),
            Self::Float(v) => TagValue::float64(f64::from(*v)),
            Self::Double(v) => TagValue::float64(*v),
            Self::String(Some(text)) => Ok(TagValue::String(text.clone())),
            Self::String(None) => Err(codec_err("OPC-UA string variant is null")),
            Self::NodeId(_) => Err(codec_err("OPC-UA NodeId variant is not a scalar tag value")),
            Self::StringArray(_) => Err(codec_err(
                "OPC-UA StringArray variant is not a scalar tag value",
            )),
        }
    }

    /// Converts a domain [`TagValue`] into the matching wide OPC-UA [`Variant`].
    #[must_use]
    pub fn from_tag_value(value: &TagValue) -> Self {
        match value {
            TagValue::Bool(v) => Self::Boolean(*v),
            TagValue::Int64(v) => Self::Int64(*v),
            TagValue::Float64(v) => Self::Double(v.value()),
            TagValue::String(text) => Self::String(Some(text.clone())),
        }
    }

    /// Converts a domain [`TagValue`] into the requested target OPC-UA [`Variant`] width.
    ///
    /// Integer narrowing and IEEE-754 `f64 -> f32` conversions fail closed on overflow.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::TypeMismatch`] when `value.data_type()` does not match
    /// `target.expected_data_type()`, or [`GateError::ConnectorError`] when `value`
    /// is out of range for `target`.
    pub fn from_tag_value_for_type(
        value: &TagValue,
        target: OpcuaScalarType,
    ) -> Result<Self, GateError> {
        match (target, value) {
            (OpcuaScalarType::Boolean, TagValue::Bool(v)) => Ok(Self::Boolean(*v)),
            (OpcuaScalarType::SByte, TagValue::Int64(num)) => i8::try_from(*num)
                .map(Self::SByte)
                .map_err(|err| opcua_int_range_err(target, *num, err)),
            (OpcuaScalarType::Byte, TagValue::Int64(num)) => u8::try_from(*num)
                .map(Self::Byte)
                .map_err(|err| opcua_int_range_err(target, *num, err)),
            (OpcuaScalarType::Int16, TagValue::Int64(num)) => i16::try_from(*num)
                .map(Self::Int16)
                .map_err(|err| opcua_int_range_err(target, *num, err)),
            (OpcuaScalarType::UInt16, TagValue::Int64(num)) => u16::try_from(*num)
                .map(Self::UInt16)
                .map_err(|err| opcua_int_range_err(target, *num, err)),
            (OpcuaScalarType::Int32, TagValue::Int64(num)) => i32::try_from(*num)
                .map(Self::Int32)
                .map_err(|err| opcua_int_range_err(target, *num, err)),
            (OpcuaScalarType::UInt32, TagValue::Int64(num)) => u32::try_from(*num)
                .map(Self::UInt32)
                .map_err(|err| opcua_int_range_err(target, *num, err)),
            (OpcuaScalarType::Int64, TagValue::Int64(num)) => Ok(Self::Int64(*num)),
            (OpcuaScalarType::UInt64, TagValue::Int64(num)) => u64::try_from(*num)
                .map(Self::UInt64)
                .map_err(|err| opcua_int_range_err(target, *num, err)),
            (OpcuaScalarType::Float, TagValue::Float64(num)) => {
                f64_to_finite_f32(num.value()).map(Self::Float)
            }
            (OpcuaScalarType::Double, TagValue::Float64(num)) => Ok(Self::Double(num.value())),
            (OpcuaScalarType::String, TagValue::String(text)) => {
                Ok(Self::String(Some(text.clone())))
            }
            (
                OpcuaScalarType::Boolean
                | OpcuaScalarType::SByte
                | OpcuaScalarType::Byte
                | OpcuaScalarType::Int16
                | OpcuaScalarType::UInt16
                | OpcuaScalarType::Int32
                | OpcuaScalarType::UInt32
                | OpcuaScalarType::Int64
                | OpcuaScalarType::UInt64
                | OpcuaScalarType::Float
                | OpcuaScalarType::Double
                | OpcuaScalarType::String,
                TagValue::Bool(_) | TagValue::Int64(_) | TagValue::Float64(_) | TagValue::String(_),
            ) => Err(GateError::TypeMismatch {
                expected: target.expected_data_type().as_str(),
                actual: value.data_type().as_str(),
            }),
        }
    }
}

fn opcua_int_range_err(
    target: OpcuaScalarType,
    value: i64,
    err: std::num::TryFromIntError,
) -> GateError {
    codec_err(format!(
        "integer value {value} is out of range for OPC-UA {}: {err}",
        target.as_str()
    ))
}

/// OPC-UA data value carrying optional variant, status code, and timestamps.
#[derive(Debug, Clone, PartialEq)]
pub struct DataValue {
    /// Optional value payload.
    pub value: Option<Variant>,
    /// Optional status code.
    pub status: Option<StatusCode>,
    /// Optional source timestamp in 100-nanosecond intervals since 1601-01-01 UTC.
    pub source_timestamp: Option<i64>,
    /// Optional source timestamp picoseconds.
    pub source_picoseconds: Option<u16>,
    /// Optional server timestamp in 100-nanosecond intervals since 1601-01-01 UTC.
    pub server_timestamp: Option<i64>,
    /// Optional server timestamp picoseconds.
    pub server_picoseconds: Option<u16>,
}

impl DataValue {
    /// Creates a [`DataValue`] containing only a variant value.
    #[must_use]
    pub const fn from_variant(variant: Variant) -> Self {
        Self {
            value: Some(variant),
            status: None,
            source_timestamp: None,
            source_picoseconds: None,
            server_timestamp: None,
            server_picoseconds: None,
        }
    }

    /// Creates a [`DataValue`] containing a variant and explicit status code.
    #[must_use]
    pub const fn with_status(variant: Option<Variant>, status: StatusCode) -> Self {
        Self {
            value: variant,
            status: Some(status),
            source_timestamp: None,
            source_picoseconds: None,
            server_timestamp: None,
            server_picoseconds: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ByteCursor, ByteWriter, DataValue, LocalizedText, MAX_STRING_BYTES, OpcuaScalarType,
        QualifiedName, StatusCode, UaNodeId, Variant,
    };
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::tag::TagValue;

    #[test]
    fn node_id_parse_and_binary_roundtrip() {
        let two_byte = UaNodeId::parse("ns=0;i=42").unwrap();
        let four_byte = UaNodeId::parse("ns=2;i=1001").unwrap();
        let full_num = UaNodeId::parse("ns=300;i=70000").unwrap();
        let string_id = UaNodeId::parse("ns=2;s=TankLevel").unwrap();

        let cases = [
            (two_byte, 2_usize, "ns=0;i=42"),
            (four_byte, 4_usize, "ns=2;i=1001"),
            (full_num, 7_usize, "ns=300;i=70000"),
            (string_id, 16_usize, "ns=2;s=TankLevel"),
        ];
        for (node, expected_len, display) in cases {
            assert_eq!(node.to_string(), display);
            let mut writer = ByteWriter::new();
            writer.write_node_id(&node).unwrap();
            assert_eq!(writer.len(), expected_len);
            let mut cursor = ByteCursor::new(writer.as_slice());
            assert_eq!(cursor.read_node_id().unwrap(), node);
            assert_eq!(cursor.remaining(), 0);
        }

        for bad in [
            "",
            " ns=0;i=1",
            "ns=0;i=1\n",
            "bad-node",
            "ns=abc;i=1",
            "x=1;i=1",
            "ns=2;s=",
            "ns=2;g=1234",
            "ns=2;i=",
            "ns=2;i=-1",
            "ns=2;i=99999999999999999",
            "ns=99999;i=1",
            "ns=2;i=+1",
        ] {
            assert!(matches!(
                UaNodeId::parse(bad),
                Err(GateError::ConnectorError { .. })
            ));
        }

        for bad_wire in [
            vec![0x06],
            vec![0x80, 0x01],
            vec![0x03, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF],
            vec![0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            vec![0x04, 0x00, 0x00, 0x01],
            vec![0x05, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF],
            vec![0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ] {
            assert!(matches!(
                ByteCursor::new(&bad_wire).read_node_id(),
                Err(GateError::ConnectorError { .. })
            ));
        }
    }

    #[test]
    fn node_id_guid_and_bytestring_roundtrip_and_wire_layout() {
        let guid_node = UaNodeId::parse("ns=2;g=72962b91-fa75-4ae6-8d28-b404dc7daf63").unwrap();
        let guid_upper = UaNodeId::parse("ns=2;g=72962B91-FA75-4AE6-8D28-B404DC7DAF63").unwrap();
        assert_eq!(guid_node, guid_upper);
        assert_eq!(
            guid_node,
            UaNodeId::guid(
                2,
                [
                    0x72, 0x96, 0x2b, 0x91, 0xfa, 0x75, 0x4a, 0xe6, 0x8d, 0x28, 0xb4, 0x04, 0xdc,
                    0x7d, 0xaf, 0x63,
                ]
            )
        );
        assert_eq!(
            guid_node.to_string(),
            "ns=2;g=72962b91-fa75-4ae6-8d28-b404dc7daf63"
        );

        let mut guid_writer = ByteWriter::new();
        guid_writer.write_node_id(&guid_node).unwrap();
        assert_eq!(
            guid_writer.as_slice(),
            &[
                0x04, 0x02, 0x00, 0x91, 0x2b, 0x96, 0x72, 0x75, 0xfa, 0xe6, 0x4a, 0x8d, 0x28, 0xb4,
                0x04, 0xdc, 0x7d, 0xaf, 0x63,
            ]
        );
        let mut guid_cursor = ByteCursor::new(guid_writer.as_slice());
        assert_eq!(guid_cursor.read_node_id().unwrap(), guid_node);
        assert_eq!(guid_cursor.remaining(), 0);

        let token_bytes: Vec<u8> = (0_u8..32).collect();
        let token_node = UaNodeId::byte_string(0, token_bytes.clone());
        let mut bs_writer = ByteWriter::new();
        bs_writer.write_node_id(&token_node).unwrap();
        assert_eq!(bs_writer.len(), 39);
        let mut bs_cursor = ByteCursor::new(bs_writer.as_slice());
        assert_eq!(bs_cursor.read_node_id().unwrap(), token_node);
        assert_eq!(bs_cursor.remaining(), 0);

        assert_eq!(
            UaNodeId::parse(&token_node.to_string()).unwrap(),
            token_node
        );
        for sample in [vec![0xAB], vec![0xFF, 0x7F], vec![0x04, 0xC1, 0xBE]] {
            let n = UaNodeId::byte_string(3, sample);
            assert_eq!(UaNodeId::parse(&n.to_string()).unwrap(), n);
        }

        let empty_bs = UaNodeId::byte_string(0, Vec::new());
        assert!(matches!(
            ByteWriter::new().write_node_id(&empty_bs),
            Err(GateError::ConnectorError { .. })
        ));
    }

    #[test]
    fn node_id_rejects_malformed_guid_base64_and_handles_expanded_node_id() {
        for bad in [
            "ns=2;g=1234",
            "ns=2;g=72962b91_fa75-4ae6-8d28-b404dc7daf63",
            "ns=2;g=72962b91-fa75_4ae6-8d28-b404dc7daf63",
            "ns=2;g=72962b91-fa75-4ae6_8d28-b404dc7daf63",
            "ns=2;g=72962b91-fa75-4ae6-8d28_b404dc7daf63",
            "ns=2;g=72962b91-fa75-4ae6-8d28-b404dc7daf6z",
            "ns=2;b=",
            "ns=2;b=abc",
            "ns=2;b=====",
            "ns=2;b=AA=A",
            "ns=2;b=AQIDBA==AQID",
            "ns=2;b=AB==",
            "ns=2;b=AAB=",
            "ns=2;b=AA$A",
        ] {
            assert!(
                matches!(UaNodeId::parse(bad), Err(GateError::ConnectorError { .. })),
                "expected error for `{bad}`"
            );
        }

        let base = UaNodeId::numeric(2, 1001);
        let mut plain = ByteWriter::new();
        plain.write_node_id(&base).unwrap();
        let mut c0 = ByteCursor::new(plain.as_slice());
        assert_eq!(c0.read_expanded_node_id().unwrap(), base);
        assert_eq!(c0.remaining(), 0);

        let mut ns_only = ByteWriter::new();
        ns_only.write_u8(0x81);
        ns_only.write_u8(2);
        ns_only.write_u16(1001);
        ns_only.write_ua_string(Some("urn:ns")).unwrap();
        let mut c1 = ByteCursor::new(ns_only.as_slice());
        assert_eq!(c1.read_expanded_node_id().unwrap(), base);
        assert_eq!(c1.remaining(), 0);

        let mut srv_only = ByteWriter::new();
        srv_only.write_u8(0x41);
        srv_only.write_u8(2);
        srv_only.write_u16(1001);
        srv_only.write_u32(7);
        let mut c2 = ByteCursor::new(srv_only.as_slice());
        assert_eq!(c2.read_expanded_node_id().unwrap(), base);
        assert_eq!(c2.remaining(), 0);

        let mut both = ByteWriter::new();
        both.write_u8(0xC1);
        both.write_u8(2);
        both.write_u16(1001);
        both.write_ua_string(Some("urn:ns")).unwrap();
        both.write_u32(7);
        let mut c3 = ByteCursor::new(both.as_slice());
        assert_eq!(c3.read_expanded_node_id().unwrap(), base);
        assert_eq!(c3.remaining(), 0);

        assert!(matches!(
            ByteCursor::new(&[0xC6]).read_expanded_node_id(),
            Err(GateError::ConnectorError { .. })
        ));
    }

    #[test]
    fn writer_and_cursor_handle_optional_localized_text_and_data_values() {
        let mut writer = ByteWriter::with_capacity(16);
        assert!(writer.is_empty());
        writer.write_ua_byte_string(None).unwrap();
        writer.write_localized_text(&LocalizedText::null()).unwrap();
        writer
            .write_localized_text(&LocalizedText {
                locale: Some("en".to_owned()),
                text: None,
            })
            .unwrap();
        writer
            .write_localized_text(&LocalizedText {
                locale: None,
                text: Some("hi".to_owned()),
            })
            .unwrap();
        let empty_dv = DataValue::with_status(None, StatusCode::GOOD);
        writer.write_data_value(&empty_dv).unwrap();
        let bare_dv = DataValue {
            value: None,
            status: None,
            source_timestamp: None,
            source_picoseconds: None,
            server_timestamp: None,
            server_picoseconds: None,
        };
        writer.write_data_value(&bare_dv).unwrap();
        assert!(!writer.is_empty());

        let bytes = writer.into_bytes();
        let mut cursor = ByteCursor::new(&bytes);
        assert_eq!(cursor.read_ua_byte_string(MAX_STRING_BYTES).unwrap(), None);
        assert_eq!(cursor.read_localized_text().unwrap(), LocalizedText::null());
        assert_eq!(
            cursor.read_localized_text().unwrap(),
            LocalizedText {
                locale: Some("en".to_owned()),
                text: None,
            }
        );
        assert_eq!(
            cursor.read_localized_text().unwrap(),
            LocalizedText {
                locale: None,
                text: Some("hi".to_owned()),
            }
        );
        assert_eq!(cursor.read_data_value().unwrap(), empty_dv);
        assert_eq!(cursor.read_data_value().unwrap(), bare_dv);
        assert_eq!(cursor.remaining(), 0);
        assert_eq!(cursor.position(), bytes.len());

        assert!(matches!(
            cursor.take_bytes(usize::MAX),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            cursor.take_bytes(1),
            Err(GateError::ConnectorError { .. })
        ));
    }

    #[test]
    fn cursor_rejects_invalid_lengths_utf8_and_variants() {
        assert_eq!(
            ByteCursor::new(&(-1_i32).to_le_bytes())
                .read_array_len(10)
                .unwrap(),
            0
        );
        assert!(matches!(
            ByteCursor::new(&(-2_i32).to_le_bytes()).read_array_len(10),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            ByteCursor::new(&(11_i32).to_le_bytes()).read_array_len(10),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            ByteCursor::new(&(10_i32).to_le_bytes()).read_ua_string(4),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            ByteCursor::new(&(4_i32).to_le_bytes()).read_ua_string(10),
            Err(GateError::ConnectorError { .. })
        ));
        let mut bad_utf8 = Vec::new();
        bad_utf8.extend_from_slice(&(2_i32).to_le_bytes());
        bad_utf8.extend_from_slice(&[0xFF, 0xFE]);
        assert!(matches!(
            ByteCursor::new(&bad_utf8).read_ua_string(10),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            ByteCursor::new(&[0x04]).read_localized_text(),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            ByteCursor::new(&[99_u8]).read_variant(),
            Err(GateError::ConnectorError { .. })
        ));
    }

    #[test]
    fn qualified_name_null_and_variant_tag_conversions() {
        assert_eq!(
            QualifiedName::null(),
            QualifiedName {
                namespace_index: 0,
                name: None
            }
        );
        assert_eq!(
            Variant::Float(f32::NAN).to_tag_value(),
            Err(GateError::NonFiniteFloat)
        );
        assert_eq!(
            Variant::from_tag_value(&TagValue::Bool(false)),
            Variant::Boolean(false)
        );
        assert_eq!(
            Variant::from_tag_value(&TagValue::Int64(7)),
            Variant::Int64(7)
        );
        assert_eq!(
            Variant::from_tag_value(&TagValue::float64(1.25).unwrap()),
            Variant::Double(1.25)
        );
        assert_eq!(
            Variant::from_tag_value(&TagValue::String("s".to_owned())),
            Variant::String(Some("s".to_owned()))
        );
    }

    #[test]
    fn primitives_strings_and_status_code() {
        let mut writer = ByteWriter::new();
        writer.write_bool(true);
        writer.write_u8(0xAB);
        writer.write_i16(-123);
        writer.write_u16(456);
        writer.write_i32(-789);
        writer.write_u32(101_112);
        writer.write_i64(-131_415);
        writer.write_u64(161_718);
        writer.write_f32(1.5);
        writer.write_f64(2.25);
        writer.write_ua_string(None).unwrap();
        writer.write_ua_string(Some("opcua")).unwrap();
        writer.write_ua_byte_string(Some(&[1, 2, 3])).unwrap();
        writer
            .write_qualified_name(&QualifiedName {
                namespace_index: 2,
                name: Some("q".to_owned()),
            })
            .unwrap();
        writer
            .write_localized_text(&LocalizedText {
                locale: Some("en".to_owned()),
                text: Some("ok".to_owned()),
            })
            .unwrap();
        writer.write_status_code(StatusCode::GOOD);
        writer.write_status_code(StatusCode::BAD_NODE_ID_UNKNOWN);

        let mut cursor = ByteCursor::new(writer.as_slice());
        assert!(cursor.read_bool().unwrap());
        assert_eq!(cursor.read_u8().unwrap(), 0xAB);
        assert_eq!(cursor.read_i16().unwrap(), -123);
        assert_eq!(cursor.read_u16().unwrap(), 456);
        assert_eq!(cursor.read_i32().unwrap(), -789);
        assert_eq!(cursor.read_u32().unwrap(), 101_112);
        assert_eq!(cursor.read_i64().unwrap(), -131_415);
        assert_eq!(cursor.read_u64().unwrap(), 161_718);
        assert!((cursor.read_f32().unwrap() - 1.5).abs() < f32::EPSILON);
        assert!((cursor.read_f64().unwrap() - 2.25).abs() < f64::EPSILON);
        assert_eq!(cursor.read_ua_string(MAX_STRING_BYTES).unwrap(), None);
        assert_eq!(
            cursor.read_ua_string(MAX_STRING_BYTES).unwrap(),
            Some("opcua".to_owned())
        );
        assert_eq!(
            cursor.read_ua_byte_string(MAX_STRING_BYTES).unwrap(),
            Some(vec![1, 2, 3])
        );
        assert_eq!(
            cursor.read_qualified_name().unwrap(),
            QualifiedName {
                namespace_index: 2,
                name: Some("q".to_owned()),
            }
        );
        assert_eq!(
            cursor.read_localized_text().unwrap(),
            LocalizedText {
                locale: Some("en".to_owned()),
                text: Some("ok".to_owned()),
            }
        );
        assert!(cursor.read_status_code().unwrap().is_good());
        assert!(!cursor.read_status_code().unwrap().is_good());
        assert_eq!(cursor.remaining(), 0);
    }

    #[test]
    fn variant_and_data_value_roundtrip_and_rejections() {
        let variants = [
            (Variant::Boolean(true), TagValue::Bool(true)),
            (Variant::Int16(-12), TagValue::Int64(-12)),
            (Variant::UInt16(42), TagValue::Int64(42)),
            (Variant::Int32(-1000), TagValue::Int64(-1000)),
            (Variant::UInt32(2000), TagValue::Int64(2000)),
            (Variant::Int64(99_999), TagValue::Int64(99_999)),
            (Variant::Float(3.5), TagValue::float64(3.5).unwrap()),
            (Variant::Double(42.25), TagValue::float64(42.25).unwrap()),
            (
                Variant::String(Some("auto".to_owned())),
                TagValue::String("auto".to_owned()),
            ),
        ];
        for (variant, expected_tag) in variants {
            assert_eq!(variant.to_tag_value().unwrap(), expected_tag);
            let mut writer = ByteWriter::new();
            let dv = DataValue {
                value: Some(variant.clone()),
                status: Some(StatusCode::GOOD),
                source_timestamp: Some(10),
                source_picoseconds: Some(1),
                server_timestamp: Some(20),
                server_picoseconds: Some(2),
            };
            writer.write_data_value(&dv).unwrap();
            let mut cursor = ByteCursor::new(writer.as_slice());
            assert_eq!(cursor.read_data_value().unwrap(), dv);
            assert_eq!(cursor.remaining(), 0);
        }

        assert_eq!(
            Variant::Double(f64::NAN).to_tag_value(),
            Err(GateError::NonFiniteFloat)
        );
        assert!(matches!(
            Variant::String(None).to_tag_value(),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            ByteCursor::new(&(-2_i32).to_le_bytes()).read_ua_string(64),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            ByteCursor::new(&[0x40]).read_data_value(),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            ByteCursor::new(&[0x81, 0x00]).read_variant(),
            Err(GateError::ConnectorError { .. })
        ));
    }

    #[test]
    fn codec_constants_capacity_and_length_boundaries() {
        assert_eq!(MAX_STRING_BYTES, 1_048_576);
        let prealloc = ByteWriter::with_capacity(64);
        assert!(prealloc.buf.capacity() >= 64);

        let mut empty_str = ByteWriter::new();
        empty_str.write_ua_string(Some("")).unwrap();
        assert_eq!(
            ByteCursor::new(empty_str.as_slice())
                .read_ua_string(0)
                .unwrap(),
            Some(String::new())
        );

        let mut exact_str = ByteWriter::new();
        exact_str.write_ua_string(Some("abcd")).unwrap();
        assert_eq!(
            ByteCursor::new(exact_str.as_slice())
                .read_ua_string(4)
                .unwrap(),
            Some("abcd".to_owned())
        );
        assert!(matches!(
            ByteCursor::new(exact_str.as_slice()).read_ua_string(2),
            Err(GateError::ConnectorError { reason }) if reason.contains("exceeds maximum 2")
        ));
        assert!(matches!(
            ByteCursor::new(&(-2_i32).to_le_bytes()).read_ua_string(64),
            Err(GateError::ConnectorError { reason }) if reason.contains("invalid negative")
        ));
    }

    #[test]
    fn array_len_boundaries_and_node_id_error_messages() {
        assert_eq!(
            ByteCursor::new(&4_i32.to_le_bytes())
                .read_array_len(4)
                .unwrap(),
            4
        );
        assert!(matches!(
            ByteCursor::new(&(-2_i32).to_le_bytes()).read_array_len(4),
            Err(GateError::ConnectorError { reason }) if reason.contains("invalid negative")
        ));

        for bad in ["", " ns=1;i=1", "ns=1;s=a\x07"] {
            assert!(matches!(
                UaNodeId::parse(bad),
                Err(GateError::ConnectorError { reason }) if reason.contains("malformed OPC-UA NodeId")
            ));
        }
        assert!(matches!(
            UaNodeId::parse("ns=;i=1"),
            Err(GateError::ConnectorError { reason }) if reason.contains("has invalid namespace")
        ));
    }

    #[test]
    fn extended_variants_sbyte_byte_uint64_node_id_and_scalar_metadata() {
        let cases = [
            (Variant::SByte(-128), TagValue::Int64(-128)),
            (Variant::SByte(127), TagValue::Int64(127)),
            (Variant::Byte(0), TagValue::Int64(0)),
            (Variant::Byte(255), TagValue::Int64(255)),
            (Variant::UInt64(0), TagValue::Int64(0)),
            (
                Variant::UInt64(u64::try_from(i64::MAX).unwrap()),
                TagValue::Int64(i64::MAX),
            ),
        ];
        for (variant, expected) in cases {
            assert_eq!(variant.to_tag_value().unwrap(), expected);
            let mut w = ByteWriter::new();
            w.write_variant(&variant).unwrap();
            let mut c = ByteCursor::new(w.as_slice());
            assert_eq!(c.read_variant().unwrap(), variant);
            assert_eq!(c.remaining(), 0);
        }

        let over_u64 = u64::try_from(i64::MAX).unwrap().saturating_add(1);
        for too_large in [over_u64, u64::MAX] {
            let err = Variant::UInt64(too_large).to_tag_value().unwrap_err();
            assert!(err.to_string().contains("exceeds i64::MAX"));
        }

        let node_var = Variant::NodeId(UaNodeId::parse("ns=2;s=Tag").unwrap());
        assert_eq!(node_var.scalar_type(), None);
        drop(node_var.to_tag_value().unwrap_err());
        let mut nw = ByteWriter::new();
        nw.write_variant(&node_var).unwrap();
        let mut nc = ByteCursor::new(nw.as_slice());
        assert_eq!(nc.read_variant().unwrap(), node_var);

        let expected_names = [
            "Boolean", "SByte", "Byte", "Int16", "UInt16", "Int32", "UInt32", "Int64", "UInt64",
            "Float", "Double", "String",
        ];
        for (idx, expected_name) in expected_names.iter().enumerate() {
            let id = u32::try_from(idx.saturating_add(1)).unwrap();
            let dt = OpcuaScalarType::from_data_type_node_id(&UaNodeId::numeric(0, id)).unwrap();
            assert_eq!(dt.to_data_type_node_id(), UaNodeId::numeric(0, id));
            assert_eq!(u32::from(dt.type_id()), id);
            assert_eq!(dt.as_str(), *expected_name);
        }
        for bad_dt in [
            UaNodeId::numeric(0, 0),
            UaNodeId::numeric(0, 13),
            UaNodeId::numeric(0, 26),
            UaNodeId::numeric(1, 6),
            UaNodeId::parse("ns=0;s=Custom").unwrap(),
        ] {
            drop(OpcuaScalarType::from_data_type_node_id(&bad_dt).unwrap_err());
        }
    }

    #[test]
    fn target_width_conversion_roundtrips_all_12_types_and_rejects_overflow() {
        let valid_cases = [
            (
                OpcuaScalarType::Boolean,
                TagValue::Bool(true),
                Variant::Boolean(true),
            ),
            (
                OpcuaScalarType::SByte,
                TagValue::Int64(-128),
                Variant::SByte(-128),
            ),
            (
                OpcuaScalarType::SByte,
                TagValue::Int64(127),
                Variant::SByte(127),
            ),
            (OpcuaScalarType::Byte, TagValue::Int64(0), Variant::Byte(0)),
            (
                OpcuaScalarType::Byte,
                TagValue::Int64(255),
                Variant::Byte(255),
            ),
            (
                OpcuaScalarType::Int16,
                TagValue::Int64(i64::from(i16::MIN)),
                Variant::Int16(i16::MIN),
            ),
            (
                OpcuaScalarType::UInt16,
                TagValue::Int64(i64::from(u16::MAX)),
                Variant::UInt16(u16::MAX),
            ),
            (
                OpcuaScalarType::Int32,
                TagValue::Int64(i64::from(i32::MIN)),
                Variant::Int32(i32::MIN),
            ),
            (
                OpcuaScalarType::UInt32,
                TagValue::Int64(i64::from(u32::MAX)),
                Variant::UInt32(u32::MAX),
            ),
            (
                OpcuaScalarType::Int64,
                TagValue::Int64(i64::MAX),
                Variant::Int64(i64::MAX),
            ),
            (
                OpcuaScalarType::UInt64,
                TagValue::Int64(i64::MAX),
                Variant::UInt64(u64::try_from(i64::MAX).unwrap()),
            ),
            (
                OpcuaScalarType::Float,
                TagValue::float64(2.5).unwrap(),
                Variant::Float(2.5),
            ),
            (
                OpcuaScalarType::Double,
                TagValue::float64(2.5).unwrap(),
                Variant::Double(2.5),
            ),
            (
                OpcuaScalarType::String,
                TagValue::String("ok".to_owned()),
                Variant::String(Some("ok".to_owned())),
            ),
        ];
        for (scalar, tag_val, expected_var) in valid_cases {
            let built = Variant::from_tag_value_for_type(&tag_val, scalar).unwrap();
            assert_eq!(built, expected_var);
            assert_eq!(built.scalar_type(), Some(scalar));
            assert_eq!(built.to_tag_value().unwrap(), tag_val);
        }
    }

    #[test]
    fn target_width_conversion_rejects_overflow_and_type_mismatches() {
        for (scalar, oob_val) in [
            (OpcuaScalarType::SByte, TagValue::Int64(-129)),
            (OpcuaScalarType::SByte, TagValue::Int64(128)),
            (OpcuaScalarType::Byte, TagValue::Int64(-1)),
            (OpcuaScalarType::Byte, TagValue::Int64(256)),
            (
                OpcuaScalarType::Int16,
                TagValue::Int64(i64::from(i16::MAX).saturating_add(1)),
            ),
            (OpcuaScalarType::UInt16, TagValue::Int64(-1)),
            (
                OpcuaScalarType::Int32,
                TagValue::Int64(i64::from(i32::MIN).saturating_sub(1)),
            ),
            (
                OpcuaScalarType::UInt32,
                TagValue::Int64(i64::from(u32::MAX).saturating_add(1)),
            ),
            (OpcuaScalarType::UInt64, TagValue::Int64(-1)),
            (
                OpcuaScalarType::Float,
                TagValue::float64(f64::from(f32::MAX) * 2.0).unwrap(),
            ),
        ] {
            let err = Variant::from_tag_value_for_type(&oob_val, scalar).unwrap_err();
            assert!(matches!(err, GateError::ConnectorError { .. }));
        }

        assert!(matches!(
            Variant::from_tag_value_for_type(&TagValue::Bool(true), OpcuaScalarType::Int32),
            Err(GateError::TypeMismatch {
                expected: "int64",
                actual: "bool"
            })
        ));
        assert!(matches!(
            Variant::from_tag_value_for_type(&TagValue::Int64(1), OpcuaScalarType::Float),
            Err(GateError::TypeMismatch {
                expected: "float64",
                actual: "int64"
            })
        ));
    }

    #[test]
    fn status_code_dead_session_or_channel_classification() {
        for dead in [
            StatusCode::BAD_SECURE_CHANNEL_ID_INVALID,
            StatusCode::BAD_SESSION_ID_INVALID,
            StatusCode::BAD_SESSION_CLOSED,
            StatusCode::BAD_SESSION_NOT_ACTIVATED,
            StatusCode::BAD_SECURE_CHANNEL_CLOSED,
            StatusCode(0x8025_0001),
            StatusCode(0x8086_00FF),
        ] {
            assert!(
                dead.is_dead_session_or_channel(),
                "expected {dead} to be classified as dead session/channel"
            );
        }
        for alive in [
            StatusCode::GOOD,
            StatusCode(0x8009_0000),
            StatusCode::BAD_NODE_ID_UNKNOWN,
            StatusCode::BAD_TYPE_MISMATCH,
        ] {
            assert!(
                !alive.is_dead_session_or_channel(),
                "expected {alive} not to be classified as dead session/channel"
            );
        }
    }

    #[test]
    fn string_array_variant_roundtrips_and_rejects_invalid_encodings() {
        let arr = Variant::StringArray(vec![
            Some("http://opcfoundation.org/UA/".to_owned()),
            None,
            Some("urn:plant:filler".to_owned()),
        ]);
        assert_eq!(arr.type_id(), 0x8C);
        assert_eq!(arr.scalar_type(), None);
        assert!(matches!(
            arr.to_tag_value(),
            Err(GateError::ConnectorError { reason }) if reason.contains("StringArray")
        ));

        let mut writer = ByteWriter::new();
        writer.write_variant(&arr).unwrap();
        let mut cursor = ByteCursor::new(writer.as_slice());
        assert_eq!(cursor.read_variant().unwrap(), arr);
        assert_eq!(cursor.remaining(), 0);

        let empty = Variant::StringArray(Vec::new());
        let mut empty_w = ByteWriter::new();
        empty_w.write_variant(&empty).unwrap();
        assert_eq!(
            ByteCursor::new(empty_w.as_slice()).read_variant().unwrap(),
            empty
        );

        let mut null_arr = vec![0x8C];
        null_arr.extend_from_slice(&(-1_i32).to_le_bytes());
        assert_eq!(
            ByteCursor::new(&null_arr).read_variant().unwrap(),
            Variant::StringArray(Vec::new())
        );

        let over_len = i32::try_from(super::MAX_ARRAY_LEN.saturating_add(1)).unwrap();
        let mut too_many = vec![0x8C];
        too_many.extend_from_slice(&over_len.to_le_bytes());
        assert!(matches!(
            ByteCursor::new(&too_many).read_variant(),
            Err(GateError::ConnectorError { .. })
        ));

        for unsupported in [0x81_u8, 0x86, 0xCC, 0x4C] {
            assert!(matches!(
                ByteCursor::new(&[unsupported, 0x00]).read_variant(),
                Err(GateError::ConnectorError { .. })
            ));
        }

        let mut truncated = vec![0x8C];
        truncated.extend_from_slice(&2_i32.to_le_bytes());
        let mut first = ByteWriter::new();
        first.write_ua_string(Some("only-one")).unwrap();
        truncated.extend_from_slice(first.as_slice());
        assert!(matches!(
            ByteCursor::new(&truncated).read_variant(),
            Err(GateError::ConnectorError { .. })
        ));
    }

    #[test]
    fn node_target_parses_ns_and_nsu_across_all_identifier_kinds() {
        use super::{UaNodeIdentifier, UaNodeTarget};

        let cases = [
            (
                "ns=2;s=TankLevel",
                UaNodeTarget::Indexed(UaNodeId::parse("ns=2;s=TankLevel").unwrap()),
            ),
            (
                "ns=0;i=2255",
                UaNodeTarget::Indexed(UaNodeId::numeric(0, 2255)),
            ),
            (
                "nsu=urn:plant:filler;s=Line1;Tag=Speed",
                UaNodeTarget::NamespaceUri {
                    namespace_uri: "urn:plant:filler".to_owned(),
                    identifier: UaNodeIdentifier::String("Line1;Tag=Speed".to_owned()),
                },
            ),
            (
                "nsu=http://opcfoundation.org/UA/;i=2255",
                UaNodeTarget::NamespaceUri {
                    namespace_uri: "http://opcfoundation.org/UA/".to_owned(),
                    identifier: UaNodeIdentifier::Numeric(2255),
                },
            ),
            (
                "nsu=urn:plant:guid;g=72962b91-fa75-4ae6-8d28-b404dc7daf63",
                UaNodeTarget::NamespaceUri {
                    namespace_uri: "urn:plant:guid".to_owned(),
                    identifier: UaNodeIdentifier::Guid([
                        0x72, 0x96, 0x2b, 0x91, 0xfa, 0x75, 0x4a, 0xe6, 0x8d, 0x28, 0xb4, 0x04,
                        0xdc, 0x7d, 0xaf, 0x63,
                    ]),
                },
            ),
            (
                "nsu=urn:plant:opaque;b=AQIDBA==",
                UaNodeTarget::NamespaceUri {
                    namespace_uri: "urn:plant:opaque".to_owned(),
                    identifier: UaNodeIdentifier::ByteString(vec![1, 2, 3, 4]),
                },
            ),
        ];
        for (raw, expected) in cases {
            let parsed = UaNodeTarget::parse(raw).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), raw);
        }

        let id = UaNodeIdentifier::String("Tag".to_owned());
        assert_eq!(
            id.with_namespace(3),
            UaNodeId::String {
                namespace: 3,
                identifier: "Tag".to_owned(),
            }
        );
        assert_eq!(
            id.into_node_id(4),
            UaNodeId::String {
                namespace: 4,
                identifier: "Tag".to_owned(),
            }
        );
        assert_eq!(
            UaNodeIdentifier::Numeric(7).with_namespace(1),
            UaNodeId::numeric(1, 7)
        );
        assert_eq!(
            UaNodeIdentifier::Guid([0xAA; 16]).with_namespace(2),
            UaNodeId::guid(2, [0xAA; 16])
        );
        assert_eq!(
            UaNodeIdentifier::ByteString(vec![9]).with_namespace(5),
            UaNodeId::byte_string(5, vec![9])
        );
    }

    #[test]
    fn node_target_rejects_malformed_nsu_and_ns_inputs() {
        use super::UaNodeTarget;

        for bad in [
            "",
            " nsu=urn:a;s=X",
            "nsu=urn:a;s=X\n",
            "nsu=urn:a;s=X\t",
            "nsu=urn:a",
            "nsu=;s=Tag",
            "nsu=urn:a b;s=Tag",
            "nsu=urn:a;x=Tag",
            "nsu=urn:a;s=",
            "nsu=urn:a;i=",
            "nsu=urn:a;g=1234",
            "nsu=urn:a;b=",
            "svr=1;nsu=urn:a;s=Tag",
            "x=1;s=Tag",
        ] {
            assert!(
                matches!(
                    UaNodeTarget::parse(bad),
                    Err(GateError::ConnectorError { .. })
                ),
                "expected error for `{bad}`"
            );
        }
    }

    #[test]
    fn namespace_table_resolves_unique_uris_and_fails_closed() {
        use super::{NamespaceTable, UaNodeTarget};

        let table = NamespaceTable::from_variant(&Variant::StringArray(vec![
            Some("http://opcfoundation.org/UA/".to_owned()),
            Some("urn:server".to_owned()),
            Some("urn:plant:filler".to_owned()),
        ]))
        .unwrap();
        assert_eq!(
            table.resolve_uri("http://opcfoundation.org/UA/").unwrap(),
            0
        );
        assert_eq!(table.resolve_uri("urn:plant:filler").unwrap(), 2);

        let target = UaNodeTarget::parse("nsu=urn:plant:filler;s=Speed").unwrap();
        assert_eq!(
            table.resolve_target(&target).unwrap(),
            UaNodeId::parse("ns=2;s=Speed").unwrap()
        );
        let indexed = UaNodeTarget::parse("ns=5;i=10").unwrap();
        assert_eq!(
            table.resolve_target(&indexed).unwrap(),
            UaNodeId::numeric(5, 10)
        );
        assert!(matches!(
            table.resolve_uri("urn:missing"),
            Err(GateError::ConnectorError { reason }) if reason.contains("not found")
        ));

        for invalid in [
            Variant::StringArray(Vec::new()),
            Variant::StringArray(vec![Some("http://opcfoundation.org/UA/".to_owned()), None]),
            Variant::StringArray(vec![Some(String::new())]),
            Variant::StringArray(vec![Some("urn:bad uri".to_owned())]),
            Variant::StringArray(vec![Some("urn:bad\turi".to_owned())]),
            Variant::StringArray(vec![Some("urn:bad\x07uri".to_owned())]),
            Variant::StringArray(vec![
                Some("http://opcfoundation.org/UA/".to_owned()),
                Some("urn:dup".to_owned()),
                Some("urn:dup".to_owned()),
            ]),
            Variant::String(Some("urn:not-array".to_owned())),
            Variant::Int32(42),
        ] {
            assert!(
                matches!(
                    NamespaceTable::from_variant(&invalid),
                    Err(GateError::ConnectorError { .. })
                ),
                "expected error for {invalid:?}"
            );
        }
    }
}
