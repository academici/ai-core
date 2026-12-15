//! Canonical JSON v1 parser, serializer, and pure-Rust SHA-256 digest helpers.

use std::collections::BTreeMap;
use std::fmt;

/// Maximum allowed nesting depth for canonical JSON structures.
pub const MAX_CANONICAL_DEPTH: usize = 64;

/// Errors raised during strict JSON parsing, canonicalization, or digest validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalError {
    /// Input is not valid RFC 8259 JSON.
    InvalidJson(String),
    /// String contains an invalid Unicode scalar sequence (e.g. lone UTF-16 surrogate).
    InvalidString(String),
    /// A JSON object contained a duplicate key.
    DuplicateKey(String),
    /// Floating-point numbers are forbidden in canonical JSON v1.
    FloatNotAllowed,
    /// Integer literal falls outside signed 64-bit range.
    IntegerOutOfRange(String),
    /// Nesting exceeded [`MAX_CANONICAL_DEPTH`].
    MaxDepthExceeded,
    /// Digest string does not match `^sha256:[0-9a-f]{64}$`.
    InvalidDigest(String),
}

impl CanonicalError {
    /// Return a stable machine-readable error kind matching the Python bindings.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::InvalidJson(_) => "invalid_json",
            Self::InvalidString(_) => "invalid_string",
            Self::DuplicateKey(_) => "duplicate_key",
            Self::FloatNotAllowed => "float_not_allowed",
            Self::IntegerOutOfRange(_) => "integer_out_of_range",
            Self::MaxDepthExceeded => "max_depth_exceeded",
            Self::InvalidDigest(_) => "invalid_digest",
        }
    }
}

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(msg) => write!(f, "invalid JSON: {msg}"),
            Self::InvalidString(msg) => write!(f, "invalid string: {msg}"),
            Self::DuplicateKey(key) => write!(f, "duplicate JSON object key: {key}"),
            Self::FloatNotAllowed => write!(f, "canonical JSON v1 forbids floating-point numbers"),
            Self::IntegerOutOfRange(raw) => {
                write!(
                    f,
                    "canonical JSON integer out of signed 64-bit range: {raw}"
                )
            }
            Self::MaxDepthExceeded => {
                write!(
                    f,
                    "canonical JSON nesting exceeds {MAX_CANONICAL_DEPTH} levels"
                )
            }
            Self::InvalidDigest(msg) => write!(f, "invalid digest: {msg}"),
        }
    }
}

impl std::error::Error for CanonicalError {}

/// Minimal self-contained JSON value tree with lexicographically sorted object keys.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// Floating-point number (parsed from JSON, rejected by canonical JSON v1).
    Float(f64),
    /// Valid UTF-8 string.
    String(String),
    /// Ordered JSON array.
    Array(Vec<JsonValue>),
    /// JSON object with keys sorted by Unicode scalar value (UTF-8 byte order).
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Borrow as object map if this value is [`JsonValue::Object`].
    #[must_use]
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Borrow as array slice if this value is [`JsonValue::Array`].
    #[must_use]
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Borrow as string slice if this value is [`JsonValue::String`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    /// Return integer value if this value is [`JsonValue::Int`].
    #[must_use]
    pub const fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// Return boolean value if this value is [`JsonValue::Bool`].
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Return `true` iff this value is [`JsonValue::Null`].
    #[must_use]
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

/// Return `true` iff `value` matches `^sha256:[0-9a-f]{64}$`.
#[must_use]
pub fn is_valid_digest(value: &str) -> bool {
    let Some(hex_part) = value.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate and clone a canonical `sha256:<64 hex>` digest string.
pub fn require_valid_digest(value: &str) -> Result<String, CanonicalError> {
    if is_valid_digest(value) {
        Ok(value.to_owned())
    } else {
        Err(CanonicalError::InvalidDigest(format!(
            "expected ^sha256:[0-9a-f]{{64}}$, got {value:?}"
        )))
    }
}

/// Parse an RFC 8259 JSON string strictly (rejecting duplicate object keys and invalid escapes).
pub fn parse_json(input: &str) -> Result<JsonValue, CanonicalError> {
    let mut parser = JsonParser::new(input);
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(CanonicalError::InvalidJson(format!(
            "unexpected trailing content at byte {}",
            parser.pos
        )));
    }
    Ok(value)
}

/// Parse a JSON string and verify it contains only canonical JSON v1 values (no floats).
pub fn parse_canonical_json(input: &str) -> Result<JsonValue, CanonicalError> {
    let value = parse_json(input)?;
    validate_canonical_tree(&value, 0)?;
    Ok(value)
}

fn validate_canonical_tree(value: &JsonValue, depth: usize) -> Result<(), CanonicalError> {
    if depth > MAX_CANONICAL_DEPTH {
        return Err(CanonicalError::MaxDepthExceeded);
    }
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::String(_) => Ok(()),
        JsonValue::Float(_) => Err(CanonicalError::FloatNotAllowed),
        JsonValue::Array(items) => {
            for item in items {
                validate_canonical_tree(item, depth + 1)?;
            }
            Ok(())
        }
        JsonValue::Object(map) => {
            for v in map.values() {
                validate_canonical_tree(v, depth + 1)?;
            }
            Ok(())
        }
    }
}

/// Serialize a [`JsonValue`] to compact, sorted-key UTF-8 canonical JSON v1 string.
pub fn canonical_json_string(value: &JsonValue) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write_canonical_value(value, 0, &mut out)?;
    Ok(out)
}

/// Serialize a [`JsonValue`] to canonical JSON v1 UTF-8 bytes.
pub fn canonical_json_bytes(value: &JsonValue) -> Result<Vec<u8>, CanonicalError> {
    Ok(canonical_json_string(value)?.into_bytes())
}

/// Compute `sha256:<64 lowercase hex>` of raw bytes.
#[must_use]
pub fn sha256_digest(data: &[u8]) -> String {
    let hash = sha256_raw(data);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in hash {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Compute `sha256:<64 lowercase hex>` of UTF-8 text.
#[must_use]
pub fn sha256_text(text: &str) -> String {
    sha256_digest(text.as_bytes())
}

/// Compute `sha256:<64 lowercase hex>` of canonical JSON v1 UTF-8 bytes.
pub fn canonical_json_digest(value: &JsonValue) -> Result<String, CanonicalError> {
    let bytes = canonical_json_bytes(value)?;
    Ok(sha256_digest(&bytes))
}

fn write_canonical_value(
    value: &JsonValue,
    depth: usize,
    out: &mut String,
) -> Result<(), CanonicalError> {
    if depth > MAX_CANONICAL_DEPTH {
        return Err(CanonicalError::MaxDepthExceeded);
    }
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Int(n) => out.push_str(&n.to_string()),
        JsonValue::Float(_) => return Err(CanonicalError::FloatNotAllowed),
        JsonValue::String(s) => write_canonical_string(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_value(item, depth + 1, out)?;
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            for (idx, (key, val)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_string(key, out);
                out.push(':');
                write_canonical_value(val, depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_canonical_string(s: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                out.push_str("\\u00");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// --- Pure safe FIPS 180-4 SHA-256 ---

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Compute raw 32-byte SHA-256 digest per FIPS 180-4.
#[must_use]
pub fn sha256_raw(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let offset = i * 4;
            *word = u32::from_be_bytes([
                chunk[offset],
                chunk[offset + 1],
                chunk[offset + 2],
                chunk[offset + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut digest = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        let bytes = word.to_be_bytes();
        let offset = i * 4;
        digest[offset] = bytes[0];
        digest[offset + 1] = bytes[1];
        digest[offset + 2] = bytes[2];
        digest[offset + 3] = bytes[3];
    }
    digest
}

// --- Strict RFC 8259 JSON parser ---

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, CanonicalError> {
        if depth > MAX_CANONICAL_DEPTH {
            return Err(CanonicalError::MaxDepthExceeded);
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(CanonicalError::InvalidJson(
                "unexpected end of input".to_owned(),
            ));
        };
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(CanonicalError::InvalidJson(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            ))),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: JsonValue,
    ) -> Result<JsonValue, CanonicalError> {
        let end = self.pos.saturating_add(expected.len());
        match self.bytes.get(self.pos..end) {
            Some(slice) if slice == expected => {
                self.pos = end;
                Ok(value)
            }
            _ => Err(CanonicalError::InvalidJson(format!(
                "invalid literal at offset {}",
                self.pos
            ))),
        }
    }

    fn parse_string(&mut self) -> Result<String, CanonicalError> {
        if self.peek() != Some(b'"') {
            return Err(CanonicalError::InvalidJson(format!(
                "expected '\"' at offset {}",
                self.pos
            )));
        }
        self.pos += 1;
        let mut out = String::new();
        while !self.is_eof() {
            let start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            if self.pos > start {
                let slice = self.src.get(start..self.pos).ok_or_else(|| {
                    CanonicalError::InvalidJson("invalid UTF-8 boundary".to_owned())
                })?;
                out.push_str(slice);
            }
            let Some(b) = self.peek() else {
                return Err(CanonicalError::InvalidJson(
                    "unterminated JSON string".to_owned(),
                ));
            };
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| {
                        CanonicalError::InvalidJson("unterminated escape sequence".to_owned())
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate must be followed by \uXXXX low surrogate.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(CanonicalError::InvalidString(
                                        "unpaired UTF-16 high surrogate".to_owned(),
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(CanonicalError::InvalidString(
                                        "invalid UTF-16 low surrogate".to_owned(),
                                    ));
                                }
                                let scalar = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(scalar).ok_or_else(|| {
                                    CanonicalError::InvalidString(
                                        "invalid Unicode scalar value".to_owned(),
                                    )
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(CanonicalError::InvalidString(
                                    "unpaired UTF-16 low surrogate".to_owned(),
                                ));
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    CanonicalError::InvalidString(
                                        "invalid Unicode scalar value".to_owned(),
                                    )
                                })?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(CanonicalError::InvalidJson(format!(
                                "invalid escape \\0x{other:02x}"
                            )));
                        }
                    }
                }
                ctrl => {
                    return Err(CanonicalError::InvalidJson(format!(
                        "unescaped control character 0x{ctrl:02x} in string"
                    )));
                }
            }
        }
        Err(CanonicalError::InvalidJson(
            "unterminated JSON string".to_owned(),
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, CanonicalError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| CanonicalError::InvalidJson("incomplete \\uXXXX escape".to_owned()))?;
        let mut val: u16 = 0;
        for &b in slice {
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => {
                    return Err(CanonicalError::InvalidJson(
                        "invalid hex digit in \\uXXXX escape".to_owned(),
                    ));
                }
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, CanonicalError> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(CanonicalError::InvalidJson(format!(
                        "expected ',' or ']' at offset {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, CanonicalError> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(CanonicalError::InvalidJson(format!(
                    "expected ':' at offset {}",
                    self.pos
                )));
            }
            self.pos += 1;
            let value = self.parse_value(depth + 1)?;
            if map.contains_key(&key) {
                return Err(CanonicalError::DuplicateKey(key));
            }
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(CanonicalError::InvalidJson(format!(
                        "expected ',' or '}}' at offset {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, CanonicalError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(CanonicalError::InvalidJson(format!(
                    "invalid number at offset {start}"
                )));
            }
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CanonicalError::InvalidJson(format!(
                    "expected digit after decimal point at offset {}",
                    self.pos
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CanonicalError::InvalidJson(format!(
                    "expected exponent digit at offset {}",
                    self.pos
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = self
            .src
            .get(start..self.pos)
            .ok_or_else(|| CanonicalError::InvalidJson("invalid number slice".to_owned()))?;
        if is_float {
            let parsed = raw.parse::<f64>().map_err(|_| {
                CanonicalError::InvalidJson(format!("invalid float literal: {raw}"))
            })?;
            Ok(JsonValue::Float(parsed))
        } else {
            let parsed = raw
                .parse::<i64>()
                .map_err(|_| CanonicalError::IntegerOutOfRange(raw.to_owned()))?;
            Ok(JsonValue::Int(parsed))
        }
    }
}
