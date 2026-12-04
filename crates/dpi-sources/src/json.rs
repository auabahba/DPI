//! A small JSON reader for the Varlink replies systemd sends.
//!
//! Varlink is newline-delimited JSON over a unix socket, and the only replies
//! this workspace reads are systemd-resolved's monitor messages. A full JSON
//! library would be the largest dependency in the workspace for that job, so
//! this is deliberately a reader only: no writer, no comments, no extensions.
//!
//! Numbers are decoded as `f64` and offered as `u64` only when they are exactly
//! integral, which is how every counter resolved reports is written.

use std::collections::BTreeMap;
use std::fmt;

/// Deepest nesting accepted. Varlink replies are shallow; the limit only stops
/// a malformed reply from exhausting the stack.
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(fields) => fields.get(key),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Number(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        let value = self.as_f64()?;
        if value.is_finite()
            && value.fract() == 0.0
            && value >= 0.0
            && value <= u64::MAX as f64
        {
            Some(value as u64)
        } else {
            None
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub offset: usize,
    pub message: &'static str,
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} at byte {}",
            self.message, self.offset
        )
    }
}

impl std::error::Error for ParseError {}

/// Parses one complete JSON document.
pub fn parse(text: &str) -> Result<Value, ParseError> {
    let mut parser = Parser {
        bytes: text.as_bytes(),
        offset: 0,
    };
    let value = parser.value(0)?;
    parser.skip_whitespace();
    if parser.offset != parser.bytes.len() {
        return Err(parser.error("trailing characters"));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl Parser<'_> {
    fn error(&self, message: &'static str) -> ParseError {
        ParseError {
            offset: self.offset,
            message,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.offset).copied()
    }

    fn skip_whitespace(&mut self) {
        while let Some(byte) = self.peek() {
            if matches!(byte, b' ' | b'\t' | b'\n' | b'\r') {
                self.offset += 1;
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, byte: u8, message: &'static str) -> Result<(), ParseError> {
        if self.peek() == Some(byte) {
            self.offset += 1;
            Ok(())
        } else {
            Err(self.error(message))
        }
    }

    fn literal(&mut self, literal: &[u8]) -> Result<(), ParseError> {
        if self.bytes[self.offset..].starts_with(literal) {
            self.offset += literal.len();
            Ok(())
        } else {
            Err(self.error("unknown literal"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, ParseError> {
        if depth > MAX_DEPTH {
            return Err(self.error("nesting is too deep"));
        }
        self.skip_whitespace();
        match self.peek() {
            None => Err(self.error("unexpected end of input")),
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b't') => {
                self.literal(b"true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.literal(b"false")?;
                Ok(Value::Bool(false))
            }
            Some(b'n') => {
                self.literal(b"null")?;
                Ok(Value::Null)
            }
            Some(_) => self.number(),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, ParseError> {
        self.expect(b'{', "expected `{`")?;
        let mut fields = BTreeMap::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.offset += 1;
            return Ok(Value::Object(fields));
        }
        loop {
            self.skip_whitespace();
            let key = self.string()?;
            self.skip_whitespace();
            self.expect(b':', "expected `:`")?;
            self.skip_whitespace();
            let value = self.value(depth + 1)?;
            fields.insert(key, value);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.offset += 1,
                Some(b'}') => {
                    self.offset += 1;
                    break;
                }
                _ => return Err(self.error("expected `,` or `}`")),
            }
        }
        Ok(Value::Object(fields))
    }

    fn array(&mut self, depth: usize) -> Result<Value, ParseError> {
        self.expect(b'[', "expected `[`")?;
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.offset += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_whitespace();
            items.push(self.value(depth + 1)?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.offset += 1,
                Some(b']') => {
                    self.offset += 1;
                    break;
                }
                _ => return Err(self.error("expected `,` or `]`")),
            }
        }
        Ok(Value::Array(items))
    }

    fn string(&mut self) -> Result<String, ParseError> {
        self.expect(b'"', "expected a string")?;
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or_else(|| self.error("unterminated string"))?;
            self.offset += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let escape = self.peek().ok_or_else(|| self.error("unterminated escape"))?;
                    self.offset += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let character = self.unicode_escape()?;
                            out.push(character);
                        }
                        _ => return Err(self.error("unknown escape")),
                    }
                }
                other if other < 0x20 => return Err(self.error("control character in string")),
                other => {
                    // The first byte of a multi-byte UTF-8 sequence: copy the
                    // whole sequence rather than pushing bytes one at a time.
                    let start = self.offset - 1;
                    let width = utf8_width(other).ok_or_else(|| self.error("invalid UTF-8"))?;
                    if start + width > self.bytes.len() {
                        return Err(self.error("truncated UTF-8"));
                    }
                    let text = std::str::from_utf8(&self.bytes[start..start + width])
                        .map_err(|_| self.error("invalid UTF-8"))?;
                    out.push_str(text);
                    self.offset = start + width;
                }
            }
        }
    }

    fn unicode_escape(&mut self) -> Result<char, ParseError> {
        let high = self.hex4()?;
        if (0xD800..=0xDBFF).contains(&high) {
            if self.peek() != Some(b'\\') {
                return Err(self.error("unpaired surrogate"));
            }
            self.offset += 1;
            if self.peek() != Some(b'u') {
                return Err(self.error("expected `\\u`"));
            }
            self.offset += 1;
            let low = self.hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(self.error("invalid surrogate pair"));
            }
            let code = 0x1_0000 + ((high - 0xD800) << 10) + (low - 0xDC00);
            return char::from_u32(code).ok_or_else(|| self.error("invalid code point"));
        }
        if (0xDC00..=0xDFFF).contains(&high) {
            return Err(self.error("unpaired surrogate"));
        }
        char::from_u32(high).ok_or_else(|| self.error("invalid code point"))
    }

    fn hex4(&mut self) -> Result<u32, ParseError> {
        if self.offset + 4 > self.bytes.len() {
            return Err(self.error("short `\\u` escape"));
        }
        let mut code = 0u32;
        for _ in 0..4 {
            let digit = match self.bytes[self.offset] {
                byte @ b'0'..=b'9' => u32::from(byte - b'0'),
                byte @ b'a'..=b'f' => u32::from(byte - b'a') + 10,
                byte @ b'A'..=b'F' => u32::from(byte - b'A') + 10,
                _ => return Err(self.error("non-hex digit in `\\u` escape")),
            };
            code = (code << 4) | digit;
            self.offset += 1;
        }
        Ok(code)
    }

    fn number(&mut self) -> Result<Value, ParseError> {
        let start = self.offset;
        if self.peek() == Some(b'-') {
            self.offset += 1;
        }
        let integer = self.offset;
        while matches!(self.peek(), Some(byte) if byte.is_ascii_digit()) {
            self.offset += 1;
        }
        if self.offset == integer {
            return Err(self.error("expected a digit"));
        }
        if self.peek() == Some(b'.') {
            self.offset += 1;
            let fraction = self.offset;
            while matches!(self.peek(), Some(byte) if byte.is_ascii_digit()) {
                self.offset += 1;
            }
            if self.offset == fraction {
                return Err(self.error("expected a fraction digit"));
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.offset += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.offset += 1;
            }
            let exponent = self.offset;
            while matches!(self.peek(), Some(byte) if byte.is_ascii_digit()) {
                self.offset += 1;
            }
            if self.offset == exponent {
                return Err(self.error("expected an exponent digit"));
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.offset])
            .map_err(|_| self.error("invalid number"))?;
        text.parse::<f64>()
            .map(Value::Number)
            .map_err(|_| self.error("invalid number"))
    }
}

fn utf8_width(first: u8) -> Option<usize> {
    match first {
        0x00..=0x7f => Some(1),
        0xc2..=0xdf => Some(2),
        0xe0..=0xef => Some(3),
        0xf0..=0xf4 => Some(4),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_monitor_reply() {
        let text = r#"{"parameters":{"state":"rcode-failure","rcode":2,"question":[{"rr":{"key":{"class":1,"type":1,"name":"example.com"}}}]},"continues":true}"#;
        let value = parse(text).expect("valid monitor message");
        let parameters = value.get("parameters").expect("parameters");
        assert_eq!(
            parameters.get("state").and_then(Value::as_str),
            Some("rcode-failure")
        );
        assert_eq!(parameters.get("rcode").and_then(Value::as_u64), Some(2));
        assert!(value.get("continues").and_then(Value::as_bool).unwrap());
        assert_eq!(
            parameters
                .get("question")
                .and_then(Value::as_array)
                .map(<[Value]>::len),
            Some(1)
        );
    }

    #[test]
    fn reads_a_statistics_reply() {
        let text = r#"{"parameters":{"transactions":{"currentTransactions":1,"totalTransactions":620,"totalFailedResponses":3},"cache":{"size":7},"dnssec":{"secure":9}}}"#;
        let value = parse(text).expect("valid statistics reply");
        let transactions = value
            .get("parameters")
            .and_then(|parameters| parameters.get("transactions"))
            .expect("transactions");
        assert_eq!(
            transactions.get("totalTransactions").and_then(Value::as_u64),
            Some(620)
        );
        assert_eq!(
            transactions.get("totalFailedResponses").and_then(Value::as_u64),
            Some(3)
        );
    }

    #[test]
    fn decodes_string_escapes_and_unicode() {
        let value = parse(r#""a\\b\"c\/d\u00e9\ud83d\ude00""#).expect("escaped string");
        assert_eq!(value.as_str(), Some("a\\b\"c/dé😀"));
    }

    #[test]
    fn numbers_are_exact_or_not_integers() {
        assert_eq!(parse("42").expect("number").as_u64(), Some(42));
        assert_eq!(parse("-1").expect("number").as_u64(), None);
        assert_eq!(parse("1.5").expect("number").as_u64(), None);
        assert_eq!(parse("1e3").expect("number").as_u64(), Some(1000));
        assert_eq!(parse("0").expect("number").as_u64(), Some(0));
    }

    #[test]
    fn rejects_malformed_documents() {
        for bad in [
            "",
            "{",
            "{\"a\":}",
            "{\"a\" 1}",
            "\"unterminated",
            "truthy",
            "[1,2",
            "{\"a\":1} trailing",
            "[[]",
            "\"\\ud83d\"",
        ] {
            assert!(parse(bad).is_err(), "expected {bad:?} to be rejected");
        }
    }

    #[test]
    fn rejects_excessive_nesting() {
        let deep = "[".repeat(MAX_DEPTH + 2) + &"]".repeat(MAX_DEPTH + 2);
        assert!(parse(&deep).is_err());
    }
}
