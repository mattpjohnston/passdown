#![forbid(unsafe_code)]

use std::fmt;
use std::io::Read;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::Serialize;
use serde_json::{Map, Number, Value};

/// Default maximum accepted hook payload size on stdin (1 MiB).
pub const DEFAULT_MAX_HOOK_BYTES: usize = 1_048_576;

const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Errors returned while reading or validating an untrusted hook payload.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HookInputError {
    #[error("failed to read hook payload: {0}")]
    Io(String),

    #[error("hook payload exceeds maximum size of {max_bytes} bytes")]
    PayloadTooLarge { max_bytes: usize },

    #[error("hook payload is not valid UTF-8")]
    InvalidUtf8,

    #[error("hook payload is not valid JSON: {0}")]
    InvalidJson(String),

    #[error("hook payload contains duplicate JSON key {0:?}")]
    DuplicateKey(String),

    #[error("hook payload root must be a JSON object")]
    NotAnObject,
}

/// Normalized summary extracted from a validated hook payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HookEnvelope {
    pub event_name: Option<String>,
    pub cwd: Option<String>,
    pub tool_name: Option<String>,
    pub top_level_keys: usize,
}

/// Read at most `max_bytes` from `reader`, failing if more bytes are available.
///
/// # Errors
///
/// Returns [`HookInputError::PayloadTooLarge`] when input exceeds `max_bytes`,
/// or [`HookInputError::Io`] on underlying reader failure.
pub fn read_bounded<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>, HookInputError> {
    let limit = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    reader
        .take(limit_u64)
        .read_to_end(&mut buf)
        .map_err(|err| HookInputError::Io(err.to_string()))?;
    if buf.len() > max_bytes {
        return Err(HookInputError::PayloadTooLarge { max_bytes });
    }
    Ok(buf)
}

/// Validate a raw hook payload and return its top-level JSON object map.
///
/// Strips an optional leading UTF-8 BOM, rejects invalid UTF-8 and payloads
/// larger than `max_bytes`, rejects trailing data after the root JSON object,
/// and rejects duplicate keys at every nesting depth in a single parse pass.
///
/// # Errors
///
/// Returns a [`HookInputError`] describing the first boundary violation.
pub fn parse_hook_json(raw: &[u8], max_bytes: usize) -> Result<Map<String, Value>, HookInputError> {
    if raw.len() > max_bytes {
        return Err(HookInputError::PayloadTooLarge { max_bytes });
    }

    let without_bom = raw.strip_prefix(&UTF8_BOM).unwrap_or(raw);
    let text = std::str::from_utf8(without_bom).map_err(|_| HookInputError::InvalidUtf8)?;

    let mut deserializer = serde_json::Deserializer::from_str(text);
    let strict_value = StrictValueSeed
        .deserialize(&mut deserializer)
        .map_err(|err| map_serde_error(&err))?;
    deserializer
        .end()
        .map_err(|err| HookInputError::InvalidJson(err.to_string()))?;

    let Value::Object(entries) = strict_value else {
        return Err(HookInputError::NotAnObject);
    };

    Ok(entries)
}

/// Validate a raw hook payload and extract its normalized envelope.
///
/// Strips an optional leading UTF-8 BOM, rejects invalid UTF-8 and payloads
/// larger than `max_bytes`, and rejects duplicate keys anywhere in the JSON
/// document so callers cannot be tricked by key-overwrite smuggling (for example
/// duplicate `"cwd"` entries).
///
/// # Errors
///
/// Returns a [`HookInputError`] describing the first boundary violation.
pub fn parse_hook_payload(raw: &[u8], max_bytes: usize) -> Result<HookEnvelope, HookInputError> {
    let entries = parse_hook_json(raw, max_bytes)?;

    let event_name = entries
        .get("hook_event_name")
        .and_then(Value::as_str)
        .or_else(|| entries.get("hookEventName").and_then(Value::as_str))
        .map(str::to_owned);
    let cwd = entries
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let tool_name = entries
        .get("tool_name")
        .and_then(Value::as_str)
        .or_else(|| {
            entries
                .get("toolCall")
                .and_then(Value::as_object)
                .and_then(|call| call.get("name"))
                .and_then(Value::as_str)
        })
        .map(str::to_owned);

    Ok(HookEnvelope {
        event_name,
        cwd,
        tool_name,
        top_level_keys: entries.len(),
    })
}

fn map_serde_error(err: &serde_json::Error) -> HookInputError {
    let msg = err.to_string();
    if let Some(key) = msg.strip_prefix(DUPLICATE_KEY_SENTINEL) {
        let trimmed = key.rsplit_once(" at line ").map_or(key, |(k, _)| k);
        return HookInputError::DuplicateKey(trimmed.to_owned());
    }
    HookInputError::InvalidJson(msg)
}

const DUPLICATE_KEY_SENTINEL: &str = "passdown-duplicate-key:";

struct StrictValueSeed;

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictValueVisitor)
    }
}

struct StrictValueVisitor;

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictValueSeed)? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut obj = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if obj.contains_key(&key) {
                return Err(de::Error::custom(format!("{DUPLICATE_KEY_SENTINEL}{key}")));
            }
            let value = map.next_value_seed(StrictValueSeed)?;
            obj.insert(key, value);
        }
        Ok(Value::Object(obj))
    }
}
