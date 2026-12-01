//! Decoding transaction logs against event ABIs.
//!
//! An [`EventRegistry`] is built from the event entries of one or more contract ABIs and
//! keyed by topic hash, so a log can be matched and its indexed and non-indexed
//! arguments decoded back into typed values. Contracts share topics, so the registry
//! keeps every declaration and decodes a log with the one its emitter made.
//!
//! Log payloads come from the chain and are not trusted. Offsets and lengths read out of
//! event data are validated and their arithmetic is checked: an unchecked offset wraps in
//! release builds and turns into a reversed slice range, and an unchecked length turns
//! into an unbounded allocation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soldb_core::{SoldbError, SoldbResult};

use crate::abi::keccak256;
use crate::storage_layout::word_to_decimal;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventParam {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(default)]
    pub indexed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<EventParam>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventAbi {
    pub name: String,
    #[serde(default)]
    pub inputs: Vec<EventParam>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedEventArg {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedEvent {
    pub event: String,
    pub signature: String,
    pub contract_name: Option<String>,
    pub args: Vec<DecodedEventArg>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRegistryEntry {
    /// The contract whose ABI declares the event.
    pub contract_name: Option<String>,
    pub topic: String,
    pub signature: String,
    pub event: EventAbi,
}

/// What is known about the code that emitted a log.
///
/// A topic hash covers an event's name and parameter types, not the contract declaring
/// it, the parameter names, or which parameters are indexed. Every ERC-20 token declares
/// the same `Transfer`, so the topic alone never says which contract a log belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventEmitter<'a> {
    /// Nothing says whose code emitted the log.
    Unknown,
    /// The address the emitting code is loaded for.
    Address(&'a str),
    /// The loaded contract whose code emitted the log, and the address it was loaded
    /// for when it has one.
    Contract {
        name: &'a str,
        address: Option<&'a str>,
    },
}

/// Every declaration of every loaded ABI, by topic hash, in the order loaded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventRegistry {
    entries: BTreeMap<String, Vec<Declaration>>,
}

/// One contract's declaration of an event.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Declaration {
    /// The address the contract was loaded for, lowercase, when the user gave one.
    address: Option<String>,
    entry: EventRegistryEntry,
}

impl EventRegistry {
    /// Adds a declaration that no address is known for.
    pub fn insert(&mut self, contract_name: Option<String>, event: EventAbi) -> SoldbResult<()> {
        self.insert_at(None, contract_name, event)
    }

    /// Adds the declaration of `event` by the contract loaded for `address`. Declarations
    /// of the same topic by other contracts are kept beside it.
    pub fn insert_at(
        &mut self,
        address: Option<&str>,
        contract_name: Option<String>,
        event: EventAbi,
    ) -> SoldbResult<()> {
        let signature = event_signature(&event);
        let topic = event_topic(&event);
        let declaration = Declaration {
            address: address.map(str::to_ascii_lowercase),
            entry: EventRegistryEntry {
                contract_name,
                topic: topic.clone(),
                signature,
                event,
            },
        };
        let declarations = self.entries.entry(topic).or_default();
        if !declarations.contains(&declaration) {
            declarations.push(declaration);
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Decodes a log whose emitter is unknown: [`EventRegistry::decode_log_from`] with
    /// [`EventEmitter::Unknown`]. The topic does not say which contract a log belongs to,
    /// so the result names none; a caller that knows the emitter says so there.
    pub fn decode_log(&self, topics: &[String], data: &str) -> Option<DecodedEvent> {
        self.decode_log_from(EventEmitter::Unknown, topics, data)
    }

    /// Decodes a log with the declaration of the contract that emitted it, and names
    /// that contract.
    ///
    /// When the emitter is unknown, is not loaded, or does not declare the event, the
    /// log is decoded with the first declaration of another loaded ABI that fits it,
    /// and carries no contract name: the topic fixes the event's name and types, but
    /// the declaration is borrowed, and so are its parameter names.
    pub fn decode_log_from(
        &self,
        emitter: EventEmitter<'_>,
        topics: &[String],
        data: &str,
    ) -> Option<DecodedEvent> {
        let topic = topics.first()?.to_ascii_lowercase();
        let declarations = self.entries.get(&topic)?;
        let own = declarations
            .iter()
            .filter(|declaration| declaration.made_by(emitter))
            .collect::<Vec<_>>();
        // Two contracts loaded for one address, as programs told apart by code hash are,
        // leave the emitter undecided unless the caller named it.
        let decided = own
            .windows(2)
            .all(|pair| pair[0].entry.contract_name == pair[1].entry.contract_name);
        if decided {
            let decoded = own
                .iter()
                .find_map(|declaration| decode_event(&declaration.entry, topics, data).ok());
            if decoded.is_some() {
                return decoded;
            }
        }
        declarations
            .iter()
            .find_map(|declaration| decode_event(&declaration.entry, topics, data).ok())
            .map(|decoded| DecodedEvent {
                contract_name: None,
                ..decoded
            })
    }
}

impl Declaration {
    /// Whether this is the emitter's own declaration.
    fn made_by(&self, emitter: EventEmitter<'_>) -> bool {
        match emitter {
            EventEmitter::Unknown => false,
            EventEmitter::Address(address) => self
                .address
                .as_deref()
                .is_some_and(|own| same_address(own, address)),
            EventEmitter::Contract { name, address } => {
                self.entry.contract_name.as_deref() == Some(name)
                    && match (self.address.as_deref(), address) {
                        (Some(own), Some(address)) => same_address(own, address),
                        _ => true,
                    }
            }
        }
    }
}

/// Addresses are user input on one side and a node's on the other: compare them without
/// their prefix and whatever their case.
fn same_address(left: &str, right: &str) -> bool {
    let (left, right) = (digits(left), digits(right));
    !left.is_empty() && left.eq_ignore_ascii_case(right)
}

fn digits(address: &str) -> &str {
    address
        .strip_prefix("0x")
        .or_else(|| address.strip_prefix("0X"))
        .unwrap_or(address)
}

pub fn parse_event_abis(input: &str) -> SoldbResult<Vec<EventAbi>> {
    event_abis(&parse_abi_json(input)?)
}

/// The event entries of an ABI already parsed as JSON.
pub fn event_abis(abi: &Value) -> SoldbResult<Vec<EventAbi>> {
    let mut events = Vec::new();
    for item in abi_items(abi)? {
        if item.get("type").and_then(Value::as_str) != Some("event") {
            continue;
        }
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let inputs = item
            .get("inputs")
            .and_then(Value::as_array)
            .map(|inputs| {
                inputs
                    .iter()
                    .filter_map(parse_event_param)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        events.push(EventAbi {
            name: name.to_owned(),
            inputs,
        });
    }

    Ok(events)
}

pub(crate) fn parse_abi_json(input: &str) -> SoldbResult<Value> {
    serde_json::from_str::<Value>(input)
        .map_err(|error| SoldbError::Message(format!("Invalid ABI JSON: {error}")))
}

/// The entries of an ABI: an array, or an object with an `abi` array as build artifacts have.
pub(crate) fn abi_items(value: &Value) -> SoldbResult<&[Value]> {
    value
        .as_array()
        .or_else(|| value.get("abi").and_then(Value::as_array))
        .map(Vec::as_slice)
        .ok_or_else(|| {
            SoldbError::Message("ABI JSON must be an array or contain an 'abi' array".to_owned())
        })
}

/// The entries of an ABI as one JSON array, whichever of the two shapes it came in.
pub(crate) fn abi_entries(value: &Value) -> SoldbResult<Value> {
    abi_items(value).map(|items| Value::Array(items.to_vec()))
}

pub fn event_signature(event: &EventAbi) -> String {
    let input_types = event
        .inputs
        .iter()
        .map(canonical_event_type)
        .collect::<Vec<_>>()
        .join(",");
    format!("{}({input_types})", event.name)
}

pub fn event_topic(event: &EventAbi) -> String {
    let signature = event_signature(event);
    format!("0x{}", bytes_to_hex(&keccak256(signature.as_bytes())))
}

pub(crate) fn parse_event_param(value: &Value) -> Option<EventParam> {
    let components = value
        .get("components")
        .and_then(Value::as_array)
        .map(|components| {
            components
                .iter()
                .filter_map(parse_event_param)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    Some(EventParam {
        name: value
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        ty: value.get("type")?.as_str()?.to_owned(),
        indexed: value
            .get("indexed")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        components,
    })
}

fn decode_event(
    entry: &EventRegistryEntry,
    topics: &[String],
    data: &str,
) -> SoldbResult<DecodedEvent> {
    let data_bytes = parse_hex_data(data)?;
    let mut next_topic = 1;
    let mut next_data_offset = 0;
    let mut args = Vec::with_capacity(entry.event.inputs.len());

    for input in &entry.event.inputs {
        let value = if input.indexed {
            let topic = topics.get(next_topic).ok_or_else(|| {
                SoldbError::Message(format!("Missing indexed topic for {}", input.name))
            })?;
            next_topic += 1;
            decode_indexed_topic(input, topic)?
        } else {
            let head_words = event_param_head_words(input)?;
            let value = decode_param_at(input, &data_bytes, next_data_offset, 0)?;
            next_data_offset += head_words * 32;
            value
        };
        args.push(DecodedEventArg {
            name: input.name.clone(),
            ty: canonical_event_type(input),
            value,
        });
    }
    // The topic hash does not cover which parameters are indexed. A log with more topics
    // than the declaration has indexed parameters was emitted under another declaration.
    if next_topic != topics.len() {
        return Err(SoldbError::Message(format!(
            "Event {} declares {} indexed parameters, but the log has {} topics after the first",
            entry.event.name,
            next_topic - 1,
            topics.len().saturating_sub(1)
        )));
    }

    Ok(DecodedEvent {
        event: entry.event.name.clone(),
        signature: entry.signature.clone(),
        contract_name: entry.contract_name.clone(),
        args,
    })
}

pub(crate) fn canonical_event_type(input: &EventParam) -> String {
    if let Some(suffix) = input.ty.strip_prefix("tuple") {
        let components = input
            .components
            .iter()
            .map(canonical_event_type)
            .collect::<Vec<_>>()
            .join(",");
        return format!("({components}){suffix}");
    }
    input.ty.clone()
}

fn decode_indexed_topic(input: &EventParam, topic: &str) -> SoldbResult<Value> {
    if indexed_param_is_hashed(input) {
        let topic = normalize_word(topic)?;
        return Ok(json!(format!("0x{topic}")));
    }
    decode_static_word(&input.ty, topic)
}

fn indexed_param_is_hashed(input: &EventParam) -> bool {
    input.ty == "string"
        || input.ty == "bytes"
        || parse_array_type(&input.ty).is_some()
        || is_tuple_param(input)
}

pub(crate) fn decode_param_at(
    input: &EventParam,
    data: &[u8],
    head_offset: usize,
    base_offset: usize,
) -> SoldbResult<Value> {
    if event_param_is_dynamic(input)? {
        let relative_offset = read_usize_word(data, head_offset, &input.name)?;
        let offset = checked_offset(base_offset, relative_offset, &input.name)?;
        return decode_dynamic_param(input, data, offset);
    }
    decode_static_param(input, data, head_offset)
}

fn decode_dynamic_param(input: &EventParam, data: &[u8], offset: usize) -> SoldbResult<Value> {
    if input.ty == "string" {
        let bytes = read_dynamic_bytes(data, offset, &input.name)?;
        let value = String::from_utf8(bytes).map_err(|error| {
            SoldbError::Message(format!(
                "Invalid UTF-8 event string {}: {error}",
                input.name
            ))
        })?;
        return Ok(json!(value));
    }
    if input.ty == "bytes" {
        let bytes = read_dynamic_bytes(data, offset, &input.name)?;
        return Ok(json!(format!("0x{}", bytes_to_hex(&bytes))));
    }

    if let Some((base_type, fixed_len)) = parse_array_type(&input.ty) {
        let base = array_element_param(input, base_type);
        let (len, heads_offset, offsets_base) = if let Some(len) = fixed_len {
            (len, offset, offset)
        } else {
            let len = read_usize_word(data, offset, &input.name)?;
            let heads_offset = checked_offset(offset, 32, &input.name)?;
            (len, heads_offset, heads_offset)
        };
        return decode_array_items(&base, len, data, heads_offset, offsets_base);
    }

    if is_tuple_param(input) {
        return decode_tuple_components(&input.components, data, offset);
    }

    Err(SoldbError::Message(format!(
        "Dynamic event ABI type '{}' is not supported",
        input.ty
    )))
}

fn decode_static_param(input: &EventParam, data: &[u8], offset: usize) -> SoldbResult<Value> {
    if let Some((base_type, Some(len))) = parse_array_type(&input.ty) {
        let base = array_element_param(input, base_type);
        return decode_array_items(&base, len, data, offset, offset);
    }

    if is_tuple_param(input) {
        return decode_tuple_components(&input.components, data, offset);
    }

    let word = read_word_hex(data, offset)?;
    decode_static_word(&input.ty, &word)
}

fn decode_tuple_components(
    components: &[EventParam],
    data: &[u8],
    tuple_offset: usize,
) -> SoldbResult<Value> {
    let mut offset = tuple_offset;
    let mut values = Vec::with_capacity(components.len());
    for component in components {
        let head_words = event_param_head_words(component)?;
        values.push(decode_param_at(component, data, offset, tuple_offset)?);
        offset = advance_offset(offset, head_words, &component.name)?;
    }
    Ok(Value::Array(values))
}

fn decode_array_items(
    base: &EventParam,
    len: usize,
    data: &[u8],
    heads_offset: usize,
    offsets_base: usize,
) -> SoldbResult<Value> {
    let base_head_words = event_param_head_words(base)?;
    // `len` is read from the event payload for dynamic arrays, so it is untrusted. Every
    // element occupies at least its head words inside `data`; reject a length that cannot
    // possibly fit before reserving anything, otherwise a hostile log reserves gigabytes.
    let element_head = base_head_words
        .checked_mul(32)
        .filter(|size| *size > 0)
        .ok_or_else(|| {
            SoldbError::Message(format!(
                "Event array element '{}' has no decodable width",
                base.ty
            ))
        })?;
    let available = data.len().saturating_sub(heads_offset);
    if element_head
        .checked_mul(len)
        .is_none_or(|required| required > available)
    {
        return Err(SoldbError::Message(format!(
            "Event array length {len} exceeds the {available} bytes of remaining event data"
        )));
    }

    let mut offset = heads_offset;
    let mut values = Vec::with_capacity(len);
    for _ in 0..len {
        values.push(decode_param_at(base, data, offset, offsets_base)?);
        offset = advance_offset(offset, base_head_words, &base.name)?;
    }
    Ok(Value::Array(values))
}

pub(crate) fn event_param_head_words(input: &EventParam) -> SoldbResult<usize> {
    if event_param_is_dynamic(input)? {
        return Ok(1);
    }

    if let Some((base_type, Some(len))) = parse_array_type(&input.ty) {
        let base = array_element_param(input, base_type);
        return Ok(event_param_head_words(&base)? * len);
    }

    if is_tuple_param(input) {
        return input.components.iter().try_fold(0, |total, component| {
            Ok(total + event_param_head_words(component)?)
        });
    }

    Ok(1)
}

fn event_param_is_dynamic(input: &EventParam) -> SoldbResult<bool> {
    if input.ty == "string" || input.ty == "bytes" {
        return Ok(true);
    }

    if let Some((base_type, fixed_len)) = parse_array_type(&input.ty) {
        if fixed_len.is_none() {
            return Ok(true);
        }
        let base = array_element_param(input, base_type);
        return event_param_is_dynamic(&base);
    }

    if is_tuple_param(input) {
        return input
            .components
            .iter()
            .try_fold(false, |dynamic, component| {
                Ok(dynamic || event_param_is_dynamic(component)?)
            });
    }

    Ok(false)
}

fn array_element_param(input: &EventParam, base_type: &str) -> EventParam {
    EventParam {
        name: input.name.clone(),
        ty: base_type.to_owned(),
        indexed: false,
        components: input.components.clone(),
    }
}

fn parse_array_type(arg_type: &str) -> Option<(&str, Option<usize>)> {
    if !arg_type.ends_with(']') {
        return None;
    }
    let open = arg_type.rfind('[')?;
    let base_type = arg_type[..open].trim();
    if base_type.is_empty() {
        return None;
    }

    let length = &arg_type[open + 1..arg_type.len() - 1];
    if length.is_empty() {
        return Some((base_type, None));
    }
    Some((base_type, Some(length.parse::<usize>().ok()?)))
}

fn is_tuple_param(input: &EventParam) -> bool {
    input.ty == "tuple" || input.ty.starts_with("tuple[")
}

fn read_dynamic_bytes(data: &[u8], offset: usize, label: &str) -> SoldbResult<Vec<u8>> {
    let len = read_usize_word(data, offset, label)?;
    // Both `offset` and `len` come from the payload; adding them unchecked wraps in release
    // and produces a reversed range that panics on slicing.
    let start = checked_offset(offset, 32, label)?;
    let end = checked_offset(start, len, label)?;
    data.get(start..end).map(<[u8]>::to_vec).ok_or_else(|| {
        SoldbError::Message(format!(
            "Event dynamic bytes for {label} exceed data length"
        ))
    })
}

/// Adds an untrusted ABI delta to an offset, reporting an error instead of overflowing.
fn checked_offset(base: usize, delta: usize, label: &str) -> SoldbResult<usize> {
    base.checked_add(delta).ok_or_else(|| {
        SoldbError::Message(format!(
            "Event offset for {label} overflows the address space"
        ))
    })
}

/// Advances a head cursor by `words` ABI words, reporting an error instead of overflowing.
fn advance_offset(offset: usize, words: usize, label: &str) -> SoldbResult<usize> {
    let advance = words.checked_mul(32).ok_or_else(|| {
        SoldbError::Message(format!(
            "Event head width for {label} overflows the address space"
        ))
    })?;
    checked_offset(offset, advance, label)
}

fn read_usize_word(data: &[u8], offset: usize, label: &str) -> SoldbResult<usize> {
    let word = read_word(data, offset)?;
    if word[..24].iter().any(|byte| *byte != 0) {
        return Err(SoldbError::Message(format!(
            "Event offset or length for {label} does not fit usize"
        )));
    }
    let low = u64::from_be_bytes(word[24..32].try_into().expect("8-byte slice"));
    usize::try_from(low).map_err(|error| {
        SoldbError::Message(format!(
            "Event offset or length for {label} does not fit usize: {error}"
        ))
    })
}

fn read_word_hex(data: &[u8], offset: usize) -> SoldbResult<String> {
    Ok(bytes_to_hex(read_word(data, offset)?))
}

fn read_word(data: &[u8], offset: usize) -> SoldbResult<&[u8]> {
    let end = checked_offset(offset, 32, "ABI word")?;
    data.get(offset..end)
        .ok_or_else(|| SoldbError::Message("Event data is missing an ABI word".to_owned()))
}

pub(crate) fn parse_hex_data(data: &str) -> SoldbResult<Vec<u8>> {
    let data = data.trim_start_matches("0x");
    if data.is_empty() {
        return Ok(Vec::new());
    }
    if !data.len().is_multiple_of(2) || !data.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(SoldbError::Message("Event data is not hex".to_owned()));
    }

    data.as_bytes()
        .chunks(2)
        .map(|chunk| {
            let pair = std::str::from_utf8(chunk)
                .map_err(|error| SoldbError::Message(format!("Invalid event data: {error}")))?;
            u8::from_str_radix(pair, 16)
                .map_err(|error| SoldbError::Message(format!("Invalid event data: {error}")))
        })
        .collect()
}

fn decode_static_word(arg_type: &str, word: &str) -> SoldbResult<Value> {
    let word = normalize_word(word)?;
    if arg_type == "address" {
        return Ok(json!(format!("0x{}", &word[24..64])));
    }
    if arg_type == "bool" {
        return Ok(json!(u128::from_str_radix(&word, 16).unwrap_or(0) != 0));
    }
    if arg_type.starts_with("uint") {
        let Ok(value) = u128::from_str_radix(&word, 16) else {
            // Wider than 128 bits, such as `type(uint256).max`.
            let bytes = parse_hex_data(&word)?;
            return Ok(json!(word_to_decimal(&bytes)));
        };
        if let Ok(value) = u64::try_from(value) {
            return Ok(json!(value));
        }
        return Ok(json!(value.to_string()));
    }
    if arg_type == "bytes32" {
        return Ok(json!(format!("0x{word}")));
    }

    Ok(json!(format!("0x{word}")))
}

fn normalize_word(word: &str) -> SoldbResult<String> {
    let word = word.trim_start_matches("0x");
    if word.len() > 64 || !word.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(SoldbError::Message(format!(
            "Invalid ABI event word: {word}"
        )));
    }
    Ok(format!("{word:0>64}").to_ascii_lowercase())
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::{event_signature, event_topic, parse_event_abis, EventEmitter, EventRegistry};
    use serde_json::json;

    const BALANCE_UPDATED_ABI: &str = r#"[
        {
            "type": "event",
            "name": "BalanceUpdated",
            "inputs": [
                {"name": "user", "type": "address", "indexed": true},
                {"name": "newBalance", "type": "uint256", "indexed": false}
            ]
        },
        {"type": "function", "name": "ignored", "inputs": []}
    ]"#;

    const COMPLEX_EVENT_ABI: &str = r#"[
        {
            "type": "event",
            "name": "Complex",
            "inputs": [
                {"name": "sender", "type": "address", "indexed": true},
                {"name": "message", "type": "string", "indexed": false},
                {"name": "payload", "type": "bytes", "indexed": false},
                {"name": "values", "type": "uint256[]", "indexed": false},
                {"name": "labels", "type": "string[2]", "indexed": false},
                {
                    "name": "item",
                    "type": "tuple",
                    "indexed": false,
                    "components": [
                        {"name": "count", "type": "uint256"},
                        {"name": "note", "type": "string"}
                    ]
                },
                {
                    "name": "nested",
                    "type": "tuple",
                    "indexed": false,
                    "components": [
                        {"name": "count", "type": "uint256"},
                        {
                            "name": "inner",
                            "type": "tuple",
                            "components": [
                                {"name": "target", "type": "address"},
                                {"name": "label", "type": "string"}
                            ]
                        }
                    ]
                },
                {"name": "tag", "type": "string", "indexed": true}
            ]
        }
    ]"#;

    const BLOB_ABI: &str = r#"[
        {
            "type": "event",
            "name": "Blob",
            "inputs": [{"name": "payload", "type": "bytes", "indexed": false}]
        }
    ]"#;

    const NUMBERS_ABI: &str = r#"[
        {
            "type": "event",
            "name": "Numbers",
            "inputs": [{"name": "values", "type": "uint256[]", "indexed": false}]
        }
    ]"#;

    fn registry_for(abi: &str) -> (EventRegistry, String) {
        let events = parse_event_abis(abi).expect("parse abi");
        let topic = event_topic(&events[0]);
        let mut registry = EventRegistry::default();
        registry
            .insert(None, events[0].clone())
            .expect("insert event");
        (registry, topic)
    }

    #[test]
    fn rejects_dynamic_length_that_overflows_the_offset() {
        let (registry, topic) = registry_for(BLOB_ABI);
        // The head word points at offset 32, where the length word is `u64::MAX`. Adding
        // that to the data start used to overflow: a panic in debug, and in release a
        // wrapped end offset that produced a reversed slice range.
        let data = format!("0x{:064x}{}{}", 32u64, "0".repeat(48), "f".repeat(16));

        assert!(registry.decode_log(&[topic], &data).is_none());
    }

    #[test]
    fn rejects_array_length_larger_than_the_event_data() {
        let (registry, topic) = registry_for(NUMBERS_ABI);
        // A one-element payload that claims to hold 2^40 elements. Reserving that many
        // `Value`s up front is an immediate multi-terabyte allocation.
        let data = format!("0x{:064x}{:064x}", 32u64, 1u64 << 40);

        assert!(registry.decode_log(&[topic], &data).is_none());
    }

    #[test]
    fn decodes_a_well_formed_dynamic_array() {
        let (registry, topic) = registry_for(NUMBERS_ABI);
        let data = format!("0x{:064x}{:064x}{:064x}{:064x}", 32u64, 2u64, 7u64, 8u64);

        let decoded = registry
            .decode_log(&[topic], &data)
            .expect("decode dynamic array");

        assert_eq!(decoded.args[0].value, json!([7, 8]));
    }

    #[test]
    fn parses_event_abis_from_array() {
        let events = parse_event_abis(BALANCE_UPDATED_ABI).expect("parse abi");

        assert_eq!(events.len(), 1);
        assert_eq!(
            event_signature(&events[0]),
            "BalanceUpdated(address,uint256)"
        );
        assert_eq!(event_topic(&events[0]).len(), 66);
    }

    #[test]
    fn decodes_static_event_arguments() {
        let event = parse_event_abis(BALANCE_UPDATED_ABI)
            .expect("parse abi")
            .remove(0);
        let topic = event_topic(&event);
        let mut registry = EventRegistry::default();
        registry
            .insert(Some("TestContract".to_owned()), event)
            .expect("insert event");

        let user = format!(
            "0x{}f39fd6e51aad88f6f4ce6ab8827279cfffb92266",
            "0".repeat(24)
        );
        let data = format!("0x{:064x}", 99);
        let emitter = EventEmitter::Contract {
            name: "TestContract",
            address: None,
        };
        let decoded = registry
            .decode_log_from(emitter, &[topic, user], &data)
            .expect("decode event");

        assert_eq!(decoded.contract_name.as_deref(), Some("TestContract"));
        assert_eq!(decoded.signature, "BalanceUpdated(address,uint256)");
        assert_eq!(
            decoded.args[0].value,
            "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        );
        assert_eq!(decoded.args[1].value, 99);
    }

    #[test]
    fn decodes_dynamic_arrays_and_tuple_event_arguments() {
        let event = parse_event_abis(COMPLEX_EVENT_ABI)
            .expect("parse abi")
            .remove(0);
        assert_eq!(
            event_signature(&event),
            "Complex(address,string,bytes,uint256[],string[2],(uint256,string),(uint256,(address,string)),string)"
        );

        let topic = event_topic(&event);
        let mut registry = EventRegistry::default();
        registry.insert(None, event).expect("insert event");

        let sender = format!(
            "0x{}f39fd6e51aad88f6f4ce6ab8827279cfffb92266",
            "0".repeat(24)
        );
        let indexed_tag_hash = format!("0x{}", "aa".repeat(32));
        let data = concat!(
            "0x",
            "00000000000000000000000000000000000000000000000000000000000000c0",
            "0000000000000000000000000000000000000000000000000000000000000100",
            "0000000000000000000000000000000000000000000000000000000000000140",
            "00000000000000000000000000000000000000000000000000000000000001a0",
            "0000000000000000000000000000000000000000000000000000000000000260",
            "00000000000000000000000000000000000000000000000000000000000002e0",
            "0000000000000000000000000000000000000000000000000000000000000005",
            "68656c6c6f000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0102000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0000000000000000000000000000000000000000000000000000000000000007",
            "0000000000000000000000000000000000000000000000000000000000000008",
            "0000000000000000000000000000000000000000000000000000000000000040",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "6100000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "6262000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000005",
            "0000000000000000000000000000000000000000000000000000000000000040",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "6869000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000009",
            "0000000000000000000000000000000000000000000000000000000000000040",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0000000000000000000000000000000000000000000000000000000000000040",
            "0000000000000000000000000000000000000000000000000000000000000006",
            "6e65737465640000000000000000000000000000000000000000000000000000"
        );

        let decoded = registry
            .decode_log(&[topic, sender, indexed_tag_hash.clone()], data)
            .expect("decode dynamic event");

        assert_eq!(
            decoded.args[0].value,
            "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        );
        assert_eq!(decoded.args[1].value, "hello");
        assert_eq!(decoded.args[2].value, "0x0102");
        assert_eq!(decoded.args[3].value, json!([7, 8]));
        assert_eq!(decoded.args[4].value, json!(["a", "bb"]));
        assert_eq!(decoded.args[5].value, json!([5, "hi"]));
        assert_eq!(
            decoded.args[6].value,
            json!([9, ["0x0000000000000000000000000000000000000002", "nested"]])
        );
        assert_eq!(decoded.args[7].value, indexed_tag_hash);
    }

    #[test]
    fn parses_event_abis_from_compiler_json_object() {
        let wrapped = format!(r#"{{"abi": {BALANCE_UPDATED_ABI}}}"#);
        let events = parse_event_abis(&wrapped).expect("parse wrapped abi");

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].inputs[0].name, "user");
    }

    const DAI: &str = "0x6b175474e89094c44da98b954eedeac495271d0f";
    const DEBT: &str = "0x00000000000000000000000000000000000000d1";
    const OTHER: &str = "0x00000000000000000000000000000000000000ee";

    fn transfer_abi(from: &str, to: &str, value: &str, value_indexed: bool) -> String {
        json!([{
            "type": "event",
            "name": "Transfer",
            "inputs": [
                {"name": from, "type": "address", "indexed": true},
                {"name": to, "type": "address", "indexed": true},
                {"name": value, "type": "uint256", "indexed": value_indexed}
            ]
        }])
        .to_string()
    }

    /// `Dai` and `DebtToken` declare one `Transfer` topic under different parameter
    /// names, `DebtToken` loaded last.
    fn two_tokens() -> (EventRegistry, Vec<String>, String) {
        let mut registry = EventRegistry::default();
        let mut topic = String::new();
        for (address, name, abi) in [
            (DAI, "Dai", transfer_abi("src", "dst", "wad", false)),
            (
                DEBT,
                "DebtToken",
                transfer_abi("from", "to", "value", false),
            ),
        ] {
            let event = parse_event_abis(&abi).expect("parse abi").remove(0);
            topic = event_topic(&event);
            registry
                .insert_at(Some(address), Some(name.to_owned()), event)
                .expect("insert event");
        }
        let topics = vec![topic, format!("0x{:064x}", 1), format!("0x{:064x}", 2)];
        (registry, topics, format!("0x{:064x}", 30))
    }

    fn arg_names(decoded: &super::DecodedEvent) -> Vec<&str> {
        decoded.args.iter().map(|arg| arg.name.as_str()).collect()
    }

    #[test]
    fn a_shared_event_is_decoded_with_its_emitters_declaration() {
        let (registry, topics, data) = two_tokens();

        // Each contract's log carries its own name and its own parameter names, whichever
        // was loaded last, and however the address is spelled.
        let dai = registry
            .decode_log_from(EventEmitter::Address(&DAI.to_uppercase()), &topics, &data)
            .expect("decode Dai log");
        assert_eq!(dai.contract_name.as_deref(), Some("Dai"));
        assert_eq!(arg_names(&dai), ["src", "dst", "wad"]);

        let debt = registry
            .decode_log_from(EventEmitter::Address(DEBT), &topics, &data)
            .expect("decode DebtToken log");
        assert_eq!(debt.contract_name.as_deref(), Some("DebtToken"));
        assert_eq!(arg_names(&debt), ["from", "to", "value"]);

        // The code a proxy runs through `DELEGATECALL` is named by the caller, at an
        // address that is not the log's.
        let by_name = registry
            .decode_log_from(
                EventEmitter::Contract {
                    name: "Dai",
                    address: Some(DAI),
                },
                &topics,
                &data,
            )
            .expect("decode by contract");
        assert_eq!(by_name.contract_name.as_deref(), Some("Dai"));
        assert_eq!(arg_names(&by_name), ["src", "dst", "wad"]);
    }

    #[test]
    fn a_borrowed_declaration_decodes_without_naming_a_contract() {
        let (registry, topics, data) = two_tokens();

        // An emitter that is not loaded, one that is unknown, and a loaded contract at
        // another address than the one its declaration was loaded for.
        for emitter in [
            EventEmitter::Address(OTHER),
            EventEmitter::Address(""),
            EventEmitter::Unknown,
            EventEmitter::Contract {
                name: "Dai",
                address: Some(OTHER),
            },
            EventEmitter::Contract {
                name: "Unrelated",
                address: Some(DAI),
            },
        ] {
            let decoded = registry
                .decode_log_from(emitter, &topics, &data)
                .expect("decode borrowed");
            assert_eq!(decoded.contract_name, None, "{emitter:?}");
            assert_eq!(decoded.event, "Transfer", "{emitter:?}");
            assert_eq!(decoded.args[2].value, 30, "{emitter:?}");
        }
    }

    #[test]
    fn a_declaration_with_other_indexed_parameters_is_not_used() {
        // An ERC-721 `Transfer` has the ERC-20 topic and indexes the third parameter.
        let (mut registry, topics, data) = two_tokens();
        let nft = parse_event_abis(&transfer_abi("from", "to", "tokenId", true))
            .expect("parse abi")
            .remove(0);
        registry
            .insert_at(Some(OTHER), Some("Nft".to_owned()), nft)
            .expect("insert event");

        // A fungible transfer from the NFT's address does not fit its declaration, so
        // another's is borrowed and the line names no contract.
        let fungible = registry
            .decode_log_from(EventEmitter::Address(OTHER), &topics, &data)
            .expect("decode fungible log");
        assert_eq!(fungible.contract_name, None);
        assert_eq!(arg_names(&fungible), ["src", "dst", "wad"]);

        // An NFT transfer has a fourth topic and no data, which only the NFT declares.
        let mut nft_topics = topics;
        nft_topics.push(format!("0x{:064x}", 7));
        let token = registry
            .decode_log_from(EventEmitter::Address(OTHER), &nft_topics, "0x")
            .expect("decode NFT log");
        assert_eq!(token.contract_name.as_deref(), Some("Nft"));
        assert_eq!(token.args[2].value, 7);
        let borrowed = registry
            .decode_log_from(EventEmitter::Address(DAI), &nft_topics, "0x")
            .expect("decode NFT log elsewhere");
        assert_eq!(borrowed.contract_name, None);
        assert_eq!(arg_names(&borrowed), ["from", "to", "tokenId"]);
    }

    #[test]
    fn two_contracts_at_one_address_leave_the_emitter_undecided() {
        let (mut registry, topics, data) = two_tokens();
        let event = parse_event_abis(&transfer_abi("a", "b", "c", false))
            .expect("parse abi")
            .remove(0);
        registry
            .insert_at(Some(DAI), Some("DaiV2".to_owned()), event)
            .expect("insert event");

        let by_address = registry
            .decode_log_from(EventEmitter::Address(DAI), &topics, &data)
            .expect("decode by address");
        assert_eq!(by_address.contract_name, None);

        let emitter = EventEmitter::Contract {
            name: "DaiV2",
            address: Some(DAI),
        };
        let by_name = registry
            .decode_log_from(emitter, &topics, &data)
            .expect("decode by name");
        assert_eq!(by_name.contract_name.as_deref(), Some("DaiV2"));
        assert_eq!(arg_names(&by_name), ["a", "b", "c"]);
    }
}
