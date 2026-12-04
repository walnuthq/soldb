//! Vyper symbols and default presentation for ABI values.

use serde::Deserialize;
use serde_json::Value;

use soldb_core::encode_hex;
use soldb_ethdebug::{decode_value, function_selector, Scalar, ValueShape};

use crate::{
    decode_debug_value, hex_bytes, DebugValue, DebugValueStatus, FrameArgument, SourceFunction,
};

use super::{DebugLanguage, ExternalCall};

pub(super) struct Vyper;

impl DebugLanguage for Vyper {
    fn name(&self) -> &'static str {
        "Vyper"
    }

    fn artifact_functions(&self, compilation: &Value) -> Vec<SourceFunction> {
        let Some(functions) = compilation
            .pointer("/soldb/vyper/functions")
            .and_then(Value::as_array)
        else {
            return Vec::new();
        };
        // A missing or malformed optional symbol must not discard the source maps.
        functions
            .iter()
            .filter_map(|value| {
                let function = SourceFunction::deserialize(value).ok()?;
                (function.declaration_start <= function.body_start
                    && function.body_start < function.body_end
                    && function.declaration_line != 0)
                    .then_some(function)
            })
            .collect()
    }

    fn external_call(&self, compilation: &Value, calldata: &str) -> Option<ExternalCall> {
        let (function, data) = select_function(compilation, calldata)?;
        Some(ExternalCall {
            arguments: decode_values(&function.inputs, data).unwrap_or_default(),
            name: function.name,
        })
    }

    fn external_returns(
        &self,
        compilation: &Value,
        name: &str,
        calldata: &str,
        output: &str,
    ) -> Option<Vec<FrameArgument>> {
        let (function, _) = select_function(compilation, calldata)?;
        if function.name != name {
            return None;
        }
        decode_values(
            &function.outputs,
            output.strip_prefix("0x").unwrap_or(output),
        )
    }
}

fn select_function<'a>(compilation: &Value, calldata: &'a str) -> Option<(Function, &'a str)> {
    let (selector, data) = calldata
        .strip_prefix("0x")
        .unwrap_or(calldata)
        .split_at_checked(8)?;
    let abi = compilation.pointer("/soldb/vyper/abi")?.as_array()?;
    let mut matches = abi
        .iter()
        .filter(|entry| entry["type"].as_str() == Some("function"))
        .filter_map(|entry| Function::deserialize(entry).ok())
        .filter(|function| function.matches(selector));
    let function = matches.next()?;
    // Do not interpret calldata when the ABI doesn't resolve a unique selector.
    if matches.next().is_some() {
        return None;
    }
    Some((function, data))
}

#[derive(Deserialize)]
struct Function {
    name: String,
    inputs: Vec<Param>,
    #[serde(default)]
    outputs: Vec<Param>,
}

#[derive(Deserialize)]
struct Param {
    name: String,
    #[serde(rename = "type")]
    wire_type: String,
    #[serde(rename = "internalType")]
    source_type: Option<String>,
}

impl Function {
    fn matches(&self, selector: &str) -> bool {
        let params = self
            .inputs
            .iter()
            .map(|param| param.wire_type.as_str())
            .collect::<Vec<_>>();
        let signature = format!("{}({})", self.name, params.join(","));
        function_selector(&signature)
            .is_ok_and(|expected| encode_hex(&expected).eq_ignore_ascii_case(selector))
    }
}

fn decode_values(params: &[Param], data: &str) -> Option<Vec<FrameArgument>> {
    // Only decode signatures with one head word per parameter. In particular an
    // inline tuple or fixed array would change the offset of every argument after it.
    if params
        .iter()
        .any(|param| param.wire_type.contains('[') || param.wire_type.starts_with("tuple"))
    {
        return None;
    }
    let head_size = params.len().checked_mul(32)?;
    params
        .iter()
        .enumerate()
        .map(|(index, param)| {
            let word = hex_bytes(data, index.checked_mul(32)?, 32)?;
            let ty = param.source_type.as_deref().unwrap_or(&param.wire_type);
            let value = match (ty, param.wire_type.as_str()) {
                ("decimal", "int168") => decimal(&word)?,
                (_, "string" | "bytes") => dynamic(data, &word, head_size, &param.wire_type)?,
                _ => decode_debug_value(&encode_hex(&word), &param.wire_type),
            };
            Some(FrameArgument {
                name: param.name.clone(),
                ty: ty.to_owned(),
                value,
            })
        })
        .collect()
}

fn decimal(word: &[u8]) -> Option<DebugValue> {
    let (padding, value) = word.split_at_checked(11)?;
    let fill = if value.first()? & 0x80 == 0 { 0 } else { 0xff };
    if padding.iter().any(|byte| *byte != fill) {
        return None;
    }
    let raw = encode_hex(word);
    let integer = decode_value(value, "int168");
    let (sign, digits) = integer
        .strip_prefix('-')
        .map_or(("", integer.as_str()), |digits| ("-", digits));
    let padded = format!("{digits:0>11}");
    let (whole, fraction) = padded.split_at(padded.len() - 10);
    let fraction = fraction.trim_end_matches('0');
    let display = format!(
        "{sign}{whole}.{}",
        if fraction.is_empty() { "0" } else { fraction }
    );
    Some(DebugValue {
        display: display.clone(),
        raw: Some(format!("0x{raw}")),
        status: DebugValueStatus::Decoded,
        shape: Some(Box::new(ValueShape::Scalar(Scalar::new(
            "decimal", "int168", word, display,
        )))),
    })
}

fn dynamic(data: &str, head: &[u8], head_size: usize, ty: &str) -> Option<DebugValue> {
    let offset = usize::from_str_radix(&encode_hex(head), 16).ok()?;
    if offset < head_size || offset % 32 != 0 {
        return None;
    }
    let length = hex_bytes(data, offset, 32)?;
    let length = usize::from_str_radix(&encode_hex(&length), 16).ok()?;
    let bytes = hex_bytes(data, offset.checked_add(32)?, length)?;
    let raw = format!("0x{}", encode_hex(&bytes));
    let display = if ty == "string" {
        std::str::from_utf8(&bytes).map_or_else(|_| raw.clone(), |text| format!("{text:?}"))
    } else {
        raw.clone()
    };
    Some(DebugValue {
        shape: Some(Box::new(ValueShape::Text(display.clone()))),
        raw: Some(raw),
        display,
        status: DebugValueStatus::Decoded,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{decimal, dynamic, DebugLanguage, Vyper};

    #[test]
    fn decimal_uses_the_full_signed_vyper_width() {
        let mut negative = [0xff; 32];
        negative[16..].copy_from_slice(&(-12_500_000_000_i128).to_be_bytes());
        assert_eq!(decimal(&negative).unwrap().display, "-1.25");
        assert_eq!(decimal(&[0; 32]).unwrap().display, "0.0");
        let mut large = [0; 32];
        large[11] = 0x40;
        assert_eq!(
            decimal(&large).unwrap().display,
            "9353610478917778676503582929384211325797.9682750464"
        );
        negative[0] = 0;
        assert!(decimal(&negative).is_none());
    }

    #[test]
    fn dynamic_values_require_in_bounds_tail_offsets() {
        let mut offset = [0; 32];
        offset[31] = 32;
        let data = format!("{:064x}{:064x}6869", 32, 2);
        assert_eq!(
            dynamic(&data, &offset, 32, "string").unwrap().display,
            "\"hi\""
        );
        assert!(dynamic(&data, &offset, 64, "string").is_none());
        assert!(dynamic(&data[..130], &offset, 32, "bytes").is_none());
        assert!(dynamic(&data, &[0xff; 32], 32, "bytes").is_none());
    }

    #[test]
    fn resolves_the_abi_selector_before_using_declared_types() {
        let compilation = json!({"soldb":{"vyper":{"abi":[
            {"type":"function","name":"show","inputs":[
                {"name":"amount","type":"int168","internalType":"decimal"}
            ]}
        ]}}});
        let calldata =
            soldb_ethdebug::encode_function_call("show(int168)", &["-12500000000".to_owned()])
                .unwrap();
        let call = Vyper.external_call(&compilation, &calldata).unwrap();
        assert_eq!(call.name, "show");
        assert_eq!(call.arguments[0].ty, "decimal");
        assert_eq!(call.arguments[0].value.display, "-1.25");
        assert!(Vyper.external_call(&compilation, "0x00000000").is_none());
    }
}
