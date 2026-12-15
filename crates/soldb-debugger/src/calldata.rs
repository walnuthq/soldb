//! Reading ABI-encoded calldata and return data one head word at a time, against the
//! types a parsed function declares.
//!
//! This is what a call's line shows when the function is known from its source: a value
//! type is decoded, a `string` or `bytes` is followed to its text, a dynamic array to its
//! length, and a word of any other type is shown as it is and marked raw.

use crate::format_uint_word;

/// One argument read from calldata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedWord {
    pub value: String,
    /// True when the type is not one this reading decodes, and `value` is the head word.
    pub raw: bool,
}

/// The argument whose head word is the `index`th after the selector of `calldata`, hex
/// with or without `0x`, read as `ty`. `None` when the calldata does not hold that word.
#[must_use]
pub fn decode_calldata_word(calldata: &str, index: usize, ty: &str) -> Option<DecodedWord> {
    let data = calldata.trim_start_matches("0x");
    // Calldata reaches us from a node or a file: the offsets below are byte offsets,
    // which only hold for ASCII.
    if !data.is_ascii() {
        return None;
    }
    let start = index.checked_mul(64)?.checked_add(8)?;
    let word = data.get(start..start.checked_add(64)?)?;
    if let Some(dynamic) = decode_dynamic_argument(data, word, ty) {
        return Some(dynamic);
    }
    decode_static_word(word, ty).map_or_else(
        || {
            Some(DecodedWord {
                value: format!("0x{}", word.to_ascii_lowercase()),
                raw: true,
            })
        },
        |value| Some(DecodedWord { value, raw: false }),
    )
}

/// The `index`th value of ABI-encoded return data, which is laid out like calldata
/// without a selector.
#[must_use]
pub fn decode_return_word(data: &str, index: usize, ty: &str) -> Option<DecodedWord> {
    let encoded = format!("0x00000000{}", data.trim_start_matches("0x"));
    decode_calldata_word(&encoded, index, ty)
}

/// A hex word as a number, or `None` when it is not one that fits.
fn word_as_usize(word: &str) -> Option<usize> {
    usize::from_str_radix(word.trim_start_matches('0'), 16)
        .ok()
        .or_else(|| word.bytes().all(|byte| byte == b'0').then_some(0))
}

/// A `string`, `bytes`, or dynamic array argument, whose head word is the offset of its
/// data: the text, the bytes, or the element count.
fn decode_dynamic_argument(data: &str, head: &str, ty: &str) -> Option<DecodedWord> {
    let ty = ty.trim();
    if ty != "string" && ty != "bytes" && !ty.ends_with("[]") {
        return None;
    }
    // Offsets and lengths are whatever the caller sent: every sum is checked.
    let offset = word_as_usize(head)?;
    let length_start = offset.checked_mul(2)?.checked_add(8)?;
    let length_end = length_start.checked_add(64)?;
    let length = word_as_usize(data.get(length_start..length_end)?)?;
    if ty.ends_with("[]") {
        return Some(DecodedWord {
            value: format!("[{length} element(s)]"),
            raw: false,
        });
    }
    let hex = data.get(length_end..length_end.checked_add(length.checked_mul(2)?)?)?;
    // A pair that is not two hex digits makes the whole argument undecoded: the caller
    // shows the head word as recorded instead of bytes the calldata does not hold.
    let bytes = hex
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect::<Option<Vec<_>>>()?;
    if ty == "string" {
        if let Ok(text) = String::from_utf8(bytes.clone()) {
            if text.chars().all(|character| !character.is_control()) {
                return Some(DecodedWord {
                    value: text,
                    raw: false,
                });
            }
        }
    }
    Some(DecodedWord {
        value: format!("0x{}", soldb_core::encode_hex(&bytes)),
        raw: false,
    })
}

/// A 64-digit hex word read as a value type, or `None` for a type a call's line does not
/// decode. The set is the one a summary has always shown decoded; every other type keeps
/// its word, marked raw.
fn decode_static_word(word: &str, ty: &str) -> Option<String> {
    let ty = ty.trim();
    if ty.starts_with("uint") {
        return Some(format_uint_word(word));
    }
    if ty == "address" {
        let digits = word.get(word.len().saturating_sub(40)..)?;
        return Some(format!("0x{digits}").to_ascii_lowercase());
    }
    if ty == "bool" {
        return Some((word.trim_start_matches('0') == "1").to_string());
    }
    if ty == "bytes32" {
        return Some(format!("0x{}", word.to_ascii_lowercase()));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{decode_calldata_word, decode_return_word, decode_static_word};
    use crate::format_uint_word;

    fn word(value: &str) -> String {
        format!("{value:0>64}")
    }

    #[test]
    fn decoded_word_helpers_keep_raw_fallbacks() {
        let raw = "0xabcdef120000000000000000000000000000000000000000000000000000000000000020";
        let decoded = decode_calldata_word(raw, 0, "string").expect("raw word");
        assert!(decoded.raw);
        assert_eq!(decoded.value, format!("0x{}", word("20")));
        assert_eq!(
            decode_static_word(&word("1"), "bool").as_deref(),
            Some("true")
        );
        assert_eq!(
            decode_static_word(&word("2a"), "uint256").as_deref(),
            Some("42")
        );
        assert_eq!(
            decode_static_word(&word("2a"), "bytes32"),
            Some(format!("0x{}", word("2a")))
        );
        assert_eq!(
            decode_static_word(&word("AB"), "address").as_deref(),
            Some("0x00000000000000000000000000000000000000ab")
        );
        assert_eq!(decode_static_word(&word("1"), "int8"), None);
        assert_eq!(
            format_uint_word(&"f".repeat(64)),
            format!("0x{}", "f".repeat(64))
        );
        assert_eq!(format_uint_word(&word("0")), "0");
    }

    #[test]
    fn dynamic_arguments_are_followed_to_their_data() {
        // One dynamic argument: its offset, its length, its bytes.
        let text = format!(
            "0x00000000{}{}{}",
            word("20"),
            word("5"),
            "68656c6c6f000000000000000000000000000000000000000000000000000000"
        );
        let string = decode_calldata_word(&text, 0, "string").expect("string");
        assert_eq!((string.value.as_str(), string.raw), ("hello", false));
        let bytes = decode_calldata_word(&text, 0, "bytes").expect("bytes");
        assert_eq!(bytes.value, "0x68656c6c6f");
        let array = decode_calldata_word(&text, 0, "uint256[]").expect("array");
        assert_eq!(array.value, "[5 element(s)]");
        // Text with control characters is shown as bytes.
        let control = format!("0x00000000{}{}{}", word("20"), word("1"), "07");
        assert_eq!(
            decode_calldata_word(&control, 0, "string")
                .expect("bytes")
                .value,
            "0x07"
        );
        // Return data is the same layout without a selector.
        let returned = decode_return_word(&text[10..], 0, "string").expect("returned");
        assert_eq!(returned.value, "hello");
    }

    #[test]
    fn calldata_that_does_not_hold_the_word_decodes_to_nothing() {
        let short = format!("0x00000000{}", word("7"));
        assert!(decode_calldata_word(&short, 1, "uint256").is_none());
        assert!(decode_calldata_word("0x", 0, "uint256").is_none());
        assert!(decode_calldata_word(&short, usize::MAX, "uint256").is_none());
        // An offset past the data, or one whose arithmetic overflows, is the raw word.
        let far = format!("0x00000000{}", "f".repeat(64));
        assert!(
            decode_calldata_word(&far, 0, "string")
                .expect("raw word")
                .raw
        );
        // Calldata that is not ASCII cannot be sliced by offset.
        let wide = format!("0x00000000{}", "é".repeat(32));
        assert!(decode_calldata_word(&wide, 0, "uint256").is_none());
    }
}
