//! Solidity declarations and legacy layout conventions.

use crate::{parse_source_functions, SourceFunction, SourceTypes};

use super::DebugLanguage;

pub(super) static SOLIDITY: Solidity = Solidity;

pub(super) struct Solidity;

impl DebugLanguage for Solidity {
    fn name(&self) -> &'static str {
        "Solidity"
    }

    fn uses_solidity_layouts(&self) -> bool {
        true
    }

    fn scan_source(&self, id: u64, text: &str) -> (Vec<SourceFunction>, SourceTypes) {
        let mut types = SourceTypes::default();
        types.add_source(id, text);
        (parse_source_functions(id, text), types)
    }
}
