//! Source symbols and typed values for a language, independent of its compiler driver.

use serde_json::Value;

use soldb_ethdebug::EthdebugInfo;

use crate::{FrameArgument, SourceFunction, SourceTypes};

mod solidity;
#[cfg(feature = "vyper")]
mod vyper;

/// One source language's contribution to the shared stepping and presentation model.
pub trait DebugLanguage: Sync {
    fn name(&self) -> &'static str;

    /// Whether the debugger may use Solidity-specific layout and entry heuristics.
    fn uses_solidity_layouts(&self) -> bool {
        false
    }

    /// Declarations that can be read from source text alone.
    fn scan_source(&self, _id: u64, _text: &str) -> (Vec<SourceFunction>, SourceTypes) {
        (Vec::new(), SourceTypes::default())
    }

    /// Declarations carried by compiler metadata, kept out of the source-text cache.
    fn artifact_functions(&self, _compilation: &Value) -> Vec<SourceFunction> {
        Vec::new()
    }

    /// The call name and typed arguments from the ABI and actual frame input.
    fn external_call(&self, _compilation: &Value, _calldata: &str) -> Option<ExternalCall> {
        None
    }

    /// Typed output from a successful external call, selected by the original input.
    fn external_returns(
        &self,
        _compilation: &Value,
        _name: &str,
        _calldata: &str,
        _output: &str,
    ) -> Option<Vec<FrameArgument>> {
        None
    }
}

pub struct ExternalCall {
    pub name: String,
    pub arguments: Vec<FrameArgument>,
}

struct Unknown;

impl DebugLanguage for Unknown {
    fn name(&self) -> &'static str {
        "unknown"
    }
}

pub static BUILTIN_LANGUAGES: &[&dyn DebugLanguage] = &[
    &solidity::SOLIDITY,
    #[cfg(feature = "vyper")]
    &vyper::Vyper,
];

#[must_use]
pub fn language(name: Option<&str>) -> &'static dyn DebugLanguage {
    let Some(name) = name else {
        // Older Solidity artifacts do not declare a source language.
        return &solidity::SOLIDITY;
    };
    BUILTIN_LANGUAGES
        .iter()
        .copied()
        .find(|plugin| plugin.name().eq_ignore_ascii_case(name))
        .unwrap_or(&Unknown)
}

fn source_entries(info: &EthdebugInfo) -> impl Iterator<Item = &Value> {
    info.compilation["sources"].as_array().into_iter().flatten()
}

pub(crate) fn source_languages(info: &EthdebugInfo) -> impl Iterator<Item = (u64, &str)> {
    source_entries(info)
        .filter_map(|entry| Some((entry["id"].as_u64()?, entry["language"].as_str()?)))
}

/// The program's primary language. The compiler's name is not a language identifier.
pub(crate) fn program_language(info: &EthdebugInfo) -> &'static dyn DebugLanguage {
    let entries = source_languages(info).map(|(_, name)| name);
    // A program may include generated Yul alongside its Solidity source.
    for name in entries {
        let plugin = language(Some(name));
        if plugin.name() != "unknown" {
            return plugin;
        }
    }
    if source_languages(info).next().is_some() {
        &Unknown
    } else {
        language(None)
    }
}
