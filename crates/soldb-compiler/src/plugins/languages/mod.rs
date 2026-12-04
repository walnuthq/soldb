//! Source language frontends. Plugins compile and write the artifacts consumed
//! by the shared debugger. They do not run the VM or implement debugger commands.

use std::path::Path;

use soldb_core::{SoldbError, SoldbResult};

use crate::{CompilationResult, ProjectLayout};

mod solidity;
mod vyper;

/// Inputs shared by the compiler frontends.
pub struct CompileRequest<'a> {
    pub source: &'a Path,
    pub compiler: Option<&'a str>,
    pub output_dir: &'a Path,
    pub project: &'a ProjectLayout,
}

/// A statically linked frontend for a source language that targets the EVM.
pub trait LanguagePlugin: Sync {
    fn name(&self) -> &'static str;
    fn extensions(&self) -> &'static [&'static str];
    fn compile(&self, request: CompileRequest<'_>) -> SoldbResult<CompilationResult>;
}

pub const SOLIDITY: &str = "solidity";

pub static BUILTIN_LANGUAGES: &[&dyn LanguagePlugin] = &[&solidity::Solidity, &vyper::Vyper];

/// Resolves an explicit language name or infers the language from the file extension.
pub fn select_language<'a>(
    plugins: &'a [&dyn LanguagePlugin],
    name: Option<&str>,
    source: &Path,
) -> SoldbResult<&'a dyn LanguagePlugin> {
    let extension = source.extension().and_then(|ext| ext.to_str());
    plugins
        .iter()
        .copied()
        .find(|plugin| match name {
            Some(name) => plugin.name().eq_ignore_ascii_case(name),
            None => extension.is_some_and(|extension| plugin.extensions().contains(&extension)),
        })
        .ok_or_else(|| SoldbError::WithHelp {
            message: match name {
                Some(name) => format!("unknown language `{name}`"),
                None => format!("could not infer the language of `{}`", source.display()),
            },
            help: format!(
                "use `--language` with one of: {}",
                plugins
                    .iter()
                    .map(|plugin| plugin.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{select_language, BUILTIN_LANGUAGES};

    #[test]
    fn select_by_extension_or_explicit_name() {
        for (source, language) in [("Counter.sol", "solidity"), ("Counter.vy", "vyper")] {
            assert_eq!(
                select_language(BUILTIN_LANGUAGES, None, Path::new(source))
                    .unwrap()
                    .name(),
                language
            );
        }
        assert_eq!(
            select_language(BUILTIN_LANGUAGES, Some("Vyper"), Path::new("Counter.sol"))
                .unwrap()
                .name(),
            "vyper"
        );
        assert!(select_language(BUILTIN_LANGUAGES, None, Path::new("Counter.txt")).is_err());
        assert!(select_language(BUILTIN_LANGUAGES, Some("other"), Path::new("C.sol")).is_err());
    }
}
