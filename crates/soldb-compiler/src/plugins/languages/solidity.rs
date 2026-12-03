//! The Solidity frontend uses the compiler's native ETHDebug outputs.

use soldb_core::SoldbResult;

use super::{CompileRequest, LanguagePlugin, SOLIDITY};
use crate::{CompilationResult, CompilerConfig};

pub(super) struct Solidity;

impl LanguagePlugin for Solidity {
    fn name(&self) -> &'static str {
        SOLIDITY
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["sol"]
    }

    fn compile(&self, request: CompileRequest<'_>) -> SoldbResult<CompilationResult> {
        let mut config = CompilerConfig::with_paths(
            request.compiler.unwrap_or("solc"),
            request.output_dir,
            request.output_dir,
        );
        config.project = request.project.clone();
        config.compile_with_ethdebug(request.source, None)
    }
}
